#!/usr/bin/env python3
"""
rmm-release — build, hash, sign and publish agent artifacts (D16).

    ./rmm-release.py keygen                     # create the UPDATE signing keypair
    ./rmm-release.py pubkey                     # print update public key (embed in agent)
    ./rmm-release.py build --version 0.2.0      # cross-compile all targets
    ./rmm-release.py catalog --version 0.2.0 --base-url https://rmm.example/dl
                                                # write updates.json + install manifests
    ./rmm-release.py verify --version 0.2.0     # check every signature round-trips

Layout produced under dist/<version>/:
    rmm-agent-linux-amd64      rmm-agent-linux-arm64
    rmm-agent-windows-amd64.exe
    rmm-agent-darwin-amd64     rmm-agent-darwin-arm64
    updates.json               <- server -updates file (signed manifests)
    manifest-<arch>.json       <- what install.sh reads (version/sha256/url)

The UPDATE key is separate from the enrollment-token key on purpose: leaking the
token issuer must not let anyone push a binary update.
"""
import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys

DIST = "dist"
UPD_KEYDIR = os.path.expanduser("~/.rmm")
UPD_PRIV = os.path.join(UPD_KEYDIR, "update_ed25519.priv")
UPD_PUB = os.path.join(UPD_KEYDIR, "update_ed25519.pub")

TARGETS = [
    ("linux", "amd64", ""),
    ("linux", "arm64", ""),
    ("windows", "amd64", ".exe"),
    ("darwin", "amd64", ""),
    ("darwin", "arm64", ""),
]


def b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def load_crypto():
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
            Ed25519PublicKey,
        )
        from cryptography.hazmat.primitives import serialization
        return Ed25519PrivateKey, Ed25519PublicKey, serialization
    except ImportError:
        sys.exit("cryptography package missing: pip install cryptography")


def cmd_keygen(_a):
    Ed25519PrivateKey, _, serialization = load_crypto()
    os.makedirs(UPD_KEYDIR, mode=0o700, exist_ok=True)
    if os.path.exists(UPD_PRIV):
        sys.exit(f"refusing to overwrite {UPD_PRIV}")
    k = Ed25519PrivateKey.generate()
    priv = k.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub = k.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    for path, data in ((UPD_PRIV, priv), (UPD_PUB, pub)):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
    print(f"private: {UPD_PRIV}  (keep offline; server gets the SEED to sign)")
    print(f"public(base64): {b64e(pub)}")


def cmd_pubkey(_a):
    with open(UPD_PUB, "rb") as f:
        print(b64e(f.read()))


def cmd_build(a):
    out = os.path.join(DIST, a.version)
    os.makedirs(out, exist_ok=True)
    env = dict(os.environ, CGO_ENABLED="0")
    for goos, goarch, ext in TARGETS:
        name = f"rmm-agent-{goos}-{goarch}{ext}"
        path = os.path.join(out, name)
        print(f"-- build {name}")
        # NOTE: reproducibility and key handling live in CI (Phase 5). Locally the
        # signing key is never on the build path — signing happens in `catalog`.
        subprocess.run(
            ["go", "build", "-trimpath",
             "-ldflags", f"-s -w -X main.Version={a.version}",
             "-o", path, "./cmd/rmm-agent"],
            check=True, env=dict(env, GOOS=goos, GOARCH=goarch),
        )


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def signed_payload(m: dict) -> bytes:
    # MUST match proto.UpdateManifest.SignedPayload():
    #   rmm-v1|os|arch|version|sha256|url
    return "|".join([
        "rmm-v1", m["os"], m["arch"], m["version"], m["sha256"], m["url"],
    ]).encode()


def cmd_catalog(a):
    Ed25519PrivateKey, _, serialization = load_crypto()
    with open(UPD_PRIV, "rb") as f:
        priv = Ed25519PrivateKey.from_private_bytes(f.read())

    out = os.path.join(DIST, a.version)
    base = a.base_url.rstrip("/")
    artifacts, per_target = [], []
    for goos, goarch, ext in TARGETS:
        name = f"rmm-agent-{goos}-{goarch}{ext}"
        path = os.path.join(out, name)
        if not os.path.exists(path):
            print(f"   skip (not built): {name}", file=sys.stderr)
            continue
        m = {
            "os": goos, "arch": goarch, "version": a.version,
            "sha256": sha256_of(path),
            # `url` is covered by the Ed25519 signature and is what the AGENT
            # uses for self-update, so it must be absolute and stable.
            "url": f"{base}/{name}",
        }
        sig = priv.sign(signed_payload(m))
        m["sig"] = b64e(sig)
        artifacts.append(m)
        # `path` is NOT signed and is what install.sh reads. Keeping it
        # relative means the server can join it to whatever Host the client
        # actually used — the bug that shipped "http://127.0.0.1:18080" into
        # dist/ came from baking an absolute URL at release time.
        per_target.append({
            "os": goos, "arch": goarch, "version": a.version,
            "sha256": m["sha256"], "path": f"/dl/{name}", "url": m["url"],
        })

    doc = {"current": a.version, "artifacts": artifacts}
    with open(os.path.join(out, "updates.json"), "w") as f:
        json.dump(doc, f, indent=2)

    # One manifest per (os, arch). install.sh derives its arch; install.ps1 and
    # build-pkg.sh pick their own. Emitting all of them removes the old
    # linux-only limitation.
    for t in per_target:
        fn = os.path.join(out, f"manifest-{t['os']}-{t['arch']}.json")
        with open(fn, "w") as f:
            json.dump(t, f, indent=2)
        # Back-compat alias: older install.sh asked for manifest-<arch>.json
        # and only ever installed linux, so keep the linux ones reachable.
        if t["os"] == "linux":
            with open(os.path.join(out, f"manifest-{t['arch']}.json"), "w") as f:
                json.dump(t, f, indent=2)

    print(f"wrote {out}/updates.json ({len(artifacts)} artifacts, "
          f"{len(per_target)} per-target manifests)")


def cmd_verify(a):
    _, Ed25519PublicKey, _ = load_crypto()
    with open(UPD_PUB, "rb") as f:
        pub = Ed25519PublicKey.from_public_bytes(f.read())
    from cryptography.exceptions import InvalidSignature

    out = os.path.join(DIST, a.version, "updates.json")
    doc = json.load(open(out))
    ok = 0
    for m in doc["artifacts"]:
        sig = base64.urlsafe_b64decode(m["sig"] + "=" * (-len(m["sig"]) % 4))
        pub.verify(sig, signed_payload(m))
        ok += 1
    print(f"{ok}/{len(doc['artifacts'])} manifest signatures valid")


def main():
    p = argparse.ArgumentParser(prog="rmm-release")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("keygen").set_defaults(fn=cmd_keygen)
    sub.add_parser("pubkey").set_defaults(fn=cmd_pubkey)

    b = sub.add_parser("build")
    b.add_argument("--version", required=True)
    b.set_defaults(fn=cmd_build)

    c = sub.add_parser("catalog")
    c.add_argument("--version", required=True)
    c.add_argument("--base-url", required=True)
    c.set_defaults(fn=cmd_catalog)

    v = sub.add_parser("verify")
    v.add_argument("--version", required=True)
    v.set_defaults(fn=cmd_verify)

    a = p.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
