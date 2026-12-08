#!/usr/bin/env python3
"""
rmm-token — offline enrollment token issuer (Phase 0, decision D5).

Usage:
    ./rmm-token.py keygen                       # create signing keypair
    ./rmm-token.py issue --org <org_id> --max-devices 25 [--ttl-hours 48]
    ./rmm-token.py verify <token>
    ./rmm-token.py pubkey                       # print public key for the server

Token wire format:
    base64url(org_id) "." base64url(nonce[16]) "." base64url(ed25519_sig(org_id || nonce))

The server only needs the PUBLIC key + sha256(nonce). The private key must stay
offline; never import this key into the C2 server process.

Requires: python3 with the `cryptography` package (pip install cryptography).
If unavailable, see fallback note at the bottom.
"""
import argparse
import base64
import hashlib
import os
import secrets
import sys
import time

KEYDIR = os.path.expanduser("~/.rmm")
PRIV = os.path.join(KEYDIR, "token_ed25519.priv")
PUB = os.path.join(KEYDIR, "token_ed25519.pub")


def b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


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


def cmd_keygen(_args):
    Ed25519PrivateKey, _, serialization = load_crypto()
    os.makedirs(KEYDIR, mode=0o700, exist_ok=True)
    if os.path.exists(PRIV):
        sys.exit(f"refusing to overwrite existing key: {PRIV}")
    k = Ed25519PrivateKey.generate()
    priv_bytes = k.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_bytes = k.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    for path, data in ((PRIV, priv_bytes), (PUB, pub_bytes)):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
    print(f"private: {PRIV}\npublic:  {PUB}\npublic(base64): {b64e(pub_bytes)}")


def cmd_pubkey(_args):
    with open(PUB, "rb") as f:
        print(b64e(f.read()))


def cmd_issue(args):
    Ed25519PrivateKey, _, serialization = load_crypto()
    with open(PRIV, "rb") as f:
        priv = Ed25519PrivateKey.from_private_bytes(f.read())

    org = args.org
    nonce = secrets.token_bytes(16)
    issued = int(time.time())
    expires = issued + args.ttl_hours * 3600

    # MUST match internal/rmmauth.TokenSignedPayload:
    #   rmm-v1|org|hex(nonce)|issued|expires|cap
    signed = "|".join([
        "rmm-v1", org, nonce.hex(),
        str(issued), str(expires), str(args.max_devices),
    ]).encode()
    sig = priv.sign(signed)
    # 6-part wire token so the server can verify fully offline.
    token = ".".join([
        b64e(org.encode()), b64e(nonce),
        b64e(str(issued).encode()), b64e(str(expires).encode()),
        b64e(str(args.max_devices).encode()), b64e(sig),
    ])

    print(token)

    nonce_hash = hashlib.sha256(nonce).hexdigest()
    if args.emit_sql:
        print("\n-- run this on the C2 database", file=sys.stderr)
        print(
            "INSERT INTO enrollment_tokens "
            "(nonce_hash, org_id, issued_at, expires_at, max_devices, used_devices) "
            f"VALUES ('{nonce_hash}', '{org}', to_timestamp({issued}), "
            f"to_timestamp({expires}), {args.max_devices}, 0);",
            file=sys.stderr,
        )
    else:
        print(
            f"\nnonce_sha256={nonce_hash}\norg={org}\n"
            f"expires_at={expires}\nmax_devices={args.max_devices}",
            file=sys.stderr,
        )


def cmd_verify(args):
    Ed25519PrivateKey, Ed25519PublicKey, serialization = load_crypto()
    from cryptography.exceptions import InvalidSignature
    try:
        parts = args.token.split(".")
        if len(parts) != 6:
            raise ValueError("expected 6 dot-separated parts")
        org = b64d(parts[0]).decode()
        nonce = b64d(parts[1])
        issued = int(b64d(parts[2]))
        expires = int(b64d(parts[3]))
        cap = int(b64d(parts[4]))
        sig = b64d(parts[5])
    except Exception as e:
        sys.exit(f"malformed token: {e}")

    signed = "|".join([
        "rmm-v1", org, nonce.hex(), str(issued), str(expires), str(cap),
    ]).encode()
    with open(PUB, "rb") as f:
        pub = Ed25519PublicKey.from_public_bytes(f.read())
    try:
        pub.verify(sig, signed)
    except InvalidSignature:
        sys.exit("signature: INVALID")

    now = int(time.time())
    print("signature: VALID")
    print(f"  org={org}")
    print(f"  max_devices={cap}")
    print(f"  expires_at={expires} ({'EXPIRED' if now > expires else 'ok'})")
    print(f"  nonce_sha256={hashlib.sha256(nonce).hexdigest()}")


def main():
    p = argparse.ArgumentParser(prog="rmm-token")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("keygen").set_defaults(fn=cmd_keygen)
    sub.add_parser("pubkey").set_defaults(fn=cmd_pubkey)

    pi = sub.add_parser("issue")
    pi.add_argument("--org", required=True)
    pi.add_argument("--max-devices", type=int, default=1)
    pi.add_argument("--ttl-hours", type=int, default=48)
    pi.add_argument("--emit-sql", action="store_true")
    pi.set_defaults(fn=cmd_issue)

    pv = sub.add_parser("verify")
    pv.add_argument("token")
    pv.set_defaults(fn=cmd_verify)

    args = p.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()

# Fallback if `cryptography` cannot be installed on this host:
#   openssl genpkey -algorithm ed25519 -out ~/.rmm/token_ed25519.pem
#   openssl pkey -in ~/.rmm/token_ed25519.pem -pubout -out ~/.rmm/token_ed25519.pub.pem
#   # sign:  printf '%s' "$msg" | openssl pkeyutl -sign -rawin -inkey ~/.rmm/token_ed25519.pem
#   # verify: ... -verify -rawin -pubin -inkey ~/.rmm/token_ed25519.pub.pem
# (openssl 3.x required; check with `openssl version`.)