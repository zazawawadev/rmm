#!/usr/bin/env python3
"""Check install/agent.wxs for errors that only surface at MSI build time.

WiX's preprocessor fails the build when a $(var.X) is referenced but not passed
with -d X=..., and nothing in the repo caught that: agent.wxs used
$(var.Server) twice while the documented build command never defined it, so the
MSI could not be built at all.

This script is intentionally dependency-free so it can run in CI on any OS:
  1. every $(var.NAME) used must be defined in the documented `wix build` line
     inside the same file, or guarded by <?ifndef NAME>;
  2. every File/@Source that refers to $(var.X) must have X in that set;
  3. the XML must be well-formed.

Run: python3 install/check-wxs.py [path/to/agent.wxs]
Exit: 0 ok, 1 problems found.
"""
import re
import sys
import xml.etree.ElementTree as ET

WIX_NS = "{http://wixtoolset.org/schemas/v4/wxs}"


def main(path: str) -> int:
    src = open(path, encoding="utf-8").read()
    problems: list[str] = []

    # 1. well-formed XML (strip the preprocessor directives WiX understands but
    #    a plain XML parser does not).
    stripped = re.sub(r"<\?ifn?def [^?]*\?>|<\?else\?>|<\?endif\?>", "", src)
    try:
        root = ET.fromstring(stripped)
    except ET.ParseError as e:
        problems.append(f"XML is not well-formed: {e}")
        root = None

    # 2. variables defined on the documented command line
    cmd = "\n".join(
        ln for ln in src.splitlines() if "wix build" in ln or "-d " in ln
    )
    defined = set(re.findall(r"-d\s+([A-Za-z_][\w]*)\s*=", cmd))

    # 3. variables guarded by <?ifndef X ?><?error ...?><?endif?>
    guarded = set(re.findall(r"<\?ifndef\s+([A-Za-z_][\w]*)\s*\?>", src))

    used = set(re.findall(r"\$\(var\.([A-Za-z_][\w]*)\)", src))

    for name in sorted(used):
        if name not in defined and name not in guarded:
            problems.append(
                f"$(var.{name}) is used but never defined with -d {name}= "
                f"and has no <?ifndef {name}?> guard"
            )
    for name in sorted(guarded - used):
        problems.append(f"<?ifndef {name}?> guard exists but {name} is never used")

    # 4. structural sanity on the WiX model
    if root is not None:
        pkg = root.find(f"{WIX_NS}Package")
        if pkg is None:
            problems.append("no <Package> element")
        else:
            for attr in ("Name", "Manufacturer", "Version", "UpgradeCode", "Scope"):
                if not pkg.get(attr):
                    problems.append(f"<Package> missing {attr}")

        files = root.iter(f"{WIX_NS}File")
        file_ids = {f.get("Id") for f in files}
        for f in root.iter(f"{WIX_NS}File"):
            if not f.get("KeyPath") == "yes" and f.get("Source", "").endswith(".exe"):
                problems.append(
                    f"<File Id={f.get('Id')}> is the exe but not KeyPath='yes'"
                )

        # ServiceControl must reference a ServiceInstall in the same component.
        svc_installed = {
            s.get("Name") for s in root.iter(f"{WIX_NS}ServiceInstall")
        }
        for sc in root.iter(f"{WIX_NS}ServiceControl"):
            if sc.get("Name") not in svc_installed:
                problems.append(
                    f"<ServiceControl Name={sc.get('Name')}> has no matching "
                    f"<ServiceInstall>"
                )

        # CustomAction FileRef must point at a real File Id.
        for ca in root.iter(f"{WIX_NS}CustomAction"):
            ref = ca.get("FileRef")
            if ref and ref not in file_ids:
                problems.append(
                    f"<CustomAction Id={ca.get('Id')}> FileRef={ref} matches no File"
                )
            if ca.get("Execute") == "deferred" and ca.get("Impersonate") is None:
                problems.append(
                    f"<CustomAction Id={ca.get('Id')}> is deferred without "
                    f"Impersonate (defaults to yes: runs as the user, not SYSTEM)"
                )

        # Every Custom must reference a defined CustomAction.
        actions = {ca.get("Id") for ca in root.iter(f"{WIX_NS}CustomAction")}
        for c in root.iter(f"{WIX_NS}Custom"):
            if c.get("Action") not in actions:
                problems.append(
                    f"<Custom Action={c.get('Action')}> matches no CustomAction"
                )

    if problems:
        print(f"FAIL {path}: {len(problems)} problem(s)")
        for p in problems:
            print(f"  - {p}")
        return 1
    print(f"OK {path}")
    print(f"   vars defined/guarded: {', '.join(sorted(defined | guarded))}")
    print(f"   vars used: {', '.join(sorted(used))}")
    return 0


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "install/agent.wxs"
    sys.exit(main(target))