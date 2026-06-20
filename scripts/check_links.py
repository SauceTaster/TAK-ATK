#!/usr/bin/env python3
"""Verify every relative markdown link in the repo resolves to a file or dir.

Dependency-free. Skips http(s)/mailto/anchor-only links. A link to a directory
resolves if the directory exists or contains a README.md. Exit non-zero on any
broken link.
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LINK = re.compile(r"\]\(([^)]+)\)")


def main():
    broken, checked = [], 0
    for dirpath, dirnames, filenames in os.walk(ROOT):
        if ".git" in dirpath:
            continue
        for fn in filenames:
            if not fn.endswith(".md"):
                continue
            f = os.path.join(dirpath, fn)
            for m in LINK.finditer(open(f, encoding="utf-8").read()):
                target = m.group(1).strip()
                if target.startswith(("http://", "https://", "#", "mailto:")):
                    continue
                path = target.split("#")[0]
                if not path:
                    continue
                checked += 1
                resolved = os.path.normpath(os.path.join(dirpath, path))
                if not (os.path.exists(resolved)
                        or os.path.exists(os.path.join(resolved, "README.md"))):
                    broken.append((os.path.relpath(f, ROOT), target))

    print(f"checked {checked} internal links")
    if broken:
        print(f"FAIL ({len(broken)} broken):")
        for f, t in broken:
            print(f"  {f} -> {t}")
        sys.exit(1)
    print("PASS — all internal links resolve")


if __name__ == "__main__":
    main()
