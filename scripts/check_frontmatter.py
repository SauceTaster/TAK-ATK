#!/usr/bin/env python3
"""Validate technique-page frontmatter and its consistency with docs/TAXONOMY.md.

Dependency-free (no PyYAML). Checks every techniques/<ID>-<slug>/README.md:
  - has YAML frontmatter with the required scalar keys
  - status/coverage/position/detectability use allowed values
  - the `id` matches the folder-name prefix
  - the `id` is referenced in docs/TAXONOMY.md
Exit non-zero on any error.
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REQUIRED = ["id", "title", "tactic", "status", "coverage", "position", "detectability"]
ALLOWED = {
    "status": {"theoretical", "poc", "observed"},
    "coverage": {"both", "attack-only", "detection-only"},
    "position": {"P0", "P1", "P2", "P3", "P4"},
    "detectability": {"low", "medium", "high"},
}
ID_RE = re.compile(r"^TAK-[A-Z]{3}-\d{3}$")


def scalars(md_text):
    """Extract top-level scalar key: value pairs from the leading --- frontmatter."""
    if not md_text.startswith("---"):
        return None
    end = md_text.find("\n---", 3)
    if end == -1:
        return None
    out = {}
    for line in md_text[3:end].splitlines():
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*):\s*(.*)$", line)
        if m and m.group(2) != "":            # skip block-list keys (value empty)
            out[m.group(1)] = m.group(2).strip().strip('"').strip("'")
    return out


def main():
    tdir = os.path.join(ROOT, "techniques")
    taxonomy = open(os.path.join(ROOT, "docs", "TAXONOMY.md"), encoding="utf-8").read()
    errors = []
    dirs = sorted(d for d in os.listdir(tdir) if os.path.isdir(os.path.join(tdir, d)))
    for d in dirs:
        f = os.path.join(tdir, d, "README.md")
        if not os.path.isfile(f):
            errors.append(f"{d}: missing README.md")
            continue
        fm = scalars(open(f, encoding="utf-8").read())
        if fm is None:
            errors.append(f"{d}: no parseable frontmatter")
            continue
        for k in REQUIRED:
            if k not in fm:
                errors.append(f"{d}: missing frontmatter key '{k}'")
        for k, allowed in ALLOWED.items():
            if k in fm and fm[k] not in allowed:
                errors.append(f"{d}: {k}='{fm[k]}' not in {sorted(allowed)}")
        if "id" in fm:
            if not ID_RE.match(fm["id"]):
                errors.append(f"{d}: id '{fm['id']}' not TAK-XXX-NNN")
            if not d.startswith(fm["id"] + "-"):
                errors.append(f"{d}: folder name does not start with id '{fm['id']}'")
            if fm["id"] not in taxonomy:
                errors.append(f"{d}: id '{fm['id']}' not referenced in docs/TAXONOMY.md")

    print(f"checked {len(dirs)} technique pages")
    if errors:
        print(f"FAIL ({len(errors)} problem(s)):")
        for e in errors:
            print("  -", e)
        sys.exit(1)
    print("PASS — frontmatter valid and consistent with TAXONOMY.md")


if __name__ == "__main__":
    main()
