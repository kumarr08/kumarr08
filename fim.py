#!/usr/bin/env python3
"""Record file hashes, then report files that were added, changed or deleted."""
import argparse
import hashlib
import json
import sys
from pathlib import Path


def hash_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def snapshot(folder, skip=None):
    root = Path(folder)
    if not root.is_dir():
        raise SystemExit(f"Not a folder: {folder}")
    return {
        p.relative_to(root).as_posix(): hash_file(p)
        for p in root.rglob("*")
        if p.is_file() and not p.is_symlink() and p.resolve() != skip
    }


def compare(old, new):
    return {
        "added": sorted(new.keys() - old.keys()),
        "deleted": sorted(old.keys() - new.keys()),
        "modified": sorted(k for k in old.keys() & new.keys() if old[k] != new[k]),
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("command", choices=["init", "check"])
    p.add_argument("folder")
    p.add_argument("-b", "--baseline", default="baseline.json")
    args = p.parse_args()
    baseline = Path(args.baseline).resolve()
    current = snapshot(args.folder, skip=baseline)
    if args.command == "init":
        baseline.write_text(json.dumps(current, indent=2))
        print(f"Baseline saved: {len(current)} files")
        return
    changes = compare(json.loads(baseline.read_text()), current)
    for kind, names in changes.items():
        for name in names:
            print(f"{kind.upper():9} {name}")
    if any(changes.values()):
        sys.exit(1)
    print("No changes.")


if __name__ == "__main__":
    main()
