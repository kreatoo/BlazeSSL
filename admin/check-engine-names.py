#!/usr/bin/env python3
"""Fail if code outside the crypto engine names a backend.

The engine is one module, `src/engine.rs` with `src/engine/`. Nothing else may name its backend
(`aws_lc`, `aws-lc-rs`, `aws-lc` or `ring`), so that a change of engine touches one place. Comments
are not code and are not checked. Run from the repository root:

    python3 admin/check-engine-names.py

It exits with 1 and prints each line that names a backend.
"""

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
BACKEND = re.compile(r"\b(aws_lc|aws-lc-rs|aws-lc|ring)\b")
ENGINE_FILES = {ROOT / "src" / "engine.rs"}
ENGINE_DIR = ROOT / "src" / "engine"


def sources():
    for pattern in ("src/**/*.rs", "tests/**/*.rs", "tests/**/*.c", "tests/**/*.h", "build.rs"):
        yield from ROOT.glob(pattern)


def code_lines(text):
    """The lines of `text`, with each comment removed. Strings are kept, because they are code."""
    out = []
    in_block = False
    for line in text.splitlines():
        kept = []
        i = 0
        while i < len(line):
            if in_block:
                end = line.find("*/", i)
                if end < 0:
                    i = len(line)
                else:
                    in_block = False
                    i = end + 2
                continue
            if line.startswith("//", i):
                break
            if line.startswith("/*", i):
                in_block = True
                i += 2
                continue
            kept.append(line[i])
            i += 1
        out.append("".join(kept))
    return out


def main():
    failures = []
    for path in sorted(set(sources())):
        if path in ENGINE_FILES or ENGINE_DIR in path.parents:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for number, line in enumerate(code_lines(text), start=1):
            if BACKEND.search(line):
                failures.append(f"{path.relative_to(ROOT)}:{number}: {line.strip()}")
    if failures:
        print("These lines outside src/engine name a crypto backend:", file=sys.stderr)
        print("\n".join(failures), file=sys.stderr)
        print("Move the code into src/engine/, or use the engine's own names.", file=sys.stderr)
        return 1
    print("ok: no code outside src/engine names a crypto backend")
    return 0


if __name__ == "__main__":
    sys.exit(main())
