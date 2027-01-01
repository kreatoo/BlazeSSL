#!/usr/bin/env python3
"""Fail if code outside the libcrypto module reaches libcrypto.

`src/libcrypto.rs` with `src/libcrypto/` is the only part of the library that declares or calls functions
of libcrypto. The compiler checks the calls, because the declarations are private to that module. This
script checks that nothing else declares a C function, or uses the crate `openssl-sys`. Comments are not
code and are not checked. `src/constants.rs` may take the numbers of libssl from `openssl-sys`.

Run from the repository root:

    python3 admin/check-libcrypto-calls.py

It exits with 1 and prints each line that breaks the rule.
"""

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
MODULE = SRC / "libcrypto"
DECLARATIONS = re.compile(r'extern\s+"C"\s*\{')
CRATE = re.compile(r"\bopenssl_sys\b")
NUMBERS = re.compile(r"pub use openssl_sys::\{[\sA-Z0-9_,]*\};")


def without_comments(text):
    """`text` with each comment replaced by its line breaks."""
    return re.sub(
        r"//[^\n]*|/\*.*?\*/", lambda m: "\n" * m.group().count("\n"), text, flags=re.S
    )


def main():
    failures = []
    for path in sorted(SRC.rglob("*.rs")):
        if path == SRC / "libcrypto.rs" or MODULE in path.parents:
            continue
        text = without_comments(path.read_text(encoding="utf-8"))
        if path == SRC / "constants.rs":
            text = NUMBERS.sub(
                lambda m: "\n" * m.group().count("\n")
                if all(n.strip().startswith("SSL_") for n in m.group().split("{")[1].split("}")[0].split(",") if n.strip())
                else m.group(),
                text,
            )
        for number, line in enumerate(text.splitlines(), start=1):
            if DECLARATIONS.search(line) or CRATE.search(line):
                failures.append(f"{path.relative_to(ROOT)}:{number}: {line.strip()}")
    if failures:
        print("These lines outside src/libcrypto reach libcrypto:", file=sys.stderr)
        print("\n".join(failures), file=sys.stderr)
        print("Move the code into src/libcrypto/, or use what it has.", file=sys.stderr)
        return 1
    print("ok: no code outside src/libcrypto declares or imports C functions")
    return 0


if __name__ == "__main__":
    sys.exit(main())
