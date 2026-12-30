#!/usr/bin/env python3
"""Make abi/openssl-manpages.txt from the NAME sections of OpenSSL's man pages.

Usage: openssl-manpages.py OPENSSL4_MAN3 OPENSSL3_MAN3 > abi/openssl-manpages.txt

The arguments are the doc/man3 directories of OpenSSL 4.1.1 and 3.5.10. A name takes the page of
the first directory that has it. Only names that appear in abi/openssl-3.num or abi/openssl-4.num
are written. The output is stored, so admin/matrix.py does not need the OpenSSL sources.
"""

import re
import sys
from pathlib import Path

root = Path(__file__).resolve().parent.parent


def names_from(directory):
    found = {}
    for pod in sorted(Path(directory).glob("*.pod")):
        text = pod.read_text(errors="replace")
        match = re.search(r"=head1 NAME\s*\n(.*?)\n=head1", text, re.S)
        if not match:
            continue
        head = re.split(r"\s-\s", match.group(1).replace("\n", " "), maxsplit=1)[0]
        for name in head.split(","):
            name = name.strip()
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
                found.setdefault(name, pod.stem)
    return found


def exported(path):
    names = set()
    for line in (root / "abi" / path).read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            names.add(line.split()[0])
    return names


def main():
    first, second = sys.argv[1], sys.argv[2]
    pages = names_from(first)
    for name, page in names_from(second).items():
        pages.setdefault(name, page)
    wanted = exported("openssl-3.num") | exported("openssl-4.num")

    print("# OpenSSL manual page of each exported libssl function, from the NAME sections.")
    print("# NAME PAGE. The page is in https://docs.openssl.org/master/man3/PAGE/.")
    print("# Made by admin/openssl-manpages.py. Names with no NAME section are not listed.")
    for name in sorted(wanted):
        if name in pages:
            print(f"{name} {pages[name]}")


if __name__ == "__main__":
    main()
