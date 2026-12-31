#!/usr/bin/env python3
"""Write src/entry/trace_tables.rs from the trace tables of OpenSSL source trees.

Usage: admin/trace-tables.py SOURCE_DIR [SOURCE_DIR ...] [--out PATH]

Each SOURCE_DIR is an OpenSSL source tree with ssl/t1_trce.c. The tables in that file are read
with their macros resolved from the headers of the same tree (include/ and ssl/). Each row of the
output names the libcrypto versions it applies to, as `since` and `until` (0 means no bound),
so a name that changed between releases has one row for each release.

The output is committed. Run this script again only when the source trees change.
"""

import argparse
import os
import re
import sys

TABLE_RE = re.compile(
    r"static const ssl_trace_tbl (\w+)\[\]\s*=\s*\{(.*?)\n\};", re.S
)
DEFINE_RE = re.compile(r"^[ \t]*#[ \t]*define[ \t]+(\w+)(?:\(\w*\))?[ \t]+(.*?)[ \t]*$", re.M)
TOKEN_RE = re.compile(r'"(?:[^"\\]|\\.)*"|0[xX][0-9a-fA-F]+[uUlL]*|[0-9]+[uUlL]*|\w+|<<|>>|\||\(|\)|\+|-|\S')


def strip_comments(text):
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    return re.sub(r"//[^\n]*", " ", text)


def header_macros(root):
    """Every #define in the headers of the tree, the first one wins."""
    macros = {}
    for base in ("include", "ssl"):
        for dirpath, _, files in os.walk(os.path.join(root, base)):
            for name in sorted(files):
                if not (name.endswith(".h") or name.endswith(".h.in")):
                    continue
                with open(os.path.join(dirpath, name), encoding="latin-1") as f:
                    text = strip_comments(f.read())
                for m in DEFINE_RE.finditer(text):
                    macros.setdefault(m.group(1), m.group(2).strip())
    return macros


class Evaluator:
    """Evaluates the C expressions of the tables: integers, strings, names and | <<."""

    def __init__(self, macros):
        self.macros = macros
        self.cache = {}

    def value(self, expr, depth=0):
        if depth > 20:
            raise ValueError("macro loop at " + expr)
        tokens = TOKEN_RE.findall(expr)
        if not tokens:
            raise ValueError("empty expression")
        # Adjacent string literals and string macros join into one string.
        if all(t.startswith('"') or self.is_string_macro(t) for t in tokens):
            return "".join(
                t[1:-1] if t.startswith('"') else self.resolve(t, depth + 1)
                for t in tokens
            )
        py = []
        for tok in tokens:
            if tok.startswith('"'):
                raise ValueError("string in arithmetic: " + expr)
            if re.fullmatch(r"0[xX][0-9a-fA-F]+[uUlL]*|[0-9]+[uUlL]*", tok):
                py.append(str(int(re.sub(r"[uUlL]+$", "", tok), 0)))
            elif re.fullmatch(r"\w+", tok):
                if tok not in self.macros:
                    raise ValueError("unknown macro " + tok)
                sub = self.resolve(tok, depth + 1)
                if isinstance(sub, str):
                    raise ValueError("string macro used as number: " + tok)
                py.append("(" + str(sub) + ")")
            elif tok in ("<<", ">>", "|", "(", ")", "+", "-"):
                py.append(tok)
            else:
                raise ValueError("unsupported token %r in %r" % (tok, expr))
        result = eval(" ".join(py), {"__builtins__": {}}, {})
        return int(result)

    def is_string_macro(self, tok):
        if not re.fullmatch(r"\w+", tok) or tok not in self.macros:
            return False
        return self.macros[tok].startswith('"')

    def resolve(self, name, depth=0):
        if name not in self.cache:
            self.cache[name] = self.value(self.macros[name], depth)
        return self.cache[name]


def tree_version(root):
    """The (major, minor, patch) of the source tree, from VERSION.dat."""
    values = {}
    with open(os.path.join(root, "VERSION.dat"), encoding="latin-1") as f:
        for line in f:
            if "=" in line:
                key, _, value = line.partition("=")
                values[key.strip()] = value.strip()
    if "MAJOR" not in values or "MINOR" not in values or "PATCH" not in values:
        raise SystemExit("no MAJOR, MINOR and PATCH in " + root)
    return int(values["MAJOR"]), int(values["MINOR"]), int(values["PATCH"])


def read_tables(root):
    path = os.path.join(root, "ssl", "t1_trce.c")
    with open(path, encoding="latin-1") as f:
        text = f.read()
    text = strip_comments(text)
    # Keep the code of the tables. Preprocessor conditions name features that the reference
    # builds have on, so their lines are dropped and their entries kept.
    text = "\n".join(line for line in text.split("\n") if not line.lstrip().startswith("#"))
    evaluator = Evaluator(header_macros(root))
    tables = {}
    for m in TABLE_RE.finditer(text):
        name, body = m.group(1), m.group(2)
        rows = []
        for entry in re.findall(r"\{([^{}]*)\}", body):
            parts = entry.split(",", 1)
            if len(parts) != 2:
                raise SystemExit("bad entry in %s: %r" % (name, entry))
            num = evaluator.value(parts[0].strip())
            label = evaluator.value(parts[1].strip())
            if not isinstance(label, str) or not isinstance(num, int):
                raise SystemExit("bad types in %s: %r" % (name, entry))
            rows.append((num, label))
        tables[name] = rows
    return tables


def rust_name(c_name):
    return re.sub(r"(?<!^)(?=[A-Z])", "_", c_name.replace("_tbl", "")).upper() + "_TBL"


def rust_str(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("sources", nargs="+", help="OpenSSL source trees")
    ap.add_argument("--out", default=os.path.join(os.path.dirname(__file__), "..", "src", "entry", "trace_tables.rs"))
    args = ap.parse_args()

    snapshots = []
    for root in args.sources:
        ver = tree_version(root)
        snapshots.append((ver, read_tables(root)))
    snapshots.sort(key=lambda s: s[0])
    versions = [s[0] for s in snapshots]
    if len(set(versions)) != len(versions):
        raise SystemExit("two source trees with the same version")
    # Each tree gives the lower bound of its rows, in the 0xMNN00PP0 form of OPENSSL_VERSION_NUMBER.
    floors = [(major << 28) | (minor << 20) | (patch << 4) for major, minor, patch in versions]
    names = set()
    for _, tables in snapshots:
        names |= set(tables)
    def since_at(index):
        # A row first seen in this tree was not there in the previous one. If the previous tree is of
        # another minor version, the row may come from any release after it, so the first release
        # of this minor is the bound. Within one minor, the patch level of this tree is the bound.
        if versions[index - 1][:2] != versions[index][:2]:
            return (versions[index][0] << 28) | (versions[index][1] << 20)
        return floors[index]

    def bound_after(index):
        # A change seen in the next tree happened after this one, in that release or later. Across
        # releases of one minor version the next tree's patch level is the bound. Across minors, the
        # first release of the next minor is, since a patch release is not known to have changed.
        nxt = versions[index + 1]
        if nxt[:2] == versions[index][:2]:
            return floors[index + 1]
        return ((nxt[0] << 28) | (nxt[1] << 20))

    out = []
    out.append("//! The names of the trace tables of `ssl/t1_trce.c`, which `trace.rs` prints.")
    out.append("//!")
    out.append("//! Generated by `admin/trace-tables.py` from OpenSSL %s. Do not edit it." % ", ".join("%d.%d.%d" % v for v in versions))
    out.append("//! A row applies when the libcrypto version is at least `since`, and below `until`.")
    out.append("//! 0 means that the row has no bound on that side.")
    out.append("")
    out.append("/// One name in a trace table.")
    out.append("pub(super) struct Row {")
    out.append("    pub(super) num: i32,")
    out.append("    pub(super) name: &'static str,")
    out.append("    pub(super) since: u32,")
    out.append("    pub(super) until: u32,")
    out.append("}")
    out.append("")
    for table in sorted(names, key=lambda n: list(snapshots[-1][1]).index(n) if n in snapshots[-1][1] else 999):
        rows = {}  # (num, label) -> set of snapshot indices
        order = []
        for index in reversed(range(len(snapshots))):
            for num, label in snapshots[index][1].get(table, []):
                key = (num, label)
                if key not in rows:
                    rows[key] = set()
                    order.append(key)
                rows[key].add(index)
        out.append("#[rustfmt::skip]")
        out.append("pub(super) static %s: &[Row] = &[" % rust_name(table))
        count = len(snapshots)
        for key in order:
            present = sorted(rows[key])
            run_start = present[0]
            prev = present[0]
            runs = []
            for i in present[1:] + [None]:
                if i is not None and i == prev + 1:
                    prev = i
                    continue
                runs.append((run_start, prev))
                if i is not None:
                    run_start = prev = i
            for first, last in runs:
                since = 0 if first == 0 else since_at(first)
                until = 0 if last == count - 1 else bound_after(last)
                out.append("    Row { num: %d, name: %s, since: %d, until: %d }," % (key[0], rust_str(key[1]), since, until))
        out.append("];")
        out.append("")
    text = "\n".join(out)
    path = os.path.normpath(args.out)
    with open(path, "w") as f:
        f.write(text)
    print("wrote", path, file=sys.stderr)


if __name__ == "__main__":
    main()
