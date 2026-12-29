#!/usr/bin/env python3
"""List which libssl and libcrypto functions packaged programs import.

usage: scan-programs.py debian|arch OUT.json [--limit-mb N]

Downloads every package in the distribution that depends on OpenSSL, reads the ELF files inside
without running them, and records the imported symbols with their version nodes. Needs Python 3.14
or later (for zstd) and only the standard library.
"""

import concurrent.futures as cf, gzip, io, json, lzma, re, struct, sys, tarfile, urllib.request

DEB = "https://deb.debian.org/debian/"
ARCH = "https://geo.mirror.pkgbuild.com/"
WANT = re.compile(r"^lib(ssl|crypto)\.so\.(\d+)$")


def get(url):
    for attempt in range(3):
        try:
            with urllib.request.urlopen(
                urllib.request.Request(url, headers={"User-Agent": "blazessl-scan"}),
                timeout=120,
            ) as r:
                return r.read()
        except Exception as e:
            err = e
    raise err


def elf_imports(b):
    if len(b) < 64 or b[:4] != b"\x7fELF" or b[4] != 2 or b[5] != 1:
        return None
    (shoff,) = struct.unpack_from("<Q", b, 40)
    shentsize, shnum = struct.unpack_from("<HH", b, 58)
    if not shoff or shoff + shnum * shentsize > len(b):
        return None
    secs = [
        struct.unpack_from("<IIQQQQIIQQ", b, shoff + i * shentsize)
        for i in range(shnum)
    ]
    by = {}
    for s in secs:
        by.setdefault(s[1], s)
    if 6 not in by or 11 not in by:
        return None
    text = lambda s: b[s[4] : s[4] + s[5]]

    def cstr(t, o):
        return t[o : t.index(b"\0", o)].decode("latin-1")

    dyn = by[6]
    ds = text(secs[dyn[6]])
    needed = []
    for o in range(0, dyn[5] - 15, 16):
        tag, val = struct.unpack_from("<qQ", b, dyn[4] + o)
        if tag == 0:
            break
        if tag == 1:
            needed.append(cstr(ds, val))
    if not any(WANT.match(n) for n in needed):
        return None
    vers = {}
    if 0x6FFFFFFE in by:
        vn = by[0x6FFFFFFE]
        vb = text(vn)
        vs = text(secs[vn[6]])
        p = 0
        while True:
            _, cnt, f, aux, nxt = struct.unpack_from("<HHIII", vb, p)
            lib = cstr(vs, f)
            q = p + aux
            for _ in range(cnt):
                _, _, other, name, anext = struct.unpack_from("<IHHII", vb, q)
                vers[other & 0x7FFF] = (lib, cstr(vs, name))
                q += anext
            if not nxt:
                break
            p += nxt
    sy = by[11]
    st = text(secs[sy[6]])
    vt = text(by[0x6FFFFFFF]) if 0x6FFFFFFF in by else None
    out = {"needed": [n for n in needed if WANT.match(n)], "imports": {}}
    for i in range(sy[5] // 24):
        nm, info, other, shndx, _, _ = struct.unpack_from("<IBBHQQ", b, sy[4] + i * 24)
        if shndx or not nm or vt is None:
            continue
        v = vers.get(struct.unpack_from("<H", vt, i * 2)[0] & 0x7FFF)
        if v and WANT.match(v[0]):
            out["imports"].setdefault(v[0], {})[cstr(st, nm)] = v[1]
    return out


def members(kind, data):
    if kind == "debian":
        p = 8
        while p < len(data):
            name = data[p : p + 16].decode().strip()
            size = int(data[p + 48 : p + 58])
            body = data[p + 60 : p + 60 + size]
            p += 60 + size + (size & 1)
            if name.startswith("data.tar"):
                yield tarfile.open(fileobj=io.BytesIO(body), mode="r:*")
    else:
        yield tarfile.open(fileobj=io.BytesIO(data), mode="r:*")


def scan(job):
    kind, pkg, ver, url = job
    try:
        found = {}
        for tar in members(kind, get(url)):
            for m in tar:
                if m.isfile() and m.size > 64:
                    f = tar.extractfile(m)
                    head = f.read(4)
                    if head == b"\x7fELF":
                        r = elf_imports(head + f.read())
                        if r:
                            found[m.name.lstrip("./")] = r
        return pkg, {"version": ver, "files": found}
    except Exception as e:
        return pkg, {"version": ver, "error": repr(e)[:200]}


def jobs(kind):
    if kind == "debian":
        for para in (
            lzma.decompress(get(DEB + "dists/trixie/main/binary-amd64/Packages.xz"))
            .decode()
            .split("\n\n")
        ):
            d = dict(
                re.findall(
                    r"^(Package|Version|Depends|Pre-Depends|Filename|Size): (.*)$",
                    para,
                    re.M,
                )
            )
            if (
                re.search(
                    r"\blibssl3t64\b",
                    d.get("Depends", "") + "," + d.get("Pre-Depends", ""),
                )
                and "-dbg" not in d["Package"]
            ):
                yield int(d["Size"]), (
                    kind,
                    d["Package"],
                    d["Version"],
                    DEB + d["Filename"],
                )
    else:
        for repo in ("core", "extra"):
            db = tarfile.open(
                fileobj=io.BytesIO(get(f"{ARCH}{repo}/os/x86_64/{repo}.db")), mode="r:*"
            )
            for m in db:
                if m.name.endswith("/desc"):
                    t = db.extractfile(m).read().decode()
                    g = lambda k: (
                        re.search(rf"%{k}%\n(.*?)(\n\n|$)", t, re.S) or [None, ""]
                    )[1].split("\n")
                    if any(
                        re.match(r"(openssl|libcrypto\.so|libssl\.so)\b", x)
                        for x in g("DEPENDS")
                    ):
                        yield int(g("CSIZE")[0]), (
                            kind,
                            g("NAME")[0],
                            g("VERSION")[0],
                            f"{ARCH}{repo}/os/x86_64/{g('FILENAME')[0]}",
                        )


if __name__ == "__main__":
    kind, out = sys.argv[1:3]
    cap = int(sys.argv[4]) * 1_000_000 if len(sys.argv) > 4 else 80_000_000
    js = sorted(jobs(kind))
    keep = [j for s, j in js if s <= cap]
    print(
        kind,
        "packages",
        len(js),
        "total MB",
        sum(s for s, _ in js) // 10**6,
        "scanning",
        len(keep),
        flush=True,
    )
    res = {}
    with cf.ProcessPoolExecutor(4) as ex:
        for i, (p, r) in enumerate(ex.map(scan, keep, chunksize=2)):
            res[p] = r
            if i % 100 == 0:
                print(i, flush=True)
    json.dump(
        {"skipped_large": [j[1] for s, j in js if s > cap], "packages": res},
        open(out, "w"),
    )
    print(
        kind,
        "SCAN_DONE",
        len(res),
        "errors",
        sum("error" in r for r in res.values()),
        flush=True,
    )
