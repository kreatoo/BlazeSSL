#!/usr/bin/env python3
"""Check that a libssl shared object matches BlazeSSL's ABI contract.

The ELF file is parsed directly (no readelf/objdump dependency).  The ABI line
is selected from the DT_SONAME (libssl.so.3 or libssl.so.4), and the expected
export list is read from abi/openssl-3.num or abi/openssl-4.num.
"""

import argparse
import os
import re
import struct
import sys
from pathlib import Path

# ELF constants
ELF_CLASS_32 = 1
ELF_CLASS_64 = 2
ELF_DATA_2LSB = 1
ELF_DATA_2MSB = 2

SHT_DYNAMIC = 6
SHT_DYNSYM = 11
SHT_GNU_VERDEF = 0x6FFFFFFD
SHT_GNU_VERNEED = 0x6FFFFFFE
SHT_GNU_VERSYM = 0x6FFFFFFF

DT_NULL = 0
DT_NEEDED = 1
DT_SONAME = 14

STB_LOCAL = 0
STB_GLOBAL = 1
STB_WEAK = 2
STB_GNU_UNIQUE = 10

STV_DEFAULT = 0
STV_PROTECTED = 3

SHN_UNDEF = 0
SHN_ABS = 0xFFF1
SHN_XINDEX = 0xFFFF

VER_NDX_LOCAL = 0
VER_NDX_GLOBAL = 1
VERSYM_HIDDEN = 0x8000


class ElfError(Exception):
    pass


def _cstr(table, offset, what):
    if offset < 0 or offset >= len(table):
        raise ElfError(
            "%s string offset %d is outside the string table" % (what, offset)
        )
    end = table.find(b"\0", offset)
    if end < 0:
        end = len(table)
    return table[offset:end].decode("utf-8", "replace")


class ElfFile:
    def __init__(self, data):
        self.data = data
        if len(data) < 16 or data[:4] != b"\x7fELF":
            raise ElfError("not an ELF file")
        ei_class = data[4]
        ei_data = data[5]
        if ei_class not in (ELF_CLASS_32, ELF_CLASS_64):
            raise ElfError("unsupported ELF class %d" % ei_class)
        if ei_data not in (ELF_DATA_2LSB, ELF_DATA_2MSB):
            raise ElfError("unsupported ELF byte order %d" % ei_data)
        self.bits = 32 if ei_class == ELF_CLASS_32 else 64
        self.endian = "<" if ei_data == ELF_DATA_2LSB else ">"

        if self.bits == 64:
            hdr_fmt = self.endian + "HHIQQQIHHHHHH"
            self._ehdr_size = 64
            sh_fmt = self.endian + "IIQQQQIIQQ"
            self._shdr_size = 64
            self._sym_fmt = self.endian + "IBBHQQ"
            self._sym_size = 24
            self._dyn_fmt = self.endian + "qQ"
            self._dyn_size = 16
        else:
            hdr_fmt = self.endian + "HHIIIIIHHHHHH"
            self._ehdr_size = 52
            sh_fmt = self.endian + "IIIIIIIIII"
            self._shdr_size = 40
            self._sym_fmt = self.endian + "IIIBBH"
            self._sym_size = 16
            self._dyn_fmt = self.endian + "iI"
            self._dyn_size = 8

        hdr_size = struct.calcsize(hdr_fmt)
        if len(data) < hdr_size:
            raise ElfError("truncated ELF header")
        (
            self.e_type,
            self.e_machine,
            self.e_version,
            self.e_entry,
            self.e_phoff,
            self.e_shoff,
            self.e_flags,
            self.e_ehsize,
            self.e_phentsize,
            self.e_phnum,
            self.e_shentsize,
            self.e_shnum,
            self.e_shstrndx,
        ) = struct.unpack_from(hdr_fmt, data, 16)

        self.sections = []
        if self.e_shoff == 0:
            return
        if self.e_shentsize < self._shdr_size:
            raise ElfError("invalid section header size %d" % self.e_shentsize)
        if self.e_shoff > len(data):
            raise ElfError("section header table is outside the file")

        # Handle extended section numbering (SHN_XINDEX / e_shnum == 0).
        shnum = self.e_shnum
        shstrndx = self.e_shstrndx
        if shnum == 0 or shstrndx == SHN_XINDEX:
            if self.e_shoff + self.e_shentsize > len(data):
                raise ElfError("truncated first section header")
            s0 = struct.unpack_from(sh_fmt, data, self.e_shoff)
            if shnum == 0:
                shnum = s0[5]
            if shstrndx == SHN_XINDEX:
                shstrndx = s0[6]

        limit = self.e_shoff + shnum * self.e_shentsize
        if limit > len(data):
            raise ElfError("section header table is truncated")
        for i in range(shnum):
            off = self.e_shoff + i * self.e_shentsize
            vals = struct.unpack_from(sh_fmt, data, off)
            self.sections.append(
                {
                    "index": i,
                    "name_off": vals[0],
                    "type": vals[1],
                    "flags": vals[2],
                    "addr": vals[3],
                    "offset": vals[4],
                    "size": vals[5],
                    "link": vals[6],
                    "info": vals[7],
                    "addralign": vals[8],
                    "entsize": vals[9],
                }
            )
        self.shstrndx = shstrndx

        # Parse dynamic section for SONAME and NEEDED entries.
        dyn = self._section_of_type(SHT_DYNAMIC, ".dynamic")
        dynstr = self._string_table(dyn["link"], ".dynamic")
        self.soname = None
        self.needed = []
        if dyn["offset"] + dyn["size"] > len(data):
            raise ElfError(".dynamic section is truncated")
        entsize = dyn["entsize"] or self._dyn_size
        if entsize < self._dyn_size:
            raise ElfError("invalid .dynamic entry size %d" % dyn["entsize"])
        pos = 0
        while pos + entsize <= dyn["size"]:
            tag, val = struct.unpack_from(self._dyn_fmt, data, dyn["offset"] + pos)
            pos += entsize
            if tag == DT_NULL:
                break
            if tag == DT_NEEDED:
                self.needed.append(_cstr(dynstr, val, "DT_NEEDED"))
            elif tag == DT_SONAME:
                self.soname = _cstr(dynstr, val, "DT_SONAME")

        # Parse symbol table, versym, verdef and verneed.
        self.dynsym_section = self._section_of_type(SHT_DYNSYM, ".dynsym")
        symstr = self._string_table(self.dynsym_section["link"], ".dynsym")
        self.verdefs = self._parse_verdef(self._optional_section(SHT_GNU_VERDEF))
        self.verneeds = self._parse_verneed(self._optional_section(SHT_GNU_VERNEED))
        self._parse_symbols(symstr)

    def _section_of_type(self, sh_type, label):
        for sec in self.sections:
            if sec["type"] == sh_type:
                return sec
        raise ElfError("missing %s section" % label)

    def _optional_section(self, sh_type):
        for sec in self.sections:
            if sec["type"] == sh_type:
                return sec
        return None

    def _string_table(self, index, what):
        if index <= 0 or index >= len(self.sections):
            raise ElfError(
                "%s has invalid string table section index %d" % (what, index)
            )
        sec = self.sections[index]
        end = sec["offset"] + sec["size"]
        if end > len(self.data):
            raise ElfError("%s string table is truncated" % what)
        return self.data[sec["offset"] : end]

    def _section_bytes(self, sec, label):
        if sec["offset"] + sec["size"] > len(self.data):
            raise ElfError("%s section is truncated" % label)
        return self.data[sec["offset"] : sec["offset"] + sec["size"]]

    def _parse_verdef(self, sec):
        if sec is None:
            return {}
        buf = self._section_bytes(sec, ".gnu.version_d")
        dynstr = self._string_table(sec["link"], ".gnu.version_d")
        defs = {}
        pos = 0
        limit = len(buf)
        guard = 0
        while pos < limit:
            guard += 1
            if guard > 100000:
                raise ElfError("malformed .gnu.version_d section")
            if pos + 20 > limit:
                raise ElfError("truncated .gnu.version_d entry")
            vd_version, vd_flags, vd_ndx, vd_cnt, vd_hash, vd_aux, vd_next = (
                struct.unpack_from(self.endian + "HHHHIII", buf, pos)
            )
            if vd_version != 1:
                raise ElfError(
                    "unsupported version definition revision %d" % vd_version
                )
            if vd_cnt:
                aux_off = pos + vd_aux
                if aux_off + 4 > limit:
                    raise ElfError("truncated .gnu.version_d auxiliary entry")
                vda_name = struct.unpack_from(self.endian + "I", buf, aux_off)[0]
                defs[vd_ndx & 0x7FFF] = _cstr(dynstr, vda_name, "version definition")
            if vd_next == 0:
                break
            if pos + vd_next <= pos or pos + vd_next > limit:
                raise ElfError("invalid .gnu.version_d next offset")
            pos += vd_next
        return defs

    def _parse_verneed(self, sec):
        if sec is None:
            return {}
        buf = self._section_bytes(sec, ".gnu.version_r")
        dynstr = self._string_table(sec["link"], ".gnu.version_r")
        needs = {}
        pos = 0
        limit = len(buf)
        guard = 0
        while pos < limit:
            guard += 1
            if guard > 100000:
                raise ElfError("malformed .gnu.version_r section")
            if pos + 16 > limit:
                raise ElfError("truncated .gnu.version_r entry")
            vn_version, vn_cnt, vn_file, vn_aux, vn_next = struct.unpack_from(
                self.endian + "HHIII", buf, pos
            )
            if vn_version != 1:
                raise ElfError("unsupported version need revision %d" % vn_version)
            file_name = _cstr(dynstr, vn_file, "version need file")
            aux_pos = pos + vn_aux
            count = 0
            while count < vn_cnt:
                count += 1
                if aux_pos + 16 > limit:
                    raise ElfError("truncated .gnu.version_r auxiliary entry")
                vna_hash, vna_flags, vna_other, vna_name, vna_next = struct.unpack_from(
                    self.endian + "IHHII", buf, aux_pos
                )
                version_name = _cstr(dynstr, vna_name, "version need")
                needs[vna_other & 0x7FFF] = (version_name, file_name)
                if vna_next == 0:
                    if count < vn_cnt:
                        raise ElfError("truncated .gnu.version_r auxiliary chain")
                    break
                if aux_pos + vna_next <= aux_pos or aux_pos + vna_next > limit:
                    raise ElfError("invalid .gnu.version_r auxiliary next offset")
                aux_pos += vna_next
            if vn_next == 0:
                break
            if pos + vn_next <= pos or pos + vn_next > limit:
                raise ElfError("invalid .gnu.version_r next offset")
            pos += vn_next
        return needs

    def _parse_symbols(self, symstr):
        sec = self.dynsym_section
        buf = self._section_bytes(sec, ".dynsym")
        entsize = sec["entsize"] or self._sym_size
        if entsize < self._sym_size:
            raise ElfError("invalid .dynsym entry size %d" % sec["entsize"])
        count = sec["size"] // entsize
        versym_sec = self._optional_section(SHT_GNU_VERSYM)
        versyms = None
        if versym_sec is not None:
            vbuf = self._section_bytes(versym_sec, ".gnu.version")
            if len(vbuf) < count * 2:
                raise ElfError(".gnu.version section is shorter than .dynsym")
            versyms = struct.unpack_from(self.endian + "%dH" % count, vbuf, 0)

        self.exports = {}
        self.imports = []
        for i in range(count):
            pos = i * entsize
            if self.bits == 64:
                st_name, st_info, st_other, st_shndx, st_value, st_size = (
                    struct.unpack_from(self._sym_fmt, buf, pos)
                )
            else:
                st_name, st_value, st_size, st_info, st_other, st_shndx = (
                    struct.unpack_from(self._sym_fmt, buf, pos)
                )
            if st_name == 0:
                continue
            name = _cstr(symstr, st_name, "symbol")
            if not name:
                continue
            binding = st_info >> 4
            visibility = st_other & 0x3
            ver_index = versyms[i] if versyms is not None else VER_NDX_GLOBAL
            ver_low = ver_index & 0x7FFF
            if st_shndx == SHN_UNDEF:
                version = None
                source = None
                if ver_low >= 2 and ver_low in self.verneeds:
                    version, source = self.verneeds[ver_low]
                elif ver_low >= 2:
                    version = "<unknown version index %d>" % ver_low
                self.imports.append((name, version, source, binding))
            else:
                if binding not in (STB_GLOBAL, STB_WEAK, STB_GNU_UNIQUE):
                    continue
                if visibility not in (STV_DEFAULT, STV_PROTECTED):
                    continue
                if ver_low == VER_NDX_LOCAL:
                    continue
                if ver_low == VER_NDX_GLOBAL:
                    version = None
                else:
                    version = self.verdefs.get(ver_low)
                    if version is None:
                        version = "<unknown version index %d>" % ver_low
                # GNU ld emits an ABS symbol for each version definition
                # (e.g. "OPENSSL_3.2.0"); it is not an exported function.
                if st_shndx == SHN_ABS and name == version:
                    continue
                self.exports.setdefault(name, []).append(version)


# Prefixes of libcrypto functions that OpenSSL 3.0 does not have (HPKE is from OpenSSL 3.2).
ABI4_ONLY_IMPORT_PREFIXES = ("OSSL_HPKE_",)

_NUM_LINE_RE = re.compile(r"^\s*([^\s#]+)\s+(\d+)\s+([0-9_]+)\s+(\S.*?)\s*$")


def parse_num(path):
    entries = []
    with open(path, "r", encoding="utf-8") as f:
        for line_no, raw in enumerate(f, 1):
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                continue
            m = _NUM_LINE_RE.match(raw)
            if not m:
                raise ValueError(
                    "%s:%d: malformed .num line: %r" % (path, line_no, raw.rstrip("\n"))
                )
            name, ordinal, version, rest = m.groups()
            kind, _, flags = rest.partition("::")
            if kind not in ("EXIST", "NOEXIST"):
                raise ValueError(
                    "%s:%d: unknown .num entry kind %r" % (path, line_no, kind)
                )
            tag_part = ""
            if flags.startswith("FUNCTION"):
                # FUNCTION: or FUNCTION:TAG[,TAG...]
                tag_part = flags[len("FUNCTION") :].lstrip(":")
            else:
                tag_part = flags
            tags = [t for t in tag_part.split(",") if t]
            entries.append(
                {
                    "name": name,
                    "ordinal": int(ordinal),
                    "version": version,
                    "node": "OPENSSL_" + version.replace("_", "."),
                    "exist": kind == "EXIST",
                    "tags": tags,
                }
            )
    return entries


def version_tuple(name):
    # OpenSSL version nodes are OPENSSL_<major>.<minor>.<patch>.
    if not name.startswith("OPENSSL_"):
        return None
    parts = name[len("OPENSSL_") :].split(".")
    if not parts or any(not p.isdigit() for p in parts):
        return None
    nums = tuple(int(p) for p in parts)
    if len(nums) < 3:
        nums = nums + (0,) * (3 - len(nums))
    return nums


def basename(name):
    return os.path.basename(name)


def check(path, reference):
    errors = []
    try:
        data = path.read_bytes()
    except OSError as e:
        return ["cannot read file: %s" % e]
    try:
        elf = ElfFile(data)
    except ElfError as e:
        return ["invalid ELF file: %s" % e]

    soname = elf.soname
    if soname not in ("libssl.so.3", "libssl.so.4"):
        if not soname:
            return ["wrong SONAME: missing (expected libssl.so.3 or libssl.so.4)"]
        return ["wrong SONAME: %s (expected libssl.so.3 or libssl.so.4)" % soname]
    abi = "3" if soname.endswith(".3") else "4"
    # libcrypto functions that OpenSSL 3.0 lacks. libssl.so.3 must not import them: the code that
    # uses them is built only for the 4 ABI, see `ossl_abi` in build.rs.
    if abi == "3":
        for name, _version, _source, _binding in elf.imports:
            if name.startswith(ABI4_ONLY_IMPORT_PREFIXES):
                errors.append("libssl.so.3 imports %s, which OpenSSL 3.0 lacks" % name)

    num_path = Path(__file__).resolve().parent.parent / "abi" / ("openssl-%s.num" % abi)
    try:
        num_entries = parse_num(num_path)
    except (OSError, ValueError) as e:
        return ["cannot load %s: %s" % (num_path, e)]

    exist = {e["name"]: e for e in num_entries if e["exist"]}
    noexist = {e["name"]: e for e in num_entries if not e["exist"]}

    # 1. Self-dependency.
    for need in elf.needed:
        base = basename(need)
        if base == "libssl.so" or base.startswith("libssl.so."):
            errors.append(
                "libssl is listed among its own dependencies: DT_NEEDED %s" % need
            )

    # 2. Exports must be exactly the EXIST entries of the .num file, at the
    #    corresponding version node.
    relaxed_missing = []
    for name in sorted(exist):
        entry = exist[name]
        expected = entry["node"]
        actual = elf.exports.get(name)
        if not actual:
            if reference and entry["tags"]:
                relaxed_missing.append(name)
                continue
            errors.append("missing export: %s (expected version %s)" % (name, expected))
            continue
        bad = [v for v in actual if v != expected]
        if bad:
            found = ", ".join(
                sorted(set("<unversioned>" if v is None else v for v in bad))
            )
            errors.append(
                "wrong version node for %s: expected %s, found %s"
                % (name, expected, found)
            )

    for name in sorted(elf.exports):
        if name in exist:
            continue
        versions = ", ".join(
            sorted(set("<unversioned>" if v is None else v for v in elf.exports[name]))
        )
        if name in noexist:
            errors.append(
                "unexpected export: %s (marked NOEXIST in %s; exported at %s)"
                % (name, num_path.name, versions)
            )
        else:
            errors.append(
                "unexpected export: %s (not in %s; exported at %s)"
                % (name, num_path.name, versions)
            )

    # 3. libcrypto imports must not require a node newer than the line's floor.
    #    Reference mode checks the ABI surface of a distribution library:
    #    distributions build libssl against their own contemporaneous
    #    libcrypto (e.g. Debian 13's 3.5 libssl needs OPENSSL_3.0.3..3.4.0),
    #    so the BlazeSSL-only import floor is not enforced there.
    if not reference:
        floor = (3, 0, 0) if abi == "3" else (4, 0, 0)
        floor_name = "OPENSSL_%d.%d.%d" % floor
        for name, version, source, binding in elf.imports:
            if source is None or not basename(source).startswith("libcrypto.so"):
                continue
            if version is None:
                continue
            if version.startswith("<unknown"):
                errors.append(
                    "cannot determine version of libcrypto symbol %s imported from %s"
                    % (name, source)
                )
                continue
            vt = version_tuple(version)
            if vt is None:
                errors.append(
                    "libcrypto symbol %s is required at unrecognised version %s (from %s)"
                    % (name, version, source)
                )
                continue
            if vt > floor:
                # Report per symbol so the precise requirement is visible.
                errors.append(
                    "libcrypto symbol %s requires %s from %s, newer than %s"
                    % (name, version, source, floor_name)
                )

    return errors, abi, len(exist), len(relaxed_missing), num_path


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Check a libssl ELF shared object against BlazeSSL's .num ABI contract."
    )
    ap.add_argument("path", type=Path, help="path to libssl.so.3 or libssl.so.4")
    ap.add_argument(
        "--reference",
        action="store_true",
        help="allow missing exports whose .num line has a build-option tag "
        "(for checking distribution libraries)",
    )
    args = ap.parse_args(argv)

    result = check(args.path, args.reference)
    if isinstance(result, list):
        for msg in result:
            print("abi-check: %s: %s" % (args.path, msg), file=sys.stderr)
        return 1
    errors, abi, expected, relaxed, num_path = result
    if errors:
        for msg in errors:
            print("abi-check: %s: %s" % (args.path, msg), file=sys.stderr)
        print(
            "abi-check: FAILED (%d problem%s)"
            % (len(errors), "" if len(errors) == 1 else "s"),
            file=sys.stderr,
        )
        return 1
    extra = ""
    if args.reference and relaxed:
        extra = " (%d tagged export%s absent, libcrypto import floor not checked)" % (
            relaxed,
            "" if relaxed == 1 else "s",
        )
    elif args.reference:
        extra = " (reference mode, libcrypto import floor not checked)"
    print(
        "abi-check: %s: OK: libssl.so.%s, %d/%d exports match %s%s"
        % (args.path, abi, expected - relaxed, expected, num_path.name, extra)
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
