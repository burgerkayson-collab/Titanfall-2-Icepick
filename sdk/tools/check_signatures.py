#!/usr/bin/env python3
"""
check_signatures.py - audit TTF2SDK's byte-pattern signatures against real game DLLs.

TTF2SDK finds every engine/client/server function it hooks by scanning the game's DLLs
for a byte pattern. When the game's binaries change, patterns stop matching and the SDK
refuses to start. This tool reads the patterns straight out of the SDK source and scans
*your* installed game files, so you can see exactly which ones are broken, without
launching the game.

It does the same thing the SDK does at startup (ModuleScan::Scan): first match in address
order wins. It additionally reports how many matches exist, because a pattern that now
matches more than once may be silently resolving to the wrong function.

Usage:
    python check_signatures.py --game-dir "C:\\Program Files (x86)\\Steam\\steamapps\\common\\Titanfall2"
    python check_signatures.py --game-dir <dir> --sdk-src ..\\TTF2SDK --json report.json

Exit status: 0 = every pattern found exactly once, 1 = something missing or ambiguous,
2 = usage / file problem.

Only reads files. Never modifies the game or the SDK.
"""

import argparse
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

# Constructors in the SDK that register a byte pattern.
#   Per-module:  SigScanFunc / HookedFunc          ("module.dll", "sig", "mask")
#   Shared:      SharedSigFunc / SharedHookedFunc  ("sig", "mask")  -> client.dll AND server.dll
PER_MODULE_KINDS = ("SigScanFunc", "HookedFunc")
SHARED_KINDS = ("SharedSigFunc", "SharedHookedFunc")
SHARED_MODULES = ("client.dll", "server.dll")

# Below this many fixed (non-wildcard) bytes a pattern is very likely to match many places.
WEAK_FIXED_BYTES = 8


# --------------------------------------------------------------------------------------
# C source parsing
# --------------------------------------------------------------------------------------

def decode_c_string(body):
    """Decode the inside of a C string literal (without quotes) to bytes."""
    out = bytearray()
    i = 0
    simple = {"n": 10, "r": 13, "t": 9, "0": 0, "\\": 92, '"': 34, "'": 39, "a": 7, "b": 8, "f": 12, "v": 11}
    while i < len(body):
        c = body[i]
        if c != "\\":
            out.extend(c.encode("latin-1"))
            i += 1
            continue
        i += 1
        if i >= len(body):
            raise ValueError("dangling backslash in string literal")
        c = body[i]
        if c == "x":
            # The SDK writes every byte as \xHH followed by a backslash or the closing quote,
            # so two digits is exact. (MSVC itself also stops at two.)
            j = i + 1
            digits = ""
            while j < len(body) and len(digits) < 2 and body[j] in "0123456789abcdefABCDEF":
                digits += body[j]
                j += 1
            if not digits:
                raise ValueError("\\x with no hex digits")
            out.append(int(digits, 16))
            i = j
        elif c in simple:
            out.append(simple[c])
            i += 1
        else:
            raise ValueError("unsupported escape \\%s" % c)
    return bytes(out)


STRING_LITERAL = re.compile(r'"((?:[^"\\\n]|\\.)*)"')


def _skip_balanced(text, pos, open_ch, close_ch):
    """text[pos] == open_ch. Return index just past the matching close_ch (or -1)."""
    depth = 0
    i = pos
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i + 1
        elif ch == '"':
            m = STRING_LITERAL.match(text, i)
            if m:
                i = m.end()
                continue
        i += 1
    return -1


DECL = re.compile(r"\b(SigScanFunc|HookedFunc|SharedSigFunc|SharedHookedFunc)\s*<")
IDENT = re.compile(r"\s*([A-Za-z_]\w*)\s*\(")
STRING_SEQ = re.compile(r'\s*((?:"(?:[^"\\\n]|\\.)*"\s*)+)')
COMMENT = re.compile(r"//[^\n]*|/\*.*?\*/", re.S)


def _strip_comments(text):
    # Replace with spaces so offsets/line numbers stay stable.
    return COMMENT.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)


def _join_literals(seq_text):
    """Adjacent string literals concatenate in C."""
    return "".join(m.group(1) for m in STRING_LITERAL.finditer(seq_text))


def parse_signatures(src_dir):
    """Return a list of dicts: name, kind, modules, sig(bytes), mask(str), file, line."""
    found = []
    for path in sorted(Path(src_dir).glob("*.cpp")):
        raw = path.read_text(encoding="utf-8", errors="replace")
        text = _strip_comments(raw)
        for m in DECL.finditer(text):
            kind = m.group(1)
            lt = m.end() - 1
            after_tmpl = _skip_balanced(text, lt, "<", ">")
            if after_tmpl < 0:
                continue
            idm = IDENT.match(text, after_tmpl)
            if not idm:
                continue  # not a variable declaration with constructor args
            name = idm.group(1)
            open_paren = idm.end() - 1
            close = _skip_balanced(text, open_paren, "(", ")")
            if close < 0:
                continue
            args = text[open_paren + 1 : close - 1]
            # Split into string-literal arguments (each may be several concatenated literals).
            literals = []
            pos = 0
            while True:
                sm = STRING_SEQ.match(args, pos)
                if not sm:
                    break
                literals.append(_join_literals(sm.group(1)))
                pos = sm.end()
                comma = re.compile(r"\s*,").match(args, pos)
                if comma:
                    pos = comma.end()
                else:
                    break

            line = raw.count("\n", 0, m.start()) + 1
            try:
                if kind in PER_MODULE_KINDS:
                    if len(literals) != 3:
                        continue
                    module, sig_s, mask = literals
                    modules = [module.lower()]
                else:
                    if len(literals) != 2:
                        continue
                    sig_s, mask = literals
                    modules = list(SHARED_MODULES)
                sig = decode_c_string(sig_s)
            except ValueError as e:
                print("warning: %s:%d (%s): %s" % (path.name, line, name, e), file=sys.stderr)
                continue
            found.append(
                {"name": name, "kind": kind, "modules": modules, "sig": sig, "mask": mask,
                 "file": path.name, "line": line}
            )
    return found


# Interface lookups: SourceInterface members initialised like  m_x("engine.dll", "VEngineServer022")
IFACE = re.compile(r'\(\s*"([A-Za-z0-9_]+\.dll)"\s*,\s*"([A-Za-z][A-Za-z0-9_]*)"\s*\)')


def parse_interfaces(src_dir):
    out = []
    seen = set()
    for path in sorted(Path(src_dir).glob("*.cpp")):
        raw = path.read_text(encoding="utf-8", errors="replace")
        text = _strip_comments(raw)
        for m in IFACE.finditer(text):
            key = (m.group(1).lower(), m.group(2))
            if key in seen:
                continue
            seen.add(key)
            out.append({"module": key[0], "interface": key[1], "file": path.name,
                        "line": raw.count("\n", 0, m.start()) + 1})
    return out


# --------------------------------------------------------------------------------------
# PE reading / scanning
# --------------------------------------------------------------------------------------

class PEImage:
    """Minimal PE64 reader exposing sections (RVA, raw bytes)."""

    def __init__(self, path):
        self.path = Path(path)
        self.data = self.path.read_bytes()
        d = self.data
        if len(d) < 0x40 or d[:2] != b"MZ":
            raise ValueError("not a PE file (no MZ header)")
        pe = struct.unpack_from("<I", d, 0x3C)[0]
        if d[pe : pe + 4] != b"PE\0\0":
            raise ValueError("not a PE file (bad PE signature)")
        machine, nsec, timestamp, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", d, pe + 4)
        self.machine = machine
        self.timestamp = timestamp
        opt = pe + 24
        magic = struct.unpack_from("<H", d, opt)[0]
        self.is64 = magic == 0x20B
        self.size_of_image = struct.unpack_from("<I", d, opt + 56)[0]
        sec_off = opt + opt_size
        self.sections = []
        for i in range(nsec):
            o = sec_off + 40 * i
            name = d[o : o + 8].rstrip(b"\0").decode("latin-1")
            vsize, rva, rawsize, rawptr = struct.unpack_from("<IIII", d, o + 8)
            raw = d[rawptr : rawptr + min(rawsize, vsize if vsize else rawsize)]
            self.sections.append({"name": name, "rva": rva, "raw": raw})

    def sha256(self):
        return hashlib.sha256(self.data).hexdigest()

    def scan(self, sig, mask):
        """All match RVAs, in ascending address order (as ModuleScan walks the image)."""
        n = len(mask)
        if n == 0 or len(sig) < n:
            return []
        parts = []
        for i in range(n):
            parts.append(re.escape(sig[i : i + 1]) if mask[i] != "?" else b".")
        # Lookahead so overlapping matches are counted too.
        rx = re.compile(b"(?=(" + b"".join(parts) + b"))", re.S)
        hits = []
        for s in self.sections:
            for m in rx.finditer(s["raw"]):
                hits.append(s["rva"] + m.start())
        hits.sort()
        return hits

    def contains_ascii(self, text):
        return text.encode("ascii") in self.data


def find_dll(game_dir, name, explicit_dirs):
    for d in explicit_dirs:
        p = Path(d) / name
        if p.is_file():
            return p
    cands = [p for p in Path(game_dir).rglob("*") if p.is_file() and p.name.lower() == name.lower()]
    # Prefer the retail x64 build directories if there are several copies.
    cands.sort(key=lambda p: (0 if "x64_retail" in str(p).lower() else 1, len(str(p))))
    return cands[0] if cands else None


# --------------------------------------------------------------------------------------
# Reporting
# --------------------------------------------------------------------------------------

def fixed_bytes(mask):
    return sum(1 for c in mask if c != "?")


def hexs(b, mask=None, limit=None):
    toks = []
    for i, x in enumerate(b[: len(mask)] if mask else b):
        toks.append("??" if mask and mask[i] == "?" else "%02X" % x)
    s = " ".join(toks)
    return s if not limit or len(s) <= limit else s[: limit - 3] + "..."


def run(args):
    sdk_src = Path(args.sdk_src)
    if not sdk_src.is_dir():
        print("error: SDK source folder not found: %s" % sdk_src, file=sys.stderr)
        return 2
    game_dir = Path(args.game_dir)
    if not game_dir.is_dir():
        print("error: game folder not found: %s" % game_dir, file=sys.stderr)
        return 2

    sigs = parse_signatures(sdk_src)
    ifaces = parse_interfaces(sdk_src)
    if not sigs:
        print("error: found no signatures in %s - is --sdk-src the TTF2SDK source folder?" % sdk_src,
              file=sys.stderr)
        return 2

    needed = sorted({m for s in sigs for m in s["modules"]} | {i["module"] for i in ifaces})
    images, missing_files = {}, []
    for mod in needed:
        p = find_dll(game_dir, mod, args.dll_dir or [])
        if p is None:
            missing_files.append(mod)
            continue
        try:
            images[mod] = PEImage(p)
        except Exception as e:  # noqa: BLE001
            print("error: could not read %s: %s" % (p, e), file=sys.stderr)
            return 2

    print("Game folder: %s" % game_dir)
    print("SDK source : %s  (%d signatures, %d interface lookups)\n" % (sdk_src, len(sigs), len(ifaces)))
    print("Module files")
    for mod in needed:
        img = images.get(mod)
        if img is None:
            print("  %-26s NOT FOUND under game folder" % mod)
        else:
            print("  %-26s %s  %s  sha256:%s" % (mod, "x64" if img.is64 else "x86?", img.path.relative_to(game_dir)
                                                if game_dir in img.path.parents else img.path, img.sha256()[:16]))
    print()

    results = []
    for s in sigs:
        for mod in s["modules"]:
            r = {"name": s["name"], "kind": s["kind"], "module": mod, "file": "%s:%d" % (s["file"], s["line"]),
                 "length": len(s["mask"]), "fixed_bytes": fixed_bytes(s["mask"]),
                 "pattern": hexs(s["sig"], s["mask"]), "matches": None, "first_rva": None, "status": None}
            if len(s["sig"]) < len(s["mask"]):
                r["status"] = "MALFORMED"
            elif mod not in images:
                r["status"] = "NO_MODULE"
            else:
                hits = images[mod].scan(s["sig"], s["mask"])
                r["matches"] = len(hits)
                if hits:
                    r["first_rva"] = "0x%X" % hits[0]
                r["status"] = "NOT_FOUND" if not hits else ("OK" if len(hits) == 1 else "AMBIGUOUS")
                if r["status"] == "OK" and r["fixed_bytes"] < WEAK_FIXED_BYTES:
                    r["status"] = "OK_WEAK"
            results.append(r)

    iface_results = []
    for i in ifaces:
        img = images.get(i["module"])
        present = None if img is None else img.contains_ascii(i["interface"])
        iface_results.append({"module": i["module"], "interface": i["interface"],
                              "file": "%s:%d" % (i["file"], i["line"]),
                              "status": "NO_MODULE" if img is None else ("OK" if present else "MISSING")})

    order = {"NOT_FOUND": 0, "MALFORMED": 1, "NO_MODULE": 2, "AMBIGUOUS": 3, "OK_WEAK": 4, "OK": 5}
    results.sort(key=lambda r: (order[r["status"]], r["module"], r["name"]))
    print("%-10s %-24s %-44s %-8s %s" % ("STATUS", "MODULE", "NAME", "MATCHES", "FIRST RVA / SOURCE"))
    print("-" * 110)
    for r in results:
        if r["status"] == "OK" and not args.verbose:
            continue
        print("%-10s %-24s %-44s %-8s %s" % (r["status"], r["module"], r["name"],
                                              "-" if r["matches"] is None else r["matches"],
                                              r["first_rva"] or r["file"]))
        if r["status"] in ("NOT_FOUND", "AMBIGUOUS", "MALFORMED", "OK_WEAK") and args.show_patterns:
            print("           pattern: %s" % hexs_trunc(r["pattern"]))
    bad_if = [i for i in iface_results if i["status"] != "OK"]
    for i in bad_if:
        print("%-10s %-24s interface %-34s %s" % (i["status"], i["module"], i["interface"], i["file"]))

    counts = {}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    total = len(results)
    print("\nSummary: %d signature checks: %s" % (total, ", ".join("%d %s" % (v, k) for k, v in
                                                                   sorted(counts.items(), key=lambda kv: order[kv[0]]))))
    print("         %d interface lookups: %d ok, %d not ok" % (len(iface_results), len(iface_results) - len(bad_if), len(bad_if)))
    if missing_files:
        print("         missing game files: %s" % ", ".join(missing_files))

    broken = counts.get("NOT_FOUND", 0) + counts.get("MALFORMED", 0) + counts.get("NO_MODULE", 0)
    amb = counts.get("AMBIGUOUS", 0)
    print()
    if broken == 0 and amb == 0 and not bad_if and not missing_files:
        print("RESULT: every pattern resolves to exactly one location. Signatures are NOT the problem;")
        print("        look at the launcher / injection / struct layouts instead.")
        if counts.get("OK_WEAK"):
            print("        (%d pattern(s) are very short - they resolved uniquely here but are fragile.)" % counts["OK_WEAK"])
    else:
        print("RESULT: %d pattern(s) no longer match, %d match more than once." % (broken, amb))
        print("        The SDK will refuse to start until these are re-derived for this game build.")

    if args.json:
        Path(args.json).write_text(json.dumps({"signatures": results, "interfaces": iface_results,
                                               "missing_files": missing_files}, indent=2), encoding="utf-8")
        print("Wrote %s" % args.json)
    return 0 if (broken == 0 and amb == 0 and not bad_if and not missing_files) else 1


def hexs_trunc(s, limit=150):
    return s if len(s) <= limit else s[: limit - 3] + "..."


def main(argv=None):
    here = Path(__file__).resolve().parent
    ap = argparse.ArgumentParser(description="Audit TTF2SDK signatures against real Titanfall 2 DLLs.")
    ap.add_argument("--game-dir", required=True, help="Titanfall2 install folder (the one containing Titanfall2.exe)")
    ap.add_argument("--sdk-src", default=str(here.parent / "TTF2SDK"), help="TTF2SDK source folder (default: ../TTF2SDK)")
    ap.add_argument("--dll-dir", action="append", help="extra folder to look for game DLLs first (repeatable)")
    ap.add_argument("--verbose", "-v", action="store_true", help="also list patterns that matched exactly once")
    ap.add_argument("--show-patterns", action="store_true", help="print the byte pattern for each problem entry")
    ap.add_argument("--json", metavar="FILE", help="write a machine-readable report")
    return run(ap.parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
