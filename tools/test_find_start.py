#!/usr/bin/env python3
"""Start finder: exact on our own programs, and one planted example plus one near miss for every other compiler rule. Run: .venv/bin/python tools/test_find_start.py"""
import glob, os, random, shutil, struct, sys, tempfile
import pefile
sys.path.insert(0, os.path.dirname(__file__))
from find_start import find, fix
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
n = 0
for f in sorted(glob.glob(ROOT + "/corpus/build/*.exe") + glob.glob(ROOT + "/corpus/build64/*.exe")):
    pe = pefile.PE(f, fast_load=True); r = find(f); n += 1
    assert r["how"] == "mingw" and r["start_rva"] == pe.OPTIONAL_HEADER.AddressOfEntryPoint, (f, r, pe.get_data(pe.OPTIONAL_HEADER.AddressOfEntryPoint, 48).hex())


def planted(arch, parts):
    """one of our programs with its code replaced by nops, then parts {rva: bytes}"""
    f = f"{ROOT}/corpus/{'build64' if arch == 64 else 'build'}/hello.exe"; b = bytearray(open(f, "rb").read()); pe = pefile.PE(f, fast_load=True); s = pe.sections[0]
    off = s.PointerToRawData - s.VirtualAddress; b[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData] = b"\x90" * s.SizeOfRawData
    for rva, d in parts.items(): b[rva + off:rva + off + len(d)] = d
    if arch == "x": struct.pack_into("<I", b, pe.sections[2].get_file_offset() + 36, 0x60000020)
    with tempfile.NamedTemporaryFile(suffix=".exe") as t:
        t.write(b); t.flush(); return find(t.name)


rel = lambda op, at, to: op + struct.pack("<i", to - at - len(op) - 4)
B = 0x400000; I = lambda v: struct.pack("<I", v)
far = pefile.PE(ROOT + "/corpus/build/hello.exe", fast_load=True).sections[2].VirtualAddress + 16
cookie32, cookie64 = b"\x55\x8B\xEC\xA1" + I(B) + b"\xBF\x4E\xE6\x40\xBB", b"\x48\xBB\x32\xA2\xDF\x2D\x99\x2B\0\0"
msvc32 = rel(b"\xE8", 0x1100, 0x1200) + rel(b"\xE9", 0x1105, 0x1300)
msvc64 = b"\x48\x83\xEC\x28" + rel(b"\xE8", 0x1104, 0x1200) + b"\x48\x83\xC4\x28" + rel(b"\xE9", 0x110D, 0x1300)
old = lambda at, w: b"\x83\xEC\x0C\xC7\x05" + I(B + 0x2000) + I(w) + rel(b"\xE8", at + 13, 0x1200)
stolen = lambda at, to: rel(b"\xE9", at, to) + b"\xCC" * 8 + rel(b"\xE8", at + 13, 0x1200)
new = lambda at, head, st: head + b"\x48\x8B\x05" + I(0x2000) + st + rel(b"\xE8", at + len(head) + 7 + len(st), 0x1200)
frame, zero, one, small = b"\x55\x48\x89\xE5\x48\x83\xEC\x20", b"\xC7\0\0\0\0\0", b"\xC7\0\1\0\0\0", b"\x31\xD2\x89\x10"
delphi = b"\x55\x8B\xEC\x83\xC4\xF0\xB8" + I(B + 0x1400) + rel(b"\xE8", 0x110B, 0x1300)
moved = b"\xC3" + rel(b"\xE9", 0x1100, far) + b"\x01\x02\x03\x04\x05\x8B\xFF\x55\x8B\xEC"
clr = b"\x48\0\0\0\x02\0\x05\0" + I(0x1500) + I(64) + I(1) + I(0x06000007) + bytes(48)
go = b"\x48\x8B\x3C\x24\x48\x8D\x74\x24\x08" + rel(b"\xE9", 0x1209, 0x1300)
for name, arch, good, bad in (
    ("msvc", 32, {0x1100: msvc32, 0x1200: cookie32}, {0x1100: msvc32}),
    ("msvc", 64, {0x1100: msvc64, 0x1200: cookie64}, {0x1100: msvc64}),
    ("mingw", 32, {0x1100: old(0x1100, 0), 0x1120: old(0x1120, 1)}, {0x1100: old(0x1100, 0)}),
    ("mingw", 64, {0x1100: new(0x1100, frame, zero), 0x1130: new(0x1130, frame, one)}, {0x1100: new(0x1100, frame, zero)}),
    ("mingw", 64, {0x1100: new(0x1100, frame[4:], small), 0x1130: new(0x1130, frame[4:], one)}, {0x1100: new(0x1100, frame[4:], small)}),
    ("delphi", 32, {0x1100: delphi, 0x1400: I(40) + I(B + 0x1410)}, {0x1100: delphi, 0x1400: I(0) + I(B + 0x1410)}),
    ("vb6", 32, {0x1100: b"\x68" + I(B + 0x1400) + rel(b"\xE8", 0x1105, 0x10F0), 0x1400: b"VB5!"}, {0x1100: b"\x68" + I(B + 0x1400) + rel(b"\xE8", 0x1105, 0x10F0)}),
    ("go", 64, {0x1100: rel(b"\xE9", 0x1100, 0x1200) + b"\xCC", 0x1200: go}, {0x1100: rel(b"\xE9", 0x1100, 0x1201) + b"\xCC", 0x1200: go}),
    ("msvc-moved", "x", {0x10FF: moved}, {0x10FF: moved[:-5] + b"\x90" * 5}),
    ("mingw-moved", 32, {0x1100: stolen(0x1100, 0x9000), 0x1120: old(0x1120, 1)}, {0x1100: stolen(0x1100, 0x1400), 0x1120: old(0x1120, 1)}),
    ("dotnet", 32, {0x1100: clr, 0x1500: b"BSJB"}, {0x1100: clr})):
    r = planted(arch, good); assert r["how"] == name and r.get("start_rva", r.get("entry_token")) == (0x06000007 if name == "dotnet" else 0x1100), (name, arch, r)
    r = planted(arch, bad); assert r["how"] == "none", (name, "near miss", r)
r = planted(32, {0x1100: msvc32, 0x1200: cookie32, 0x1600: rel(b"\xE8", 0x1600, 0x1200) + rel(b"\xE9", 0x1605, 0x1300)}); assert r["how"] == "ambiguous" and "start_rva" not in r, r
rnd = random.Random(1)
for a in (32, 64): r = planted(a, {0x1000: rnd.randbytes(6000)}); assert r["how"] == "none", r
with tempfile.TemporaryDirectory() as d:   # --fix: a dump whose header points past the start gets the right one back, byte for byte
    for a in ("build", "build64"):
        src, t = f"{ROOT}/corpus/{a}/hello.exe", d + "/x.exe"; shutil.copy(src, t); ep = find(src)["start_rva"]
        assert fix(t, ep + 0x40) == ep and find(t)["start_rva"] == ep and fix(t, ep) == ep + 0x40 and open(t, "rb").read() == open(src, "rb").read()
print(f"ok find_start: exact on {n} programs, --fix repairs a late entry point, every rule finds its planted start and refuses the near miss, two candidates give no answer")
