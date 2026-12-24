#!/usr/bin/env python3
"""Find where a program starts in a dump that lost its entry point (oepdump -w, pe-sieve). Static, never runs anything.
Usage: python -I tools/find_start.py [--fix] <dump.exe>...     Prints one JSON line per file. how = none or ambiguous means no answer, not a guess.
--fix writes the start into the dump's header when the header says something else. Use it on oepdump's debugger dumps too: the debugger only traps pages
it saw being written, so a start on a page the packer's stub also runs from slips past and a later function is reported (6 of 20 blind samples).

Compilers put the same few instructions at the start of every program they build. Each rule below also checks where those instructions lead, so a
match is not only a byte pattern:
  msvc    call X, then jump: X must hold the default security cookie constant, which only __security_init_cookie does
  mingw   sets the app type (0 console, 1 window, must agree with the header's subsystem), then calls. Its twin for the other type must be next to it
  delphi  loads the address of the unit table (a count, then a pointer into the image), then calls
  vb6     pushes the address of the project header ("VB5!"), then calls
  go      one jump to the runtime's first function
  msvc-moved  Themida replaced the msvc start with a jump to itself: right address, code gone
  mingw-moved the same for a mingw start (our own L4 box does it), known by its untouched twin
  dotnet  not a code address: the entry method token from a CLR header whose metadata is really there
A packer that turned the start into its own bytecode leaves nothing to find, and the answer is none."""
import json, re, struct, sys
import pefile

I32 = lambda b, o: struct.unpack_from("<i", b, o)[0]
U32 = lambda b, o: struct.unpack_from("<I", b, o)[0]


def mapped(pe):   # not pefile's own, which leaves the raw file in front of the sections and doubles every match
    size = min(pe.OPTIONAL_HEADER.SizeOfImage, 1 << 28); m = bytearray(size)
    for s in pe.sections:
        d = s.get_data()[:max(0, size - s.VirtualAddress)]; m[s.VirtualAddress:s.VirtualAddress + len(d)] = d
    return bytes(m)


def find(path):
    pe = pefile.PE(path, fast_load=True); b = mapped(pe); n = len(b); x64 = pe.FILE_HEADER.Machine == 0x8664
    base = pe.OPTIONAL_HEADER.ImageBase; gui = pe.OPTIONAL_HEADER.Subsystem == 2; hits, twin = [], []
    inside = lambda r, k=1: 0 <= r and r + k <= n
    cookie = b"\x32\xA2\xDF\x2D\x99\x2B" if x64 else b"\x4E\xE6\x40\xBB"
    rx = rb"(?=\x48\x83\xEC\x28\xE8....\x48\x83\xC4\x28\xE9....)" if x64 else rb"(?=\xE8....\xE9....)"
    for m in re.finditer(rx, b, re.S):
        i = m.start(); c = i + (4 if x64 else 0); j = c + (9 if x64 else 5); call, jmp = c + 5 + I32(b, c + 1), j + 5 + I32(b, j + 1)
        if inside(call, 160) and inside(jmp, 16) and cookie in b[call:call + 160]: hits.append((i, "msvc"))
    # the opening depends on how the runtime was built: with a frame pointer (Ubuntu), without one (Arch), for size (zero through a register)
    rx = rb"(?=((?:\x55\x48\x89\xE5)?\x48\x83\xEC.(?:\xC7\x45\xFC....)?\x48\x8B\x05....(?:\xC7\x00([\0\1])\0\0\0|\x31\xD2\x89\x10))\xE8....)" if x64 else rb"(?=((?:\x83\xEC.)?\xC7\x05....([\0\1])\0\0\0)[\xE8\xE9]....)"
    for m in re.finditer(rx, b, re.S):
        i = m.start(); c = i + len(m.group(1))
        if b[max(0, i - 4):i] == b"\x55\x48\x89\xE5" if x64 else b[i] == 0xC7 and b[max(0, i - 3):i - 1] == b"\x83\xEC": continue   # tail of a longer opening, already counted
        t = c + 5 + I32(b, c + 1)
        if inside(t, 16): twin.append((i, m.group(2) == b"\1", t, c - i))
    for i, w, t, _ in twin:   # both starts are in every mingw program, side by side and leading to the same place. Without the other one it is ordinary code
        if w == gui and any(w != w2 and t == t2 and abs(i - i2) <= 64 for i2, w2, t2, _ in twin): hits.append((i, "mingw"))
    if not x64:
        for m in re.finditer(rb"(?=\x55\x8B\xEC(?:\x83\xC4.|\xB9.\0\0\0\x6A\0\x6A\0\x49\x75\xF9\x51?)(?:[\x53\x56\x57]|\x33\xC0|\x89\x45.){0,8}\xB8(....)\xE8....)", b, re.S):
            t = struct.unpack("<I", m.group(1))[0] - base
            if inside(t, 8) and 0 < U32(b, t) < 5000 and inside(U32(b, t + 4) - base, 8): hits.append((m.start(), "delphi"))
        for m in re.finditer(rb"(?=\x68(....)\xE8..\xFF\xFF)", b, re.S):
            t = struct.unpack("<I", m.group(1))[0] - base
            if inside(t, 4) and b[t:t + 4] == b"VB5!": hits.append((m.start(), "vb6"))
    else:
        for m in re.finditer(rb"\x48\x8B\x3C\x24\x48\x8D\x74\x24\x08\xE9", b):   # Go: the start is one jump to this
            hits += [(k.start(), "go") for k in re.finditer(rb"(?=\xE9....\xCC)", b, re.S) if k.start() + 5 + I32(b, k.start() + 1) == m.start()]
    # Themida can take the msvc start out and leave a jump into its own section, then junk up to the old length (10 bytes, 18 in 64-bit). The address
    # is still the start, the code is gone. The function before it has just ended and another one, or padding, begins right after.
    size, first = (18 if x64 else 10), pe.sections[0]; end = first.VirtualAddress + first.Misc_VirtualSize
    # A packer that steals the first instructions of a mingw start leaves a jump out of the code there. The unused twin next to it is still whole: it
    # gives the length of the opening and the place both lead to.
    for i, w, t, k in twin:
        for c in range(max(k, i - 64), min(i + 64, n - 5)):
            if w != gui and c != i + k and b[c] in b"\xE8\xE9" and c + 5 + I32(b, c + 1) == t and b[c - k] == 0xE9 and not first.VirtualAddress <= c - k + 5 + I32(b, c - k + 1) < end: hits.append((c - k, "mingw-moved"))
    code = [(q.VirtualAddress, q.VirtualAddress + q.Misc_VirtualSize) for q in pe.sections[1:] if q.Characteristics & 0x20000000]
    for m in re.finditer(rb"(?<=[\xC3\xCC])\xE9(?=....)", b[:end], re.S):
        i = m.start(); t = i + 5 + I32(b, i + 1); after = b[i + size:i + size + 5]
        if any(l <= t < h for l, h in code) and (after[:2] == b"\xCC\xCC" or after == b"\x8B\xFF\x55\x8B\xEC") and b"\xCC\xCC" not in b[i + 5:i + size]: hits.append((i, "msvc-moved"))
    for m in re.finditer(rb"\x48\0\0\0\x02\0\x05\0", b):
        i = m.start()
        if not inside(i, 72): continue
        md, size, flags, tok = struct.unpack_from("<4I", b, i + 8)
        if inside(md, 32) and b[md:md + 4] == b"BSJB" and tok >> 24 == 6 and tok & 0xFFFFFF: hits.append((tok, "dotnet"))
    hits = sorted(set(hits)); pe.close()
    if any(h == "dotnet" for _, h in hits): hits = [x for x in hits if x[1] == "dotnet"]   # native matches in a .NET image are the packer's or a helper's
    if any(not h.endswith("-moved") for _, h in hits): hits = [x for x in hits if not x[1].endswith("-moved")]   # weakest rules, only when nothing else answers
    r = {"how": hits[0][1] if len(hits) == 1 else "ambiguous" if hits else "none", "matches": len(hits)}
    if len(hits) == 1: r["entry_token" if hits[0][1] == "dotnet" else "start_rva"] = hits[0][0]
    return r


def fix(path, start):   # returns the entry point the header had before
    with open(path, "r+b") as f:
        f.seek(0x3C); at = struct.unpack("<I", f.read(4))[0] + 40; f.seek(at); was = struct.unpack("<I", f.read(4))[0]
        if was != start: f.seek(at); f.write(struct.pack("<I", start))
    return was


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if a != "--fix"]
    if not args: sys.exit(__doc__)
    for p in args:
        try:
            r = find(p)
            if "--fix" in sys.argv and "start_rva" in r: was = fix(p, r["start_rva"]); r.update(entry_was=was, fixed=was != r["start_rva"])
        except Exception as e: r = {"how": "none", "error": type(e).__name__}
        print(json.dumps({"file": p, **r}))
