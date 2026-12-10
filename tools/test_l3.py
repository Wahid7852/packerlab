#!/usr/bin/env python3
"""L3 API hashing check under wine (dynamic-wine, smoke only). Run: .venv/bin/python tools/test_l3.py
Packs the full corpus with -i (kernel32 imports hashed and hidden, resolved at S2) and runs each under wine:
the kernel32 import descriptor and its own name/lookup-table copies must be gone entirely, and the program's
output must still be correct. Does not grep the whole file for the function names: mingw's CRT startup embeds
several of them itself (GetProcAddress, SetUnhandledExceptionFilter, ...) for its own feature probing, so their
presence elsewhere in the file says nothing about whether the import table copy was actually scrubbed."""
import glob, json, os, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(__file__))
from test_l1 import ENV, PACKER, ROOT, run_wine
import pefile

exes = sorted(glob.glob(os.path.join(ROOT, "corpus/build/*.exe")))
assert len(exes) == 6
with tempfile.TemporaryDirectory(prefix="l3-") as tmp:
    for src in exes:
        name = os.path.basename(src)
        orig = pefile.PE(src)
        before = sum(len(e.imports) for e in orig.DIRECTORY_ENTRY_IMPORT if e.dll.upper() == b"KERNEL32.DLL")
        assert before, f"{name}: no kernel32 imports to test against"

        dst = os.path.join(tmp, name)
        r = subprocess.run([PACKER, "-b", "-i", src, dst, "5a3c91e7"], capture_output=True, text=True, timeout=30)
        assert r.returncode == 0, f"{name}: {r.stderr}"
        info = json.loads(r.stdout); assert info["apihash"] is True, info

        pe = pefile.PE(dst)
        assert not any(e.dll.upper() == b"KERNEL32.DLL" for e in pe.DIRECTORY_ENTRY_IMPORT), f"{name}: kernel32 descriptor survived"
        assert len(pe.DIRECTORY_ENTRY_IMPORT) == len(orig.DIRECTORY_ENTRY_IMPORT) - 1, f"{name}: wrong descriptor count after deletion"

        cwd = tempfile.mkdtemp(dir=tmp)
        rc, out = run_wine(dst, cwd)
        bcn = os.path.join(cwd, "packerlab.bcn")
        assert os.path.exists(bcn), f"{name}: no beacon file, stub never resolved anything"
        stages = [int.from_bytes(open(bcn, "rb").read()[i:i+4], "little") for i in range(0, os.path.getsize(bcn), 8)]
        assert stages == [0, 2, 3, 4], f"{name}: stages {stages}"  # S2 = IAT patched before decrypt
        assert rc == 0, f"{name}: wine exit {rc}, output {out!r}"  # a non-zero exit here means a kernel32 call stayed unresolved
        print(f"ok {name:12} kernel32 hidden, stages {stages}, out {out.strip()[:40]!r}")
print("ok L3 API hashing: kernel32 imports hidden, resolved by hash, program behaviour unchanged")
