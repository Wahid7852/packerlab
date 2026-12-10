#!/usr/bin/env python3
"""Checks ground truth on the built corpus. Run: .venv/bin/python tools/test_groundtruth.py"""
import glob, hashlib, os, subprocess, sys
sys.path.insert(0, os.path.dirname(__file__))
from groundtruth import extract

root = os.path.join(os.path.dirname(__file__), "..")
exes = sorted(glob.glob(os.path.join(root, "corpus/build/*.exe")))
assert len(exes) == 6, f"expected 6 corpus exes, got {len(exes)} (run corpus/build.sh)"

by = {}
for p in exes:
    g = extract(p); by[g["file"]] = g
    assert g["arch"] == "x86" and not g["is_dll"], g["file"]
    assert g["oep_section"] == ".text", (g["file"], g["oep_section"])
    assert g["import_count"] > 0 and "kernel32.dll" in g["imports"], g["file"]
    assert all(len(s["sha256"]) == 64 for s in g["sections"])
    assert g["sha256"] == hashlib.sha256(open(p, "rb").read()).hexdigest()

assert by["tls.exe"]["directories"]["tls"], "tls.exe must have a TLS directory"
assert by["res.exe"]["directories"]["resources"], "res.exe must have resources"
# note: mingw CRT adds a TLS directory to every exe, so tls presence does not separate tls.exe from the rest
assert all(g["directories"]["tls"] for g in by.values())
assert by["gui.exe"]["subsystem"] == 2 and by["hello.exe"]["subsystem"] == 3

# rebuild must give identical hashes (ground truth stays valid across rebuilds)
before = {k: v["sha256"] for k, v in by.items()}
subprocess.run([os.path.join(root, "corpus/build.sh")], check=True, capture_output=True)
for p in exes:
    g = extract(p)
    assert g["sha256"] == before[g["file"]], f"{g['file']} not reproducible"
print(f"ok: {len(exes)} programs, ground truth consistent, builds reproducible")
