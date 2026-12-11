#!/usr/bin/env python3
"""Verdict and scorer checks, no unpacker needed. Run: .venv/bin/python tools/test_harness.py"""
import os, sys
sys.path.insert(0, os.path.dirname(__file__))
from harness import verdict, LABELS
from score import score

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
good = {"text_match": 1.0, "oep_ok": True, "imports": 1.0}
cases = [
    ({"tool_crashed": True}, "tool-crashed"),
    ({"dump": None}, "no-dump"),
    ({"dump": "d", "score": good}, "recovered"),
    ({"dump": "d", "score": dict(good, text_match=0.01)}, "dumped-too-early"),
    ({"dump": "d", "score": dict(good, oep_ok=False)}, "oep-unrecovered"),
    ({"dump": "d", "score": dict(good, oep_bytes_ok=False)}, "oep-bytes-stolen"),
    ({"dump": "d", "score": dict(good, imports=0.3)}, "imports-unrecovered"),
    ({"dump": "d", "score": good, "stages": [0, 1], "exit_abnormal": True}, "anti-analysis-tripped"),
    ({"dump": "d", "score": good, "stages": [0], "exit_abnormal": True}, "sample-crashed"),
    ({"dump": "d", "score": good, "stages": [0, 3], "exit_abnormal": False}, "early-exit"),
    ({"dump": "d", "score": good, "stages": [0, 3, 4]}, "recovered"),
]
for f, want in cases:
    got = verdict(f); assert got == want, (f, got, want)
assert {w for _, w in cases} == set(LABELS), "every label must be exercised"

# scorer sanity: original vs itself is perfect, original vs packed is not
o = os.path.join(ROOT, "corpus/build/hello.exe")
s = score(o, o); assert s["text_match"] == 1.0 and s["oep_ok"] and s["imports"] == 1.0, s
import subprocess, tempfile
with tempfile.TemporaryDirectory() as t:
    p = os.path.join(t, "p.exe"); subprocess.run([os.path.join(ROOT, "build/packer"), o, p, "5a3c91e7"], check=True, capture_output=True)
    s = score(o, p); assert s["text_match"] < 0.05 and not s["oep_ok"] and s["imports"] == 1.0, s
print("ok verdict labels and scorer")
