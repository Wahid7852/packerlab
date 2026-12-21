#!/usr/bin/env python3
"""L5 process hollowing check under wine (dynamic-wine, smoke only). Run: .venv/bin/python tools/test_l5.py
Packs each corpus program with -h, runs the loader under wine, and checks: loader exits 0, beacon stages are
[0, 2, 3, 4] (bent meaning for this layer: 2 APIs resolved, 3 payload written+imports fixed up, 4 child resumed),
and the CHILD's output (captured on inherited stdout) matches the unpacked original's own output exactly."""
import glob, json, os, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(__file__))
from test_l1 import ENV, PACKER, ROOT, run_wine
from live_run import beacon

exes = sorted(glob.glob(os.path.join(ROOT, "corpus/build/*.exe")))
assert len(exes) == 6
with tempfile.TemporaryDirectory(prefix="l5-") as tmp:
    for src in exes:
        name = os.path.basename(src)
        want_rc, want_out = run_wine(src, tempfile.mkdtemp(dir=tmp))

        dst = os.path.join(tmp, name)
        r = subprocess.run([PACKER, "-b", "-h", src, dst, "5a3c91e7"], capture_output=True, text=True, timeout=30)
        assert r.returncode == 0, f"{name}: {r.stderr}"
        info = json.loads(r.stdout); assert info["hollow"] is True, info

        cwd = tempfile.mkdtemp(dir=tmp)
        rc, out = run_wine(dst, cwd, expect=want_out)
        stages = beacon(cwd)
        assert stages == [0, 2, 3, 4], f"{name}: stages {stages}"
        assert (rc, out) == (want_rc, want_out), f"{name}: child behaviour differs, rc {rc} out {out!r} want {want_rc} {want_out!r}"
        print(f"ok {name:12} loader exited 0, child ran the original, stages {stages}")
print("ok L5: process hollowing verified under wine, child output matches the unpacked original")
