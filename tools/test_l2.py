#!/usr/bin/env python3
"""L2 ablation check under wine (dynamic-wine, smoke only). Run: .venv/bin/python tools/test_l2.py
L1+beacons and L2+beacons run clean: L2 adds stage 1. Under a debugger L2 dies after S1 (verdict anti-analysis-tripped), L1 does not."""
import json, os, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(__file__))
from harness import verdict
from live_run import beacon
from test_l1 import ENV, ROOT, PACKER, wine

with tempfile.TemporaryDirectory() as t:
    dbg = os.path.join(t, "dbgrun.exe")
    subprocess.run(["i686-w64-mingw32-gcc", "-o", dbg, os.path.join(ROOT, "tools/dbgrun.c")], check=True)
    src = os.path.join(ROOT, "corpus/build/hello.exe")
    def run(flags, debugged):
        exe = os.path.join(t, "p" + "".join(flags).replace("-", "") + ".exe")
        if not os.path.exists(exe): subprocess.run([PACKER] + flags + [src, exe, "5a3c91e7"], check=True, capture_output=True)
        cwd = tempfile.mkdtemp(dir=t)
        r = wine(([dbg] if debugged else []) + [exe], cwd)
        return beacon(cwd), r.returncode, r.stdout
    s, rc, out = run(["-b"], False);       assert s == [0, 3, 4] and rc == 0 and "packerlab hello" in out, (s, rc, out)
    s, rc, out = run(["-b", "-a"], False); assert s == [0, 1, 3, 4] and rc == 0 and "packerlab hello" in out, (s, rc, out)
    s, rc, out = run(["-b"], True);        assert s == [0, 3, 4] and rc == 0, (s, rc)
    s, rc, out = run(["-b", "-a"], True);  assert s == [0, 1] and rc != 0 and "packerlab" not in out, (s, rc, out)
    s, rc, out = run(["-b", "-k"], False); assert s == [0, 1, 3, 4] and rc == 0 and "packerlab hello" in out, (s, rc, out)
    s, rc, out = run(["-b", "-k"], True);  assert s == [0, 1] and rc != 0 and "packerlab" not in out, (s, rc, out)
    f = {"dump": "d", "stages": s, "exit_abnormal": rc != 0}
    assert verdict(f) == "anti-analysis-tripped", verdict(f)
print("ok L2 ablation: L1 survives the debugger, L2 trips after S1")
