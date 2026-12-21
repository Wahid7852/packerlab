#!/usr/bin/env python3
"""OEP-aware dumper check under wine (dynamic-wine, smoke only). Run: .venv/bin/python tools/test_oepdump.py
Packs every corpus program with L1..L5, dumps with build/oepdump.exe, scores against the original.
Asserts the OEP is found exactly (oep_ok), code matches and imports are rebuilt (1.0 on every layer). L4 stolen bytes are put back from the trampoline."""
import glob, json, os, shutil, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(__file__))
from score import score
from steal import steal_len
from test_l1 import ENV, PACKER, ROOT, wine

DUMPER = os.path.join(ROOT, "build/oepdump.exe")
LAYERS = (("L1", []), ("L2", ["-a"]), ("L3", ["-i"]), ("L4", ["-m", "-s"]), ("L5", ["-h"]), ("UPX", None))   # UPX: a packer that is not ours
bad = []
with tempfile.TemporaryDirectory(prefix="od-") as t:
    for src in sorted(glob.glob(os.path.join(ROOT, "corpus/build/*.exe"))):
        n = os.path.basename(src)
        for layer, fl in LAYERS:
            if layer == "L4":
                try: fl = fl + [str(steal_len(src))]
                except ValueError: continue
            exe, out = os.path.join(t, f"{layer}_{n}"), os.path.join(t, f"d_{layer}_{n}")
            if layer == "UPX":
                if not shutil.which("upx"): continue
                subprocess.run(["upx", "-q", "--best", src, "-o", exe], check=True, capture_output=True)
            else:
                subprocess.run([PACKER, "-b"] + fl + [src, exe, "5a3c91e7"], check=True, capture_output=True)
            r = wine([DUMPER, exe, out], tempfile.mkdtemp(dir=t))
            try: j = json.loads(r.stdout.strip().splitlines()[-1])
            except Exception: j = {"found": 0}
            s = score(src, out) if j["found"] and os.path.exists(out) else {}
            ok = bool(s) and s["oep_ok"] and s["imports"] >= 1.0 and s["text_match"] == 1.0 and s["oep_bytes_ok"]
            print(f"{'ok ' if ok else 'BAD'} {layer} {n:10} found={j['found']} oep={j.get('oep_rva')} {s and {k: s[k] for k in ('text_match','oep_ok','oep_bytes_ok','imports')}}")
            if not ok: bad.append((layer, n))
assert not bad, bad
print("ok oepdump: OEP found exactly on every L1-L5 and UPX sample under wine")
