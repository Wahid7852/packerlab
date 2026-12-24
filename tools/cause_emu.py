#!/usr/bin/env python3.11
"""Why unipacker fails on the boxes: the same box with one thing changed. `stop` hands it the known entry point as the place to dump, UPX-notls is the
same program with its TLS directory cleared before packing. Usage: cause_emu.py <out.json>"""
import collections, glob, json, os, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
import pefile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import harness as h
from score import score
from steal import steal_len
CASES = {"L1": "default wx stop", "L2": "default wx stop", "L3": "default wx stop", "L4": "default wx stop", "L4-layer": "wx stop", "L4-stolen": "wx stop", "UPX": "default wx stop", "UPX-notls": "default wx",
         "MPRESS": "default wx stop", "PETITE": "default wx stop"}

def go(a):
    layer, src, c = a; n = os.path.basename(src)
    with tempfile.TemporaryDirectory() as w:
        p, o = os.path.join(w, "p.exe"), os.path.join(w, "o.exe")
        if layer == "UPX-notls":
            q = pefile.PE(src); t = q.OPTIONAL_HEADER.DATA_DIRECTORY[9]; t.VirtualAddress = t.Size = 0; src = os.path.join(w, "s.exe"); q.write(src)
        if layer.startswith("L4-"):
            f = ["-m"] if layer == "L4-layer" else ["-s", str(steal_len(src))]
            i = json.loads(subprocess.run([os.path.join(h.ROOT, "build/packer"), *f, src, p, h.KEY], capture_output=True, text=True, check=True).stdout)
        else: i = h.pack(layer.split("-")[0], src, p)
        if i is None: return None
        subprocess.run([os.path.join(h.ROOT, ".venv/bin/python"), "-I", os.path.join(h.ROOT, "tools/uni_api.py"), p, o, c if c != "stop" else f"stop={i['oep_rva']:x}"], capture_output=True, timeout=300)
        s = score(src, o) if os.path.exists(o) else None
        return {"program": n, "layer": layer, "variant": "u_" + c, "mode": "emulated", "score": s, "verdict": h.verdict({"dump": s and o, "score": s})}

if __name__ == "__main__":
    J = [(l, s, c) for l, cs in CASES.items() for c in cs.split() for s in sorted(glob.glob(os.path.join(h.ROOT, "corpus/build-hold/*.exe")))]
    with ThreadPoolExecutor(6) as x: R = [r for r in x.map(go, J) if r]
    T = collections.defaultdict(collections.Counter)
    for r in R: T[r["variant"], r["layer"]][r["verdict"]] += 1
    for (v, l), c in T.items(): print(f"{v:16} {l:9}", dict(c))
    json.dump(R, open(sys.argv[1], "w"))
