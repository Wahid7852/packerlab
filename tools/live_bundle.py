#!/usr/bin/env python3.11
"""Pack the live corpus (corpus/build-hold) with L1 + beacons into a folder to copy to the Windows box.
Usage: live_bundle.py [outdir]   (default results/runs/bundle). Writes <outdir>/*.exe and manifest.json."""
import glob, json, os, subprocess, sys
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
from harness import KEY

def main(out):
    os.makedirs(out, exist_ok=True); man = []
    for src in sorted(glob.glob(os.path.join(ROOT, "corpus/build-hold/*.exe"))):
        n = os.path.basename(src); dst = os.path.join(out, "L1_" + n)
        info = json.loads(subprocess.run([os.path.join(ROOT, "build/packer"), "-b", src, dst, KEY], capture_output=True, text=True, check=True).stdout)
        man.append({"program": n, "layer": "L1", "file": os.path.basename(dst), "oep_rva": info["oep_rva"], "key": info["key"], "text_len": info["text_len"]})
    json.dump(man, open(os.path.join(out, "manifest.json"), "w"), indent=1)
    print(f"{len(man)} packed programs in {out}")

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "results/runs/bundle"))
