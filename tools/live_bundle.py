#!/usr/bin/env python3.11
"""Pack the live corpus (corpus/build-hold) with L1 to L5 + beacons into a folder to copy to the Windows box.
Usage: live_bundle.py [outdir]   (default results/runs/bundle). Writes <outdir>/*.exe and manifest.json.
L5 (hollowing) entries carry layer:"L5" so live_run.py knows to scan the CHILD process it spawns, not the
loader itself: the loader exits right after handoff, same as every real hollowing packer's own carrier."""
import glob, json, os, subprocess, sys
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
from harness import KEY, pack
from steal import steal_len

def main(out):
    os.makedirs(out, exist_ok=True); man = []
    for layer, flags in (("L1", []), ("L2", ["-a"]), ("L3", ["-i"]), ("L4", ["-m", "-s"]), ("L5", ["-h"])):
        for src in sorted(glob.glob(os.path.join(ROOT, "corpus/build-hold/*.exe"))):
            if layer == "L4":
                try:
                    fl = flags + [str(steal_len(src))]
                except ValueError as e:  # no clean relative-free cut at this program's entry point; skip it for L4
                    print(f"L4 {os.path.basename(src)}: skipped, {e}"); continue
            else:
                fl = flags
            n = os.path.basename(src); dst = os.path.join(out, f"{layer}_{n}")
            info = json.loads(subprocess.run([os.path.join(ROOT, "build/packer"), "-b"] + fl + [src, dst, KEY], capture_output=True, text=True, check=True).stdout)
            extra = {k: info[k] for k in ("multilayer", "key2", "stolen_n", "stolen_hex")} if layer != "L5" else {"hollow": True}
            man.append({"program": n, "layer": layer, "file": os.path.basename(dst), "oep_rva": info["oep_rva"], "key": info["key"], "text_len": info["text_len"], **extra})
    for src in sorted(glob.glob(os.path.join(ROOT, "corpus/build-hold/*.exe"))):  # a packer that is not ours: no beacons, no key
        n = os.path.basename(src); info = pack("UPX", src, os.path.join(out, f"UPX_{n}"))
        if info:
            man.append({"program": n, "layer": "UPX", "file": f"UPX_{n}", "oep_rva": info["oep_rva"], "key": None, "text_len": None})
    json.dump(man, open(os.path.join(out, "manifest.json"), "w"), indent=1)
    print(f"{len(man)} packed programs in {out}")

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "results/runs/bundle"))
