#!/usr/bin/env python3.11
"""Boxes for live_cause.py: L1 to L4, L4 split into its two tricks, UPX, and the MPRESS and Petite boxes from results/runs/ext. Usage: cause_bundle.py <outdir>"""
import glob, json, os, shutil, subprocess, sys
import pefile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from harness import KEY, ROOT, pack
from steal import steal_len

out = sys.argv[1]; os.makedirs(out, exist_ok=True); man = []
for src in sorted(glob.glob(os.path.join(ROOT, "corpus/build-hold/*.exe"))):
    n = os.path.basename(src); o = pefile.PE(src); cut = str(steal_len(src))
    oep, iat = o.OPTIONAL_HEADER.AddressOfEntryPoint, [i.address - o.OPTIONAL_HEADER.ImageBase for d in o.DIRECTORY_ENTRY_IMPORT for i in d.imports]
    for layer, flags in (("L1", []), ("L2", ["-a"]), ("L3", ["-i"]), ("L4", ["-m", "-s", cut]), ("L4-layer", ["-m"]), ("L4-stolen", ["-s", cut]), ("UPX", None), ("MPRESS", None), ("PETITE", None)):
        dst = os.path.join(out, f"{layer}_{n}")
        if flags is None:
            if pack(layer, src, dst) is None: continue   # MPRESS refuses one program
        else: subprocess.run([os.path.join(ROOT, "build/packer"), "-b", *flags, src, dst, KEY], check=True, capture_output=True)
        man.append({"program": n, "layer": layer, "file": os.path.basename(dst), "oep_rva": oep, "iat": iat})
json.dump(man, open(os.path.join(out, "manifest.json"), "w")); print(len(man), "boxes in", out)
