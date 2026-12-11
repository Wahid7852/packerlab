#!/usr/bin/env python3.11
"""Print the base result: one packed sample, three dumps, scored against ground truth. Real files from the live runs, nothing typed by hand.
Usage: base_result.py [layer] [program]   (default L3 hello.exe)"""
import glob, json, os, subprocess, sys
sys.path.insert(0, os.path.dirname(__file__))
from score import score
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
layer, prog = (sys.argv[1:3] + ["L3", "hello.exe"][len(sys.argv) - 1:])[:2] if len(sys.argv) > 1 else ("L3", "hello.exe")
orig = os.path.join(ROOT, "corpus/build-hold", prog); name = f"{layer}_{prog}"
sieve = glob.glob(os.path.join(ROOT, "results/runs/live", name + ".dumps/*/*" + prog))
sieve = [f for f in sieve if f.lower().endswith(".exe") or "." not in os.path.basename(f)[-4:]]
files = [("packed file as shipped", os.path.join(ROOT, "results/runs/bundle", name)),
         ("pe-sieve /imp 1 (live)", sieve[0] if sieve else None),
         ("oepdump (live)", os.path.join(ROOT, "results/runs/dump", name + ".dump.exe"))]
t = score(orig, orig)
print(f"sample {name}   ground truth: oep rva {t['orig_oep_rva']:#x}, {t['imports_orig']} imports\n")
print(f"{'tool':26}{'entry rva':>11}{'code match':>12}{'oep bytes':>11}{'imports':>10}")
for label, f in files:
    if not f or not os.path.exists(f): print(f"{label:26}  missing"); continue
    s = score(orig, f)
    print(f"{label:26}{s['dump_oep_rva']:>#11x}{s['text_match']:>12.2f}{'ok' if s['oep_bytes_ok'] else 'wrong':>11}{s['imports']:>10.2f}")
