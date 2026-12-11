#!/usr/bin/env python3.11
"""Score a live_run.py result folder against ground truth and merge `live` pe-sieve rows into results/matrix.json.
Usage: live_ingest.py <live_out_dir> [--matrix results/matrix.json]"""
import json, os, sys, time
sys.path.insert(0, os.path.dirname(__file__))
from harness import verdict, ROOT
from score import score
import pefile

def pick(dumps, base):
    """the dump of the main module: largest .exe in the pe-sieve output. ponytail: pe-sieve names by load address, so no name match is possible"""
    exes = [d.replace("\\", "/") for d in dumps if d.lower().endswith(".exe")]  # raw.json is written on Windows
    return max(exes, key=lambda d: os.path.getsize(os.path.join(base, d))) if exes else None

def rows_from(live_dir):
    raw = json.load(open(os.path.join(live_dir, "raw.json"))); rows = []
    for r in raw["runs"]:
        orig = os.path.join(ROOT, "corpus/build-hold", r["program"]); d = pick(r["dumps"], live_dir)
        path = os.path.join(live_dir, d) if d else None
        f = {"tool_crashed": False, "dump": path, "stages": r["stages"], "exit_abnormal": bool(r["exit_code"])}
        if path:
            try: f["score"] = score(orig, path)
            except pefile.PEFormatError: f["dump"] = None
        f.setdefault("score", None)
        rows.append({"program": r["program"], "layer": r["layer"], "tool": "pe-sieve", "mode": "live", "verdict": verdict(f),
                     "score": f["score"], "stages": r["stages"], "host": raw.get("host", ""),
                     "note": "exited before scan" if r["exited_before_scan"] else "", "seconds": 0,
                     "truth": {"oep_rva": r["oep_rva"], "key": r["key"]}})
    return rows

def main():
    live = sys.argv[1]; mp = sys.argv[sys.argv.index("--matrix") + 1] if "--matrix" in sys.argv else os.path.join(ROOT, "results/matrix.json")
    m = json.load(open(mp)); new = rows_from(live)
    m["rows"] = [x for x in m["rows"] if not (x["mode"] == "live" and x["tool"] == "pe-sieve")] + new
    for x in new:
        m["layers"].setdefault(x["layer"], {"kind": "ours"})  # a live-only layer (e.g. L5) never goes through harness.py
    json.dump(m, open(mp, "w"), indent=1, sort_keys=True); open(mp, "a").write("\n")
    for x in new: print(x["layer"], x["program"], x["verdict"], x["stages"])

if __name__ == "__main__":
    main()
