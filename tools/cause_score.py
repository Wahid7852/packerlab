#!/usr/bin/env python3.11
"""Score a live_cause.py folder against the originals. A failure has a tested cause when its control still fails and the run with one change does not.
Usage: cause_score.py <folder> [<cause_emu.json> results/causes.json]   (the last two write the rows)"""
import collections, json, os, sys
from concurrent.futures import ProcessPoolExecutor
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from harness import verdict, ROOT
from score import score

def variants():
    """VARIANTS from live_cause.py, which cannot be imported here because it needs Windows"""
    import ast
    n = next(x for x in ast.parse(open(os.path.join(ROOT, "tools/live_cause.py")).read()).body if isinstance(x, ast.Assign) and getattr(x.targets[0], "id", "") == "VARIANTS")
    return ast.literal_eval(n.value)

def one(a):
    d, r = a; o = os.path.join(ROOT, "corpus/build-hold", r["program"]); best = None
    if r["dumps"]:  # the main module is the largest .exe of the last scan
        last = max(m for _, _, m in r["dumps"]); f = max((x for x in r["dumps"] if x[2] > last - 1), key=lambda x: x[1])[0]
        best = score(o, os.path.join(d, f.replace("\\", "/")))
    s = None if r["layer"] in ("UPX", "MPRESS", "PETITE") else r.get("stages", [])
    return {k: r[k] for k in ("program", "layer", "variant")} | {"mode": "live", "scans": len(r["dumps"]), "score": best, "verdict": verdict({"dump": best and True, "score": best, "stages": s})}

if __name__ == "__main__":
    d = sys.argv[1]; raw = json.load(open(os.path.join(d, "raw_cause.json")))
    with ProcessPoolExecutor(6) as x: R = list(x.map(one, [(d, r) for r in raw["runs"]], chunksize=8))
    T = collections.defaultdict(collections.Counter)
    for r in R: T[r["variant"], r["layer"]][r["verdict"]] += 1
    for (v, l), c in T.items(): print(f"{v:16} {l:9}", dict(c))
    if len(sys.argv) > 3:
        out = {"host": raw["host"], "variants": {v: {"tool": t, "control": c, "flags": f, "entry_fixed": bool(e), "trampolines_undone": e == 2} for v, (t, c, f, e) in variants().items()},
               "rows": R + json.load(open(sys.argv[2]))}
        json.dump(out, open(sys.argv[3], "w"), indent=1, sort_keys=True); open(sys.argv[3], "a").write("\n")
