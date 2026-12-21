#!/usr/bin/env python
"""WINDOWS SIDE. Stdlib only. Runs mal_unpack (hasherezade) over each sample of a bundle: it launches the sample itself, scans until
something unpacks, dumps and kills it. Writes raw.json in live_run.py's shape, so live_ingest.py scores it.
Usage: python live_mal.py <bundle_dir> <mal_unpack.exe> <out_dir>
Host run is for our own benign corpus only, real malware goes in the sandbox."""
import json, os, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_run import beacon

def main():
    bundle, tool, out = sys.argv[1], os.path.abspath(sys.argv[2]), os.path.abspath(sys.argv[3]); os.makedirs(out, exist_ok=True); rows = []
    for e in json.load(open(os.path.join(bundle, "manifest.json"))):
        cwd = tempfile.mkdtemp(prefix="plm-"); dumps = os.path.join(out, e["file"] + ".dumps"); os.makedirs(dumps, exist_ok=True)
        r = {"program": e["program"], "layer": e["layer"], "file": e["file"], "oep_rva": e["oep_rva"], "key": e["key"],
             "exited_before_scan": False, "exit_code": None, "sieve_rc": None, "dumps": []}
        try:
            p = subprocess.run([tool, "/exe", os.path.abspath(os.path.join(bundle, e["file"])), "/dir", dumps, "/timeout", "5000", "/imp", "1"],
                               cwd=cwd, env=dict(os.environ, PACKERLAB_HOLD="1"), capture_output=True, timeout=120)
            r["sieve_rc"] = p.returncode
        except subprocess.TimeoutExpired:
            r["sieve_rc"] = -1
        for root, _, fs in os.walk(dumps):
            r["dumps"] += [os.path.relpath(os.path.join(root, f), out) for f in fs if f.lower().endswith((".exe", ".dll"))]
        subprocess.run(["taskkill", "/IM", e["file"], "/F"], capture_output=True)
        r["stages"] = beacon(cwd); rows.append(r)
        print(e["file"], "rc", r["sieve_rc"], "stages", r["stages"], "dumps", len(r["dumps"]), flush=True)
    json.dump({"host": os.environ.get("COMPUTERNAME", ""), "tool": "mal_unpack", "runs": rows}, open(os.path.join(out, "raw.json"), "w"), indent=1)

if __name__ == "__main__":
    main()
