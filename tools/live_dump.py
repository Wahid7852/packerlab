#!/usr/bin/env python
"""WINDOWS SIDE. Stdlib only. Runs oepdump.exe over each sample of a bundle (L1 to L5) (the dumper launches the sample itself as a debuggee,
dumps at the tail jump, kills it), writes raw_dump.json plus the dumps. No scoring here, live_ingest.py does that on Linux.
Usage: python live_dump.py <bundle_dir> <oepdump.exe> [out_dir]
L5: the dumper follows the hollowed child. Host run is for our own benign corpus only, real malware goes in the sandbox."""
import json, os, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_run import beacon

def main():
    bundle, dumper = sys.argv[1], os.path.abspath(sys.argv[2]); out = sys.argv[3] if len(sys.argv) > 3 else "dump_out"
    os.makedirs(out, exist_ok=True); rows = []
    for e in json.load(open(os.path.join(bundle, "manifest.json"))):
        cwd = tempfile.mkdtemp(prefix="pld-"); dst = os.path.join(out, e["file"] + ".dump.exe")
        r = {"program": e["program"], "layer": e["layer"], "file": e["file"], "oep_rva": e["oep_rva"], "key": e["key"], "dump": None, "result": None, "rc": None}
        try:
            p = subprocess.run([dumper, os.path.abspath(os.path.join(bundle, e["file"])), os.path.abspath(dst)], cwd=cwd, capture_output=True, text=True, timeout=60)
            r["rc"] = p.returncode
            if p.stdout.strip(): r["result"] = json.loads(p.stdout.strip().splitlines()[-1])
        except (subprocess.TimeoutExpired, ValueError):
            r["rc"] = -1
        if r["result"] and r["result"]["found"] and os.path.exists(dst): r["dump"] = os.path.basename(dst)
        r["stages"] = beacon(cwd); rows.append(r)
        print(e["file"], "rc", r["rc"], "stages", r["stages"], r["result"], flush=True)
    json.dump({"host": os.environ.get("COMPUTERNAME", ""), "runs": rows}, open(os.path.join(out, "raw_dump.json"), "w"), indent=1)

if __name__ == "__main__":
    main()
