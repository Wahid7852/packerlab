#!/usr/bin/env python
"""WINDOWS SIDE. Stdlib only. Runs each packed sample from a bundle, reads its beacon file and exit state, runs pe-sieve on the
live process, writes raw.json plus the dumps. No scoring here, live_ingest.py does that on Linux.
Usage: python live_run.py <bundle_dir> <pe-sieve32.exe> [out_dir]   (x86 samples, so the 32-bit pe-sieve)
Host run is for our own benign corpus only. Never feed this real malware: that goes in the sandbox."""
import json, os, struct, subprocess, sys, tempfile, time

WAIT = 5.0   # seconds a sample gets to reach its hold or exit
SIEVE = ["/imp", "1", "/quiet"]   # pe-sieve flags, edit here if your build differs. ponytail: unverified on this host

def beacon(cwd):
    p = os.path.join(cwd, "packerlab.bcn")
    d = open(p, "rb").read() if os.path.exists(p) else b""
    return [struct.unpack_from("<II", d, i)[0] for i in range(0, len(d) - 7, 8)]

def run_one(bundle, e, out):
    cwd = tempfile.mkdtemp(prefix="pl-"); dumps = os.path.join(out, e["file"] + ".dumps"); os.makedirs(dumps, exist_ok=True)
    env = dict(os.environ, PACKERLAB_HOLD="1")
    p = subprocess.Popen([os.path.abspath(os.path.join(bundle, e["file"]))], cwd=cwd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    t0 = time.time()
    while p.poll() is None and time.time() - t0 < WAIT and 4 not in beacon(cwd):
        time.sleep(0.05)
    time.sleep(0.5)  # let main run and reach the hold
    exited = p.poll()
    r = {"program": e["program"], "layer": e["layer"], "file": e["file"], "oep_rva": e["oep_rva"], "key": e["key"],
         "exited_before_scan": exited is not None, "exit_code": exited, "sieve_rc": None, "dumps": []}
    if exited is None:
        s = subprocess.run([sys.argv[2], "/pid", str(p.pid), "/dir", dumps] + SIEVE, capture_output=True, text=True, timeout=120)
        r["sieve_rc"] = s.returncode
        for root, _, fs in os.walk(dumps):
            r["dumps"] += [os.path.relpath(os.path.join(root, f), out) for f in fs if f.lower().endswith((".exe", ".dll"))]
        p.kill(); p.wait()
    r["stages"] = beacon(cwd)
    return r

def main():
    bundle = sys.argv[1]; out = sys.argv[3] if len(sys.argv) > 3 else "live_out"; os.makedirs(out, exist_ok=True)
    rows = []
    for e in json.load(open(os.path.join(bundle, "manifest.json"))):
        r = run_one(bundle, e, out); rows.append(r)
        print(e["file"], "stages", r["stages"], "exit", r["exit_code"], "dumps", len(r["dumps"]), flush=True)
    json.dump({"host": os.environ.get("COMPUTERNAME", ""), "runs": rows}, open(os.path.join(out, "raw.json"), "w"), indent=1)

if __name__ == "__main__":
    main()
