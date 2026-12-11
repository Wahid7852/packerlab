#!/usr/bin/env python
"""WINDOWS SIDE. Stdlib only. Runs each packed sample from a bundle, reads its beacon file and exit state, runs pe-sieve on the
live process, writes raw.json plus the dumps. No scoring here, live_ingest.py does that on Linux.
Usage: python live_run.py <bundle_dir> <pe-sieve32.exe> [out_dir]   (x86 samples, so the 32-bit pe-sieve)
Host run is for our own benign corpus only. Never feed this real malware: that goes in the sandbox.
L5 (hollowing) is scanned differently: the launched process is the loader, which hands off to a same-image
child and exits almost immediately, so there is nothing left on p.pid to scan by the time it would matter.
find_child() polls tasklist for a second process with the same image name and a different pid."""
import json, os, struct, subprocess, sys, tempfile, time

WAIT = 5.0   # seconds a sample gets to reach its hold or exit
SIEVE = ["/imp", "1", "/quiet"]   # pe-sieve flags, edit here if your build differs. ponytail: unverified on this host

def beacon(cwd):
    p = os.path.join(cwd, "packerlab.bcn")
    d = open(p, "rb").read() if os.path.exists(p) else b""
    return [struct.unpack_from("<II", d, i)[0] for i in range(0, len(d) - 7, 8)]

def find_child(image_name, exclude_pid, timeout):
    """ponytail: tasklist CSV polling, not a handle-based lookup; fine for this lab's own single-tenant runs."""
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            out = subprocess.run(["tasklist", "/fi", f"imagename eq {image_name}", "/fo", "csv", "/nh"],
                                  capture_output=True, text=True, timeout=10).stdout
        except Exception:
            out = ""
        for line in out.splitlines():
            parts = [x.strip('"') for x in line.split('","')]
            if len(parts) >= 2 and parts[0].lower() == image_name.lower():
                try:
                    pid = int(parts[1])
                except ValueError:
                    continue
                if pid != exclude_pid:
                    return pid
        time.sleep(0.1)
    return None

def run_one(bundle, e, out):
    cwd = tempfile.mkdtemp(prefix="pl-"); dumps = os.path.join(out, e["file"] + ".dumps"); os.makedirs(dumps, exist_ok=True)
    env = dict(os.environ, PACKERLAB_HOLD="1")
    if e.get("layer") == "L5":  # a prior run's hollowed child can outlive its scan; clear any same-named leftover
        subprocess.run(["taskkill", "/IM", e["file"], "/F"], capture_output=True)  # before this run's own copy exists
    p = subprocess.Popen([os.path.abspath(os.path.join(bundle, e["file"]))], cwd=cwd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    t0 = time.time()
    while p.poll() is None and time.time() - t0 < WAIT and 4 not in beacon(cwd):
        time.sleep(0.05)
    time.sleep(0.5)  # let main run and reach the hold
    exited = p.poll()
    r = {"program": e["program"], "layer": e["layer"], "file": e["file"], "oep_rva": e["oep_rva"], "key": e["key"],
         "exited_before_scan": None, "exit_code": exited, "sieve_rc": None, "dumps": []}
    if e.get("layer") == "L5":
        target = find_child(e["file"], p.pid, WAIT)
    else:
        target = p.pid if exited is None else None
    r["exited_before_scan"] = target is None
    if target is not None:
        s = subprocess.run([sys.argv[2], "/pid", str(target), "/dir", dumps] + SIEVE, capture_output=True, text=True, timeout=120)
        r["sieve_rc"] = s.returncode
        for root, _, fs in os.walk(dumps):
            r["dumps"] += [os.path.relpath(os.path.join(root, f), out) for f in fs if f.lower().endswith((".exe", ".dll"))]
        subprocess.run(["taskkill", "/PID", str(target), "/F"], capture_output=True)
    if exited is None:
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
