#!/usr/bin/env python3.11
"""Bundle and ingest check with a fake Windows run: oracle dumps stand in for pe-sieve output. Run: .venv/bin/python tools/test_live.py"""
import json, os, shutil, sys, tempfile
sys.path.insert(0, os.path.dirname(__file__))
import live_bundle, live_ingest, harness

with tempfile.TemporaryDirectory() as t:
    b = os.path.join(t, "bundle"); live_bundle.main(b)
    man = json.load(open(os.path.join(b, "manifest.json"))); assert len(man) == 36
    out = os.path.join(t, "out"); runs = []
    for i, e in enumerate(man):
        d = os.path.join(out, e["file"] + ".dumps", "process_1"); os.makedirs(d)
        if e["layer"] in ("L5", "UPX"):  # no oracle for hollowing (whole-file XOR) or for a packer that is not ours: a perfect dump is just the original
            shutil.copy(os.path.join(harness.ROOT, "corpus/build-hold", e["program"]), os.path.join(d, "400000.exe"))
        else:
            harness.run_oracle(os.path.join(b, e["file"]), d, e)  # writes d/oracle.exe
            os.rename(os.path.join(d, "oracle.exe"), os.path.join(d, "400000.exe"))
        runs.append({**e, "exited_before_scan": False, "exit_code": None, "sieve_rc": 0, "stages": [0, 3, 4],
                     "dumps": [os.path.relpath(os.path.join(d, "400000.exe"), out)]})
    runs[0].update(stages=[0], exit_code=0xC0000005, exited_before_scan=True, dumps=[])  # crashed in the stub
    runs[1].update(stages=[0, 3], exit_code=0, exited_before_scan=True, dumps=[])         # exited before tail jump
    json.dump({"host": "test", "runs": runs}, open(os.path.join(out, "raw.json"), "w"))
    v = [r["verdict"] for r in live_ingest.rows_from(out)]
    # L3 (rows 13 to 18) scores imports-unrecovered even for a correct dump: the oracle here only undoes the XOR and OEP,
    # it doesn't rebuild the kernel32 import descriptor L3 deletes from the file, so there is nothing to compare.
    assert v == ["sample-crashed", "early-exit"] + ["recovered"] * 10 + ["imports-unrecovered"] * 6 + ["recovered"] * 18, v
    assert all(r["mode"] == "live" for r in live_ingest.rows_from(out))
print("ok live bundle and ingest")
