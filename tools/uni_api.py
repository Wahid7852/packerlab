#!/usr/bin/env python3
"""Drive unipacker through its Python API so its detectors can be set per run (the CLI cannot).

Usage: uni_api.py <packed.exe> <out.exe> <config>
  config: default  = what the CLI does for a packer it does not know (section-hop check on)
          wx       = section-hop check off, write-then-execute check on (dump at first run of written memory)
          nohop    = section-hop check off, nothing else (runs to the end, dumps at exit)
Prints one JSON line: {"dumped": bool, "seconds": n}
"""
import builtins, json, sys, threading, time
from unipacker.core import Sample, UnpackerEngine, SimpleClient

path, out, config = sys.argv[1:4]
assert config in ("default", "wx", "nohop"), config
answers = iter(["ep", ""])  # start at the entry point, no end address
builtins.input = lambda prompt="": next(answers, "")

sample = Sample(path)
u = sample.unpacker
if config == "wx":
    u.section_hopping_control, u.write_execute_control = False, True
elif config == "nohop":
    u.section_hopping_control = False
engine = UnpackerEngine(sample, out)
done = threading.Event()
engine.register_client(SimpleClient(done))
t0 = time.time()
threading.Thread(target=engine.emu, daemon=True).start()
done.wait(timeout=240)
import os
print(json.dumps({"dumped": os.path.exists(out), "seconds": round(time.time() - t0, 1)}))
sys.stdout.flush(); os._exit(0)
