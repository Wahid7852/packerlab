#!/usr/bin/env python3
"""Sigma rules against a real Sysmon log: L1 to L5 run once each in Windows Sandbox (tools/sandbox_lab.ps1), events 1 and 25 kept.
Both rules must hit every L5 sample and nothing else. Run: .venv/bin/python tools/test_sigma.py"""
import json, os, sqlite3
from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection

D = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../results/detection")
events = json.load(open(os.path.join(D, "sysmon_l1_l5.json")))
cols = sorted({k for e in events for k in e})
db = sqlite3.connect(":memory:"); db.execute(f"create table logs ({','.join(cols)})")
db.executemany(f"insert into logs values ({','.join('?' * len(cols))})", [[e.get(c) for c in cols] for e in events])
base = lambda p: p.rsplit("\\", 1)[-1]
want = {base(e["Image"]) for e in events if base(e["Image"]).startswith("L5_")}
assert len(want) == 6 and len({base(e["Image"]) for e in events if base(e["Image"])[:2] in ("L1", "L2", "L3", "L4")}) == 24
for rule, event in (("image_replaced.yml", 25), ("self_spawn_hollowing.yml", 1)):
    sql = sqliteBackend().convert(SigmaCollection.from_yaml(open(os.path.join(D, rule)).read()))[0].replace("<TABLE_NAME>", f"(select * from logs where EventID = {event})")
    hits = [base(r[0]) for r in db.execute(sql.replace("SELECT *", "SELECT Image"))]
    assert sorted(hits) == sorted(want), (rule, sql, hits)
    print(f"ok {rule:26} {len(hits)} of {len(want)} L5 samples, 0 of {sum(e['EventID'] == event for e in events) - len(hits)} other events")
m = json.load(open(os.path.join(D, "volatility_l1_l5.json")))   # one memory image with all layers running
l5 = [n for n in m["programs"] if n.startswith("L5_")]
assert len(l5) == 6 and [n for n, _ in m["hollowprocesses"]] == [n for n, ours, *_ in m["malfind"] if ours] == m["ldrmodules_no_mapped_exe"] == l5
assert {n for n, _ in m["yara"]} == {n for n in m["programs"] if n[:2] in ("L1", "L2", "L3", "L4")}
print("ok volatility: three plugins name the 6 L5 programs and none of the other 27, the YARA rule names the 24 L1 to L4 ones")
print("ok sigma")
