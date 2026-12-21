#!/usr/bin/env python3
"""YARA rules hit every packed sample and nothing in the unpacked corpus. Run: .venv/bin/python tools/test_yara.py"""
import glob, os, tempfile
from importlib.machinery import SourceFileLoader
import yara

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
cli = SourceFileLoader("cli", os.path.join(ROOT, "packerlab")).load_module()
rules = yara.compile(os.path.join(ROOT, "results/detection/packerlab.yar"))
hits = lambda p: {m.rule for m in rules.match(p)}
both = {"packerlab_stub", "suspicious_rwx_entry_section"}
with tempfile.TemporaryDirectory() as d:
    for name, src in cli.programs().items():
        assert not hits(src), (name, hits(src))
        for layer, flags in (("L1", None), ("L2", None), ("L3", None), ("L4", None), ("L5", ["-h"])):
            dst = os.path.join(d, f"{layer}_{name}.exe")
            if cli.pack(src, dst, layer, flags):
                assert hits(dst) == both, (layer, name, hits(dst))
dumps = [p for p in glob.glob(os.path.join(ROOT, "results/runs/live/L[1-4]_*.dumps/*/*.exe"))]
print("live pe-sieve dumps matched:", sum("packerlab_stub" in hits(p) for p in dumps), "/", len(dumps))
clean = glob.glob("/usr/i686-w64-mingw32/**/*.[ed][xl][el]", recursive=True) + glob.glob("/usr/lib/wine/i386-windows/*.[ed][xl][el]")
fp = {r: sum(r in hits(p) for p in clean) for r in both}
print(f"false positives over {len(clean)} unrelated 32-bit binaries:", fp)
assert fp["packerlab_stub"] == 0
print("ok yara")
