#!/usr/bin/env python3
"""L4 checks under wine (dynamic-wine, smoke only). Run: .venv/bin/python tools/test_l4.py
-m alone, -s alone and both give the original program output with stages 0,3,4. Statically: with -m a plain XOR with
the L1 key does not recover .text (a second layer exists), with -s the entry bytes are a jmp into .pk and the original
bytes are gone from the entry but present in .pk, followed by a jmp back to entry+N."""
import glob, json, os, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(__file__))
from test_l1 import PACKER, ROOT, run_wine, xor_text
from live_run import beacon
from steal import steal_len
import pefile

exes = sorted(glob.glob(os.path.join(ROOT, "corpus/build/*.exe")))
assert len(exes) == 6
with tempfile.TemporaryDirectory(prefix="l4-") as tmp:
    for src in exes:
        name = os.path.basename(src); n = steal_len(src)
        want_rc, want_out = run_wine(src, tempfile.mkdtemp(dir=tmp))
        orig = pefile.PE(src); ep = orig.OPTIONAL_HEADER.AddressOfEntryPoint
        otext = next(s for s in orig.sections if s.Name.startswith(b".text")); otext_data = otext.get_data()
        for tag, flags in (("m", ["-m"]), ("s", ["-s", str(n)]), ("ms", ["-m", "-s", str(n)])):
            dst = os.path.join(tmp, f"{tag}_{name}")
            r = subprocess.run([PACKER, "-b"] + flags + [src, dst, "5a3c91e7"], capture_output=True, text=True, timeout=30)
            assert r.returncode == 0, f"{name} {tag}: {r.stderr}"
            info = json.loads(r.stdout); assert info["multilayer"] == ("m" in tag) and info["stolen_n"] == (n if "s" in tag else 0), info
            pe = pefile.PE(dst); t = next(s for s in pe.sections if s.Name.startswith(b".text")); enc = pe.get_data(t.VirtualAddress, info["text_len"])
            if "m" in tag:
                assert xor_text(enc, 0x5A3C91E7) != otext_data[:info["text_len"]], f"{name} {tag}: one XOR undoes it, no second layer"
                k2 = int(info["key2"], 16).to_bytes(4, "little")
                enc = bytes((b - k2[i & 3]) & 255 for i, b in enumerate(enc))
            plain = xor_text(enc, 0x5A3C91E7); eo = ep - t.VirtualAddress
            if "s" in tag:
                assert plain[eo] == 0xE9 and plain[eo + 5:eo + n] == b"\xcc" * (n - 5), f"{name} {tag}: entry not a jmp"
                assert plain[eo:eo + n] != otext_data[eo:eo + n] and bytes.fromhex(info["stolen_hex"]) == otext_data[eo:eo + n]
                pk = next(s for s in pe.sections if s.Name.startswith(b".pk")).get_data()
                tgt = (ep + 5 + int.from_bytes(plain[eo + 1:eo + 5], "little", signed=True)) - next(s for s in pe.sections if s.Name.startswith(b".pk")).VirtualAddress
                assert pk[tgt:tgt + n] == otext_data[eo:eo + n] and pk[tgt + n] == 0xE9, f"{name} {tag}: stolen block missing"
                back = int.from_bytes(pk[tgt + n + 1:tgt + n + 5], "little", signed=True)
                assert next(s for s in pe.sections if s.Name.startswith(b".pk")).VirtualAddress + tgt + n + 5 + back == ep + n, f"{name} {tag}: wrong jump back"
                assert plain[:eo] + otext_data[eo:eo + n] + plain[eo + n:] == otext_data[:info["text_len"]], f"{name} {tag}: rest of .text differs"
            else:
                assert plain == otext_data[:info["text_len"]]
            cwd = tempfile.mkdtemp(dir=tmp); rc, out = run_wine(dst, cwd)
            assert beacon(cwd) == [0, 3, 4], f"{name} {tag}: stages {beacon(cwd)}"
            assert (rc, out) == (want_rc, want_out), f"{name} {tag}: behaviour changed, rc {rc} out {out!r} want {want_rc} {want_out!r}"
        print(f"ok {name:12} -m, -s {n}, both: same output as original, stages [0,3,4]")
    bad = lambda *a: subprocess.run([PACKER, *a], capture_output=True, text=True).returncode
    h = exes[0]; o = os.path.join(tmp, "x.exe")
    assert bad("-s", "4", h, o) == 1 and bad("-s", "33", h, o) == 1 and bad("-s", "x", h, o) == 1 and bad("-s", h, o) == 1
print("ok L4: second layer and stolen entry bytes verified, behaviour unchanged")
