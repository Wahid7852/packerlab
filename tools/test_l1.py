#!/usr/bin/env python3
"""L1 packer checks. Run: .venv/bin/python tools/test_l1.py   (needs corpus/build.sh and src/make done, wine)

mode of every run here is dynamic-wine: a smoke test, never a final result.
"""
import glob, json, os, shutil, subprocess, sys, tempfile, time
import pefile
sys.path.insert(0, os.path.dirname(__file__))
from groundtruth import extract

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
PACKER = os.path.join(ROOT, "build/packer")
KEY = 0x5A3C91E7
ENV = dict(os.environ, WINEPREFIX=os.path.join(ROOT, ".wine"), WINEDEBUG="-all", WINEDLLOVERRIDES="mscoree,mshtml=d")


def pack(src, dst, key="5a3c91e7"):
    r = subprocess.run([PACKER, src, dst, key], capture_output=True, text=True, timeout=30)
    return r


def wine(args, cwd, timeout=300, until=None):
    """output goes to a file, not a pipe: wine's background services inherit a pipe and hold it open long after the program exits.
    until(stdout): for a hollowing loader, which exits before its child has printed, keep reading until this is true."""
    with tempfile.TemporaryFile() as f:
        r = subprocess.run(["wine", *args], stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.DEVNULL, timeout=timeout, cwd=cwd, env=ENV)
        end = time.time() + 30
        while True:
            f.seek(0)
            r.stdout = f.read().decode(errors="replace").replace("\r\n", "\n")
            if until is None or until(r.stdout) or time.time() > end:
                return r
            time.sleep(0.2)


def run_wine(exe, cwd, expect=None):
    """expect: the output to wait for, when the printing process outlives the one we launched"""
    side = os.path.join(cwd, "out.txt")  # gui.exe writes its result here

    def seen(out):
        return out + (open(side).read() if os.path.exists(side) else "")

    r = wine([exe], cwd, until=None if expect is None else lambda o: seen(o) == expect)
    out = seen(r.stdout)
    if os.path.exists(side):
        os.remove(side)
    return r.returncode, out


def xor_text(data, key):
    kb = key.to_bytes(4, "little")
    return bytes(b ^ kb[i & 3] for i, b in enumerate(data))


def main():
    exes = sorted(glob.glob(os.path.join(ROOT, "corpus/build/*.exe")))
    assert len(exes) == 6 and os.path.exists(PACKER), "build corpus and packer first"
    tmp = tempfile.mkdtemp(prefix="l1-")
    try:
        for src in exes:
            name = os.path.basename(src)
            dst = os.path.join(tmp, name)
            r = pack(src, dst)
            assert r.returncode == 0, f"{name}: packer failed: {r.stderr}"
            info = json.loads(r.stdout)
            g0, g1 = extract(src), extract(dst)

            # ground truth vs packed
            assert info["oep_rva"] == g0["oep_rva"], name
            assert g1["oep_rva"] == info["stub_entry_rva"] != g0["oep_rva"], name
            s0 = {s["name"]: s for s in g0["sections"]}; s1 = {s["name"]: s for s in g1["sections"]}
            assert ".pk" in s1 and ".pk" not in s0, name
            assert s1[".text"]["sha256"] != s0[".text"]["sha256"], f"{name}: .text not encrypted"
            p0, p1 = pefile.PE(data=open(src, "rb").read()), pefile.PE(data=open(dst, "rb").read())
            d0 = {x.Name.rstrip(b"\0").decode(): x.get_data() for x in p0.sections}
            d1 = {x.Name.rstrip(b"\0").decode(): x.get_data() for x in p1.sections}
            for k in d0:
                if k == ".text":
                    continue
                assert len(d0[k]) == len(d1[k]), f"{name}: {k} resized"
                offs = [i for i, (a, b) in enumerate(zip(d0[k], d1[k])) if a != b]
                if offs:
                    # only the TLS AddressOfCallBacks field (4 bytes at tls_dir+12) may change
                    sec = next(x for x in p0.sections if x.Name.rstrip(b"\0").decode() == k)
                    cb = p0.OPTIONAL_HEADER.DATA_DIRECTORY[9].VirtualAddress + 12 - sec.VirtualAddress
                    assert all(cb <= o < cb + 4 for o in offs), f"{name}: {k} changed outside TLS callbacks field: {offs[:8]}"
            assert g1["imports"] == g0["imports"], f"{name}: imports must be untouched by L1"

            # decrypting the packed .text must give back the original bytes
            raw0, raw1 = open(src, "rb").read(), open(dst, "rb").read()
            t0 = next(s for s in pefile.PE(data=raw0).sections if s.Name.startswith(b".text"))
            t1 = next(s for s in pefile.PE(data=raw1).sections if s.Name.startswith(b".text"))
            n = info["text_len"]
            assert xor_text(t1.get_data()[:n], KEY) == t0.get_data()[:n], f"{name}: round trip mismatch"

            # behaviour: packed output equals original output (dynamic-wine)
            c0, c1 = tempfile.mkdtemp(dir=tmp), tempfile.mkdtemp(dir=tmp)
            r0, r1 = run_wine(src, c0), run_wine(dst, c1)
            assert r0 == r1 and r0[0] == 0, f"{name}: behaviour differs: {r0!r} vs {r1!r}"
            assert not os.path.exists(os.path.join(c1, "packerlab.bcn")), f"{name}: plain pack must not beacon"
            print(f"ok {name:12} oep {info['oep_rva']:#x} -> stub {info['stub_entry_rva']:#x}, tls cbs {info['tls_callbacks']}, out {r1[1].strip()!r}")

        # beacon mode: stub appends {stage, tsc} records, outputs stay identical
        import struct
        for name in ("hello.exe", "tls.exe", "gui.exe", "files.exe"):
            src = os.path.join(ROOT, "corpus/build", name); dst = os.path.join(tmp, "b_" + name)
            r = subprocess.run([PACKER, "-b", src, dst, "5a3c91e7"], capture_output=True, text=True)
            assert r.returncode == 0 and json.loads(r.stdout)["beacon"], r.stderr
            c0, c1 = tempfile.mkdtemp(dir=tmp), tempfile.mkdtemp(dir=tmp)
            r0, r1 = run_wine(src, c0), run_wine(dst, c1)
            assert r0 == r1, f"{name}: beacon build changed behaviour {r0!r} {r1!r}"
            raw = open(os.path.join(c1, "packerlab.bcn"), "rb").read()
            recs = [struct.unpack_from("<II", raw, i) for i in range(0, len(raw), 8)]
            assert len(raw) % 8 == 0 and [x[0] for x in recs] == [0, 3, 4], f"{name}: stages {recs}"
            assert not os.path.exists(os.path.join(c0, "packerlab.bcn")), "plain build must not beacon"
        print("ok beacon stages 0,3,4 emitted in order, behaviour unchanged")

        # negative cases: packer must refuse, not crash (ASAN/UBSAN build)
        good = open(exes[0], "rb").read()
        bad = {"garbage": b"A" * 4096, "truncated": good[:0x300], "no_pe_sig": good[:0x3C] + b"\xff\xff\xff\x7f" + good[0x40:],
               "empty": b""}
        # section rva+size wrapping uint32 was once accepted and produced a corrupt file
        pe_ = int.from_bytes(good[0x3C:0x40], "little"); n_ = int.from_bytes(good[pe_ + 6:pe_ + 8], "little")
        last = pe_ + 24 + int.from_bytes(good[pe_ + 20:pe_ + 22], "little") + (n_ - 1) * 40
        bad["wrapping_section"] = good[:last + 12] + b"\x00\xff\xff\xff" + good[last + 16:]
        for label, blob in bad.items():
            p = os.path.join(tmp, f"bad_{label}.exe"); open(p, "wb").write(blob)
            r = pack(p, os.path.join(tmp, "o.exe"))
            assert r.returncode == 1 and "packer:" in r.stderr and "Sanitizer" not in r.stderr, f"{label}: {r.returncode} {r.stderr[:200]}"
        assert pack(exes[0], os.path.join(tmp, "o.exe"), "0").returncode == 1, "zero key must be refused"
        print("ok negative inputs refused cleanly")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("L1 ok")


if __name__ == "__main__":
    main()
