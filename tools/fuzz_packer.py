#!/usr/bin/env python3
"""Mutation fuzz of build/packer (ASAN+UBSAN build). Usage: fuzz_packer.py [seed] [iterations]
Pass = every input is either packed (rc 0) or refused with a message (rc 1), never a sanitizer report or other exit."""
import glob, os, random, subprocess, sys, tempfile
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
seed, iters = int(sys.argv[1]) if len(sys.argv) > 1 else 1, int(sys.argv[2]) if len(sys.argv) > 2 else 2000
random.seed(seed)
srcs = [open(p, "rb").read() for p in sorted(glob.glob(os.path.join(ROOT, "corpus/build/*.exe")))]
assert srcs, "build the corpus first"
env = {**os.environ, "ASAN_OPTIONS": "detect_leaks=0"}
ok = refused = 0
with tempfile.TemporaryDirectory() as tmp:
    i_, o_ = os.path.join(tmp, "in.exe"), os.path.join(tmp, "out.exe")
    for n in range(iters):
        b = bytearray(random.choice(srcs)); m = random.random()
        if m < 0.7:
            for _ in range(random.randint(1, 8)): b[random.randrange(0, 0x400)] = random.randrange(256)
        elif m < 0.85:
            for _ in range(random.randint(1, 4)):
                o = random.randrange(0, 0x400); b[o:o + 4] = random.choice([b"\xff\xff\xff\xff", b"\0\0\0\0", b"\0\0\0\x80", b"\xf0\xff\xff\xff"])
        else:
            b = b[:random.randrange(0, len(b))]
        open(i_, "wb").write(b)
        flags = [f for f in ("-b", "-a", "-k", "-i", "-m", "-h") if random.random() < 0.5]  # exercise L2/L3/L4/L5 parsing on mutated headers too
        if random.random() < 0.5: flags += ["-s", str(random.choice([5, 10, 32, 33, 4]))]
        r = subprocess.run([os.path.join(ROOT, "build/packer")] + flags + [i_, o_, "5a3c91e7"], capture_output=True, text=True, env=env)
        if "Sanitizer" in r.stderr or "runtime error" in r.stderr or r.returncode not in (0, 1):
            keep = os.path.join(ROOT, "build", f"fuzz_crash_{seed}_{n}.exe"); open(keep, "wb").write(b)
            sys.exit(f"FAIL iter {n} rc {r.returncode}, input kept at {keep}\n{r.stderr[:400]}")
        ok += r.returncode == 0; refused += r.returncode == 1
print(f"ok: seed {seed}, {ok} packed, {refused} refused, 0 sanitizer reports")
