# packerlab

**Own-built packers over benign programs, benchmarked against unpackers, with a measured cause for every failure.**

[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![platform: x86 PE](https://img.shields.io/badge/platform-x86%20PE-lightgrey.svg)](#)
[![status: L1-L3 shipped](https://img.shields.io/badge/status-L1--L3%20shipped-green.svg)](#status)

When an unpacker fails on a packed sample, you usually get one bit: *it failed*. That one bit hides four very different problems (the tool is weak, the sample crashed, anti-analysis fired, or the sample exited early), and each needs a different fix. Public unpacker benchmarks report success rates; none of them report *why* a run failed.

packerlab builds its own packers, in layers of increasing evasion, over benign programs it also builds from source. Because the packer is ours, the ground truth (original bytes, OEP, import table, section hashes) is known exactly. Every packed sample also writes stage beacons as it runs, so a harness can compare the stage a sample reached against the stage an unpacker dumped at, and emit a **cause label** instead of a pass/fail bit.

## What it does

- **Packs** benign Windows PE binaries with hand-written loader/evasion techniques (`src/`), toggled independently so each one can be ablated.
- **Runs** existing unpackers (`upx -d`, `unipacker`, more planned) against the packed corpus and scores each dump against ground truth: OEP match, import recovery, code similarity by RVA.
- **Dumps** with its own OEP-aware dumper (`tools/oepdump.c`, Windows, Win32 debug API): page protections catch the first execute of freshly written code (the tail jump), TLS callbacks are let through, stolen entry bytes are put back, imports are rebuilt from the live IAT by address, and an L5 hollowed child is followed. Built with `i686-w64-mingw32-gcc -O2 -o build/oepdump.exe tools/oepdump.c`, run `oepdump <packed.exe> <out.exe>`. Live on real Windows it recovers 30 of 30 L1 to L5 samples.
- **Labels** every failure with a cause (`dumped-too-early`, `anti-analysis-tripped`, `oep-unrecovered`, `oep-bytes-stolen`, `imports-unrecovered`, `sample-crashed`, `early-exit`, `tool-crashed`, `no-dump`), instead of just failed.
- **Shows** the results in a static dashboard (`web/`) with a procedural 3D model of the PE peeling apart per packer layer.

## Results

One sample, three dumps. `L3_hello.exe` on real Windows (the packer hashes its imports and deletes the table). Output of `tools/base_result.py`, scored against ground truth from the repo's own files:

```
sample L3_hello.exe   ground truth: oep rva 0x1460, 46 imports

tool                        entry rva  code match  oep bytes   imports
packed file as shipped        0x22052        0.00      wrong      0.70
pe-sieve /imp 1 (live)        0x22052        1.00         ok      0.98
oepdump (live)                 0x1460        1.00         ok      1.00
```

pe-sieve recovers the code but leaves the entry point on the packer stub. oepdump stops at the tail jump, so the entry point is the real one, and it rebuilds the hidden imports from the live import table by address.

The whole matrix (rows are programs grouped by packer layer, columns are tools, a red cell is a failure with its cause label):

![results matrix, L1 to L5 by tool](docs/img/dashboard-matrix.png)

The dashboard on top of it, reading `results/matrix.json`:

![dashboard hero](docs/img/dashboard-hero.png)

![a PE as stacked section slabs, the packer stub peeled off](docs/img/dashboard-plate.png)

Every row carries its mode (`static`, `emulated`, `dynamic-wine`, `live`). Only `live` is final: the pe-sieve and oepdump columns above are live runs on real Windows, unipacker and `upx -d` are emulated or static. Landing page: https://packerlab.vercel.app (`tools/build_site.sh` builds it and the dashboard into `dist/`).

## Packer layers

| Layer | Technique | Status |
|---|---|---|
| L1 | XOR/RC4 `.text`, stub decrypts and jumps to the original entry point | shipped |
| L2 | L1 + anti-debug (`PEB.BeingDebugged`, `NtGlobalFlag` heap-debug bits) | shipped |
| L3 | L1 + API hashing (the hidden import's name is hashed at pack time and scrubbed from the file; the stub resolves it by hash and patches the IAT at runtime) | shipped |
| L4 | multi-layer decrypt, stolen OEP bytes | planned |
| L5 | process hollowing / manual-map loader | planned |

Each layer is an independent toggle on top of L1, so a failure can be re-run with one layer removed. The layer whose removal flips fail to pass is the one actually responsible.

## Stage beacons

Every beacon-enabled sample writes a monotonic marker to a private ring file at fixed points: `S0` stub entered, `S1` anti-debug check passed (L2), `S2` imports resolved (L3), `S3` `.text` decrypted, `S4` tail jump to the real entry point. The harness reads this after each run and compares it against what the unpacker actually dumped, which is what turns "it failed" into a specific, attributable cause.

## Quickstart

Requires: `i686-w64-mingw32-gcc` (mingw-w64), Python 3.11, `wine`, `upx`, all for building and smoke-testing on Linux. A real Windows run needs the Windows box separately.

```bash
# python deps
python3.11 -m venv .venv && .venv/bin/pip install -r requirements.txt

# build the benign corpus (PE binaries, from our own C source)
bash corpus/build.sh

# build the packer + stub
make -C src

# pack a program
build/packer corpus/build/hello.exe /tmp/hello.packed.exe 5a3c91e7

# run the test suite
.venv/bin/python tools/test_groundtruth.py
.venv/bin/python tools/test_harness.py
.venv/bin/python tools/test_l1.py   # needs wine
.venv/bin/python tools/test_l2.py   # needs wine
.venv/bin/python tools/test_l3.py   # needs wine

# run the benchmark harness and refresh results/matrix.json
.venv/bin/python tools/harness.py
```

## Layout

```
src/          packer CLI + stub (C, freestanding, x86)
corpus/       benign test programs, built from src/ with the toolchain above
tools/        harness, ground truth extractor, scorer, live-run driver, tests
results/      ground truth JSON + results/matrix.json
web/          static dashboard (no backend) reading results/matrix.json
docs/         plan and security review notes
```

## Hard rules

- Payloads are benign only: our own compiled test programs, nothing malicious lives in this repo or its corpus.
- Every result row carries a `mode` (`static`, `emulated`, `dynamic-wine`, `live`), so an emulated or wine number is never mistaken for a final one.
- Downloaded third-party tools are hash-pinned and never executed from inside their own directory.

## Security

See [`docs/SECURITY.md`](docs/SECURITY.md) for the review record: fixed issues, accepted and documented limits, and what's out of scope by construction. This project is a benign-only research tool. It is not intended to evade real endpoint security products and should not be treated as production-grade loader code.

## Contributing

Issues and PRs welcome, especially more unpacker integrations, additional benign corpus variants, or x64 support. Keep payloads benign, keep every result row's `mode` honest, and add a regression test alongside any parser or stub change.

## License

[MIT](LICENSE)
