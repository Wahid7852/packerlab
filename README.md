# packerlab

**Own-built packers over benign programs, benchmarked against unpackers, with a measured cause for every failure.**

[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![platform: x86 PE](https://img.shields.io/badge/platform-x86%20PE-lightgrey.svg)](#)
[![status: L1-L5 shipped](https://img.shields.io/badge/status-L1--L5%20shipped-green.svg)](#status)

When an unpacker fails on a packed sample, you usually get one bit: *it failed*. That one bit hides four very different problems (the tool is weak, the sample crashed, anti-analysis fired, or the sample exited early), and each needs a different fix. Published unpacker evaluations mostly report success rates, not the reason behind each miss.

packerlab builds its own packers, in layers of increasing evasion, over benign programs it also builds from source. Because the packer is ours, the ground truth (original bytes, OEP, import table, section hashes) is known exactly. Every packed sample also writes stage beacons as it runs, so a harness can compare the stage a sample reached against the stage an unpacker dumped at, and emit a **cause label** instead of a pass/fail bit.

## Use it

```bash
git clone https://github.com/Wahid7852/packerlab && cd packerlab
python3.11 -m venv .venv && .venv/bin/pip install -r requirements.txt
./packerlab doctor --fix     # checks the machine, builds the packer and the test programs
./packerlab                  # guided menu
```

| Command | What you get |
|---|---|
| `learn` | watch a program get packed layer by layer, guess what happens |
| `exam -- TOOL {in} {out}` | a report card for any command-line unpacker, L1 to L4 |
| `why L4 hello -- TOOL {in} {out}` | reruns with one technique removed and names the culprit |
| `make DIR` then `grade DIR` | same test for GUI or Windows-only unpackers |

Real output, `./packerlab why L4 hello` against unipacker with write-then-execute on:

```
autopsy: hello at L4 (+ second layer, stolen entry bytes)

  L4 as packed                           oep-bytes-stolen
  packed program still runs (wine)       yes
  remove the extra technique (L1)        recovered
  only the second decrypt layer          recovered
  only the stolen entry bytes            oep-bytes-stolen

verdict: oep-bytes-stolen
blame:   the stolen entry bytes
fix:     entry point is right, the first instructions were moved. follow the jmp and put them back.
```

Needs Linux with `gcc`, `make`, mingw-w64 (`i686-w64-mingw32-gcc`) and Python 3.11. `wine` and `upx` are optional. `exam` and `why` results are only as real as the tool you plug in: an emulator on Linux is not a live Windows run.

## What it does

- **Packs** benign Windows PE binaries with hand-written loader/evasion techniques (`src/`), toggled independently so each one can be ablated.
- **Runs** existing unpackers (`upx -d`, `unipacker`, `pe-sieve`, `mal_unpack`) against the packed corpus and scores each dump against ground truth: OEP match, import recovery, code similarity by RVA.
- **Dumps** with its own OEP-aware dumper (`tools/oepdump.c`, Windows, Win32 debug API): page protections catch the first execute of freshly written code (the tail jump), TLS callbacks are let through, stolen entry bytes are put back, imports are rebuilt from the live IAT by address, and an L5 hollowed child is followed. Built with `i686-w64-mingw32-gcc -O2 -o build/oepdump.exe tools/oepdump.c`, run `oepdump <packed.exe> <out.exe>`. Live on real Windows it recovers 36 of 36 samples (L1 to L5 and UPX).
- **Labels** every failure with a cause (`dumped-too-early`, `anti-analysis-tripped`, `oep-unrecovered`, `oep-bytes-stolen`, `imports-unrecovered`, `sample-crashed`, `early-exit`, `tool-crashed`, `no-dump`), instead of just failed.
- **Shows** the results as a scoreboard (`web/`): tools by layer, click a cell to see how far each dump got.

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

The scoreboard, programs recovered per tool and layer. Picking a cell shows what came back for each program:

![results matrix, L1 to L5 by tool](docs/img/dashboard-matrix.png)

Every row carries its mode (`static`, `emulated`, `dynamic-wine`, `live`). Only `live` is final: the pe-sieve and oepdump columns above are live runs on real Windows, unipacker and `upx -d` are emulated or static. Landing page: https://packerlab.vercel.app (`tools/build_site.sh` builds it and the dashboard into `dist/`).

## Packer layers

| Layer | Technique |
|---|---|
| L1 | XOR `.text`, stub decrypts and jumps to the original entry point |
| L2 | L1 + anti-debug (`PEB.BeingDebugged`, `NtGlobalFlag` heap-debug bits) |
| L3 | L1 + API hashing, `kernel32` import descriptor deleted and resolved by hash |
| L4 | L1 + second decrypt layer and stolen entry bytes |
| L5 | process hollowing (live Windows only, not part of `exam`) |

Each layer is an independent toggle on top of L1, so a failure can be re-run with one layer removed. The layer whose removal flips fail to pass is the one actually responsible.

## Stage beacons

Every beacon-enabled sample writes a monotonic marker to a private ring file at fixed points: `S0` stub entered, `S1` anti-debug check passed (L2), `S2` imports resolved (L3), `S3` `.text` decrypted, `S4` tail jump to the real entry point. The harness reads this after each run and compares it against what the unpacker actually dumped, which is what turns "it failed" into a specific, attributable cause.

## Detection

`results/detection/` has YARA rules for the stub and for a writable and executable entry section, plus an experimental Sigma rule for the L5 self-spawn. The YARA rules match every packed sample and 24 of 24 live pe-sieve dumps, with no hits on 735 unrelated 32-bit binaries (`tools/test_yara.py`). The Sigma rule has not been run against live Sysmon logs.

## Limits

- x86 only.
- pe-sieve (and mal_unpack, built on it) is a detector and dumper, not an entry point finder. It recovers the code; its `oep-unrecovered` rows are outside what it sets out to do.
- These packers are much simpler than commercial protectors. Results describe the techniques here and nothing else.
- `oepdump` was developed against these samples. On UPX, a packer we did not write, it first scored 0 of 6: UPX calls TLS callbacks itself and keeps the import table in an executable section. Both are fixed in general terms, so UPX is no longer an unseen test. No other third-party packer has been tried.

## Tests

```bash
for t in tools/test_{groundtruth,harness,l1,l2,l3,l4,l5,cli,yara}.py; do .venv/bin/python "$t" || break; done
```

## Layout

```
src/          packer CLI + stub (C, freestanding, x86)
corpus/       benign test programs, built from src/ with the toolchain above
packerlab     the CLI
tools/        harness, ground truth extractor, scorer, live-run driver, tests
results/      matrix.json and detection rules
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
