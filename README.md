# packerlab

**Own-built packers over benign programs, benchmarked against unpackers, with a measured cause for every failure.**

[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![platform: x86 PE](https://img.shields.io/badge/platform-x86%20PE-lightgrey.svg)](#)
[![status: L1-L5 shipped](https://img.shields.io/badge/status-L1--L5%20shipped-green.svg)](#results)

**[See it in your browser](https://packerlab.vercel.app)**, no background needed.

Bad software often hides inside a locked box so antivirus can't read it. The box is called a **packer**, and a tool that opens it is an **unpacker**. When an unpacker fails you usually learn only that it failed. The tool may be weak, the program may have crashed or quit early, or it may have noticed it was being studied, and each of those needs a different fix.

packerlab builds its own boxes and puts harmless programs, also built here, inside them. Because both sides are ours, we know exactly what should come out, so every failure gets a named cause.

[![the site: pick a tool and a box, and see what came out](docs/img/site.png)](https://packerlab.vercel.app)

On the site you pick a tool and a box. A scan colours each part of the program green if the tool got it out and orange if it is still hidden, and the lid lifts when the box is opened. The full table of every tool on every box is below it.

### Names used here

| Name | What it is |
|---|---|
| `oepdump` | my own unpacker. waits for the file to unlock itself, then copies it |
| [`pe-sieve`](https://github.com/hasherezade/pe-sieve) | free tool that spots code changed in a running program |
| [`mal_unpack`](https://github.com/hasherezade/mal_unpack) | free tool that runs a file and grabs what appears, using pe-sieve |
| [`unipacker`](https://github.com/unipacker/unipacker) | free tool that runs a file on a pretend computer |
| `upx -d` | the undo switch built into UPX. only opens UPX boxes |
| [UPX](https://upx.github.io), MPRESS, [Petite](https://www.un4seen.com/petite/) | free packers made by other people |
| original entry point (OEP) | the first instruction the real program runs |
| imports | the list of things a program asks Windows to do |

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

![packerlab why, recorded from a real run](docs/img/demo.gif)

Needs Linux with `gcc`, `make`, mingw-w64 (`i686-w64-mingw32-gcc`) and Python 3.11. `wine` and `upx` are optional. `exam` and `why` results are only as real as the tool you plug in: an emulator on Linux is not a live Windows run.

## What it does

- **Packs** benign Windows PE binaries with hand-written loader/evasion techniques (`src/`), toggled independently so each one can be ablated.
- **Runs** existing unpackers (`upx -d`, `unipacker`, `pe-sieve`, `mal_unpack`) against the packed corpus and scores each dump against ground truth: OEP match, import recovery, code similarity by RVA.
- **Dumps** with its own OEP-aware dumper (`tools/oepdump.c`, Windows, Win32 debug API): page protections catch the first execute of freshly written code (the tail jump), TLS callbacks are let through, stolen entry bytes are put back, imports are rebuilt from the live IAT by address (through a packer's own trampolines when it adds them), and an L5 hollowed child is followed. Built with `i686-w64-mingw32-gcc -O2 -o build/oepdump.exe tools/oepdump.c`, run `oepdump <packed.exe> <out.exe>`. Live on real Windows it recovers 47 of 47 samples (L1 to L5, UPX, MPRESS and Petite).
- **Labels** every failure with a cause (`dumped-too-early`, `anti-analysis-tripped`, `oep-unrecovered`, `oep-bytes-stolen`, `imports-unrecovered`, `sample-crashed`, `early-exit`, `tool-crashed`, `no-dump`), instead of just failed.
- **Shows** the results in plain words (`web/`, static, three.js). `tools/build_site.sh` builds it into `dist/`. To run it locally: `python3 -m http.server 8080` in the repo root, then open `localhost:8080/web/`.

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

Programs fully recovered, out of those tried:

| | L1 | L2 | L3 | L4 | L5 | UPX | MPRESS | Petite |
|---|---|---|---|---|---|---|---|---|
| `oepdump` (live) | 6/6 | 6/6 | 6/6 | 6/6 | 6/6 | 6/6 | 5/5 | 6/6 |
| `pe-sieve` (live) | 0/6 | 0/6 | 0/6 | 0/6 | 6/6 | 0/6 | 0/5 | 0/6 |
| `mal_unpack` (live) | 0/6 | 0/6 | 0/6 | 0/6 | 6/6 | 0/6 | 0/5 | 0/6 |
| `unipacker`, write-then-execute on (emulated) | 6/6 | 6/6 | 0/6 | 0/6 | | 0/6 | 0/5 | 0/6 |
| `unipacker`, default (emulated) | 0/6 | 0/6 | 0/6 | 0/6 | | 0/6 | 0/5 | 0/6 |
| `upx -d` (static) | 0/6 | 0/6 | 0/6 | 0/6 | | 6/6 | 0/5 | 0/6 |

Every row carries its mode (`static`, `emulated`, `dynamic-wine`, `live`). Only `live`, a run on real Windows, is final. A blank cell was not tried. `oepdump` has a head start, see [Limits](#limits).

## Packer layers

| Layer | Box on the site | Technique |
|---|---|---|
| L1 | scrambled | XOR `.text`, stub decrypts and jumps to the original entry point |
| L2 | hides if watched | L1 + anti-debug (`PEB.BeingDebugged`, `NtGlobalFlag` heap-debug bits) |
| L3 | hidden powers | L1 + API hashing, `kernel32` import descriptor deleted and resolved by hash |
| L4 | missing first page | L1 + second decrypt layer and stolen entry bytes |
| L5 | borrowed costume | process hollowing (live Windows only, not part of `exam`) |

Each layer is an independent toggle on top of L1, so a failure can be re-run with one layer removed. The layer whose removal flips fail to pass is the one actually responsible.

## Stage beacons

Every beacon-enabled sample writes a monotonic marker to a private ring file at fixed points: `S0` stub entered, `S1` anti-debug check passed (L2), `S2` imports resolved (L3), `S3` `.text` decrypted, `S4` tail jump to the real entry point. The harness reads this after each run and compares it against what the unpacker actually dumped, which is what turns "it failed" into a specific, attributable cause.

## Detection

`results/detection/` has YARA rules for the stub and for a writable and executable entry section, plus two Sigma rules for the L5 hollowing. The YARA rules match every packed sample and 24 of 24 live pe-sieve dumps, with no hits on 735 unrelated 32-bit binaries (`tools/test_yara.py`). The Sigma rules were run against a real Sysmon log of all 30 L1 to L5 samples (`tools/test_sigma.py`): Sysmon's own "image is replaced" event fired on 6 of 6 hollowed programs and on nothing else. That log is one short run on a clean Windows Sandbox, so it says little about noise on a busy machine.

## Limits

- x86 only.
- pe-sieve (and mal_unpack, built on it) is a detector and dumper, not an entry point finder. It recovers the code; its `oep-unrecovered` rows are outside what it sets out to do.
- These packers are much simpler than commercial protectors. Results describe the techniques here and nothing else.
- `oepdump` was developed against these samples, so 47 of 47 is not a claim about other packers. All three outside packers beat it on first contact:
  - UPX, 0 of 6: it calls TLS callbacks itself and keeps the import table in an executable section.
  - MPRESS 2.19, 0 of 5: the dumper stopped at the second stage of the stub. MPRESS refuses TLS callbacks, so the TLS directory is cleared first and `tls.exe` is left out.
  - Petite 2.4, 0 of 6: it changes the protection of its own code, which removed the dumper's page guards, and sends about half the imports through trampolines.

  Each was fixed with a general rule, not a check for that packer, but none of them is an unseen test now.
- Our own programs hid a bug from us. They all carry the `NX_COMPAT` flag, and without it Windows lets a program run code from any page, which blinded the dumper completely. Real malware showed it, not our tests. `tools/test_oepdump.py` now runs every packer without the flag too.
- On 71 real packed malware samples (Windows Sandbox, no network, none of them stored here) `oepdump` unpacked 7 of the 54 that are 32-bit: PECompact 5 of 5, MPRESS 2 of 2, Themida 0 of 21. The five PECompact files are the same program, so that is three different programs. `pe-sieve` unpacked none of them by the same rule. Real samples have no known original, so "unpacked" there means readable compiled code, a working import list and a sane entry point, checked by hand. The dumper was fixed while looking at these samples, so this is not a blind test either.
- Themida wins: its own engine unpacks and runs, then the program never starts while a debugger is attached. 64-bit programs (17 of the 71) and .NET programs (9) are out of reach for this dumper.

## Tests

```bash
for t in tools/test_{groundtruth,harness,l1,l2,l3,l4,l5,cli,yara,sigma}.py; do .venv/bin/python "$t" || break; done
```

## Layout

```
src/          packer CLI + stub (C, freestanding, x86)
corpus/       benign test programs, built from src/ with the toolchain above
packerlab     the CLI
tools/        harness, ground truth extractor, scorer, live-run driver, tests
results/      matrix.json and detection rules
web/          the site (app.js words, box.js 3D scanner), reads results/matrix.json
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
