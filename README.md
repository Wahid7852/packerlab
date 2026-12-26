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

## On real malware

The boxes are where a failure can be explained. To see whether the unpacker is any use outside them, I ran it on 470 real packed samples, in offline virtual machines that were reset before every file. None of those files is stored here.

| Packer (as labelled) | Samples | `oepdump` | `pe-sieve` |
|---|---|---|---|
| Themida | 186 | 160 (86%) | 57 (31%) |
| VMProtect | 119 | 68 (57%) | 37 (31%) |
| ASPack | 69 | 50 (72%) | 34 (49%) |
| MPRESS | 62 | 53 (85%) | 22 (35%) |
| PECompact | 24 | 21 | 20 |
| Enigma | 10 | 7 | 3 |
| **all** | **470** | **359 (76%)** | **173 (37%)** |

**Do not read this as "`oepdump` unpacks twice as well".** Most of the gap is timing. `oepdump` saves the program as soon as its code appears, usually within half a second. I started `pe-sieve` after a fixed 20 seconds, and many samples had quit by then:

| | Samples | `oepdump` | `pe-sieve` |
|---|---|---|---|
| still running after 20 seconds | 195 | 175 | 173 |
| quit before that | 218 | 184 | 0 |
| never started | 57 | 0 | 0 |

On samples that were still there, the two are equal. `oepdump` also gets two tries, with and without its debugger. Alone they open 282 and 295. I added this split on 2026-12-25, the table above stood here without it before.

So I ran a fairer rival on the same 470: `mal_unpack`, by the author of `pe-sieve` and built on it. It starts the sample itself and watches from the first moment. It also got two tries, with its default settings (151) and with `/hooks` (276).

| | Opened, of 470 |
|---|---|
| `oepdump`, two tries | 359 (76%) |
| `mal_unpack`, two tries | 292 (62%) |
| `pe-sieve` after 1 second | 240 (51%) |
| `pe-sieve` after 20 seconds, the run above | 173 (37%) |

That closes 119 of the 186 samples between 359 and 173. The 67 that stay are mostly samples that quit within a second. With one try each, `mal_unpack` with `/hooks` (276) and `oepdump` without its debugger (295) are close.

A sample counts when readable program code came out. Real malware has no answer key, so this does not say that every byte is right or that the dump runs, and code that Themida or VMProtect turned into their own bytecode stays that way. The samples and the scoring rule were fixed before the run. More in [Limits](#limits).

45 of the 470 never started, because the virtual machines are a bare Windows 10 without the runtime DLLs those programs need. With Microsoft's DLLs added, `oepdump` opened 37 of the 45 and `pe-sieve` 24. The other 8 still lacked some DLL. Counting those, it is 396 (84%) against 197 (42%). The first number is the one fixed before the run.

## Download

[Releases](https://github.com/Wahid7852/packerlab/releases) has `oepdump.exe`, `oepdump64.exe` and 30 packed test programs with their originals. The current version is 1.1. It also saves programs that wipe their own header in memory, where 1.0 wrote no file or a broken one. Antivirus may flag them: the programs are packed on purpose, and an unpacker controls and reads another process. `oepdump` **runs** the file you give it, so use it on malware only inside an offline VM you can reset.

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
| `unipacker`, default (emulated) | 0/6 | 0/6 | 0/6 | 0/6 | | 0/6 | 5/5 | 0/6 |
| `upx -d` (static) | 0/6 | 0/6 | 0/6 | 0/6 | | 6/6 | 0/5 | 0/6 |

Every row carries its mode (`static`, `emulated`, `dynamic-wine`, `live`). Only `live`, a run on real Windows, is final. A blank cell was not tried. `oepdump` has a head start, see [Limits](#limits).

Correction, 2026-12-24: this table used to say 0/5 for `unipacker` on MPRESS. That was our mistake. Its dumps were compared with a slightly different build of the same programs. It recovers all five.

### Why they fail

Each failure was run again with one thing changed. If it then succeeds, that thing was the cause (`results/causes.json`, made with `tools/live_cause.py` and `tools/cause_emu.py`).

| Tool | What was changed | Result |
|---|---|---|
| `pe-sieve`, `mal_unpack` (live) | the real entry point is written into the running program's header | L1, L2, L3, UPX and MPRESS go from 0 to 29 of 29, for each tool |
| both, on L4 | the same, and the first instructions are left in place | 0 to 6 of 6. The second decrypt layer alone stops neither tool |
| both, on Petite | the same, plus the most thorough import mode and the import trampolines undone | 0 to 6 of 6. Without undoing the trampolines, 0 |
| `mal_unpack`, no dump at all on 10 boxes | `/hooks` switched on | a dump for all 10, then the same causes as above |
| `unipacker` (emulated), UPX | TLS callbacks removed before packing | 0 to 6 of 6 |
| `unipacker` (emulated), stopped at the wrong place | told the real entry point | L1 and L2 with default settings and MPRESS with write-then-execute on all recover |

These tests use the known answer, so they explain a failure. They are not a way to unpack an unknown file.

## Packer layers

| Layer | Box on the site | Technique |
|---|---|---|
| L1 | scrambled | XOR `.text`, stub decrypts and jumps to the original entry point |
| L2 | hides if watched | L1 + anti-debug (`PEB.BeingDebugged`, `NtGlobalFlag` heap-debug bits). `packer -k` also asks the kernel |
| L3 | hidden powers | L1 + API hashing, `kernel32` import descriptor deleted and resolved by hash |
| L4 | missing first page | L1 + second decrypt layer and stolen entry bytes |
| L5 | borrowed costume | process hollowing (live Windows only, not part of `exam`) |

Each layer is an independent toggle on top of L1, so a failure can be re-run with one layer removed. The layer whose removal flips fail to pass is the one actually responsible.

## Stage beacons

Every beacon-enabled sample writes a monotonic marker to a private ring file at fixed points: `S0` stub entered, `S1` anti-debug check passed (L2), `S2` imports resolved (L3), `S3` `.text` decrypted, `S4` tail jump to the real entry point. The harness reads this after each run and compares it against what the unpacker actually dumped, which is what turns "it failed" into a specific, attributable cause.

## Detection

`results/detection/` has YARA rules for the stub and for a writable and executable entry section, plus two Sigma rules for the L5 hollowing. The YARA rules match every packed sample and 24 of 24 live pe-sieve dumps, with no hits on 735 unrelated 32-bit binaries (`tools/test_yara.py`). The Sigma rules were run against a real Sysmon log of all 30 L1 to L5 samples (`tools/test_sigma.py`): Sysmon's own "image is replaced" event fired on 6 of 6 hollowed programs and on nothing else. That log is one short run on a clean Windows Sandbox, so it says little about noise on a busy machine.

The same programs were held open in a sandbox while its whole memory was saved, and Volatility 3 was run on the image (`results/detection/volatility_l1_l5.json`). `malfind`, `hollowprocesses` and `ldrmodules` each name the 6 hollowed programs. None of them says anything about the other 27 packed programs, which decrypt in place inside their own file's memory. The YARA stub rule finds those: 24 of 24 for L1 to L4. `malfind` also flagged PowerShell, a known false alarm.

## Limits

- **`oepdump` has a head start on the boxes.** It was built against them, and UPX, MPRESS and Petite each beat it at first. So 47 of 47 says little about other packers.
- **My packers are 32-bit and simpler than commercial ones.** `oepdump64` was only checked on 11 programs of our own.
- **Real malware has no answer key.** "Opened" means that readable code came out, not that the dump runs. Code that Themida or VMProtect turned into their own bytecode stays closed.
- **The real start is harder to find than the code.** On the first 71 real samples `oepdump` found it for 8. Themida notices the debugger, so use `-w` there and then `tools/find_start.py`, which rarely helps with 64-bit Themida.
- **The result depends on which files you count.** In a blind test on 150 other samples `oepdump` opened 59 (39%). 77 of the 150 were readable before any tool touched them, so the large run took such files out first.
- **The samples ran without a network, and nobody clicked or typed.** Some malware waits for that.
- **`pe-sieve` and `mal_unpack` do not try to find the start.** Their low scores on the boxes come from that, not from missing code.

How each number came about, with the mistakes on the way, is in [the test history](docs/HISTORY.md).

## Tests

```bash
for t in tools/test_{groundtruth,harness,l1,l2,l3,l4,l5,cli,yara,sigma,find_start}.py; do .venv/bin/python "$t" || break; done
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
