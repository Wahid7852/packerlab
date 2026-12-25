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

- The packers are x86 only. `oepdump` also has a 64-bit build (`oepdump64`), checked live on 6 UPX and 5 MPRESS programs of our own: start and code exact, 98% of the imports.
- pe-sieve (and mal_unpack, built on it) is a detector and dumper, not an entry point finder. It recovers the code; its `oep-unrecovered` rows are outside what it sets out to do.
- These packers are much simpler than commercial protectors. Results describe the techniques here and nothing else.
- `oepdump` was developed against these samples, so 47 of 47 is not a claim about other packers. All three outside packers beat it on first contact:
  - UPX, 0 of 6: it calls TLS callbacks itself and keeps the import table in an executable section.
  - MPRESS 2.19, 0 of 5: the dumper stopped at the second stage of the stub. MPRESS refuses TLS callbacks, so the TLS directory is cleared first and `tls.exe` is left out.
  - Petite 2.4, 0 of 6: it changes the protection of its own code, which removed the dumper's page guards, and sends about half the imports through trampolines.

  Each was fixed with a general rule, not a check for that packer, but none of them is an unseen test now.
- Our own programs hid a bug from us. They all carry the `NX_COMPAT` flag, and without it Windows lets a program run code from any page, which blinded the dumper completely. Real malware showed it, not our tests. `tools/test_oepdump.py` now runs every packer without the flag too.
- On 71 real packed malware samples (Windows Sandbox, no network, none of them stored here), `oepdump` found the true start of 8: PECompact 5, MPRESS 2, Themida 1. The five PECompact files are the same program, so that is four different programs. Real samples have no known original, so this means readable compiled code, a working import list and a start that looks like one when read by hand. The dumper was fixed while looking at these samples, so this is not a blind test.
- Getting readable code back without the start is easier. `oepdump` did that for 28 of the 71 with its two modes together (Themida 19 of 36), `pe-sieve` for 20 (Themida 16). An earlier version of this page said `pe-sieve` unpacked none. That rule asked for an import list inside the dump, and `pe-sieve` writes the names to a separate file, so the rule was unfair to it.
- Themida notices the debugger. Seven stalled samples were rerun: all seven stay packed under a bare debugger with none of our tricks, and six of them unpack when nothing is attached. The five we asked for their window text all showed a message box saying a debugger was found, even with every debugger question that goes through ntdll answered "no". `oepdump -w` attaches no debugger and waits for the code to appear. It cannot tell where the program starts, so `tools/find_start.py` looks for it afterwards.
- `unlicense` 0.4.0, a public unpacker made for Themida, was run on the same 36 Themida samples. It uses no debugger. It gave readable code for 10, all of them among the 19 `oepdump` opens. On two samples whose code was never hidden it recovered the import list, 3 names before and about 90 after. It never reached the start of 13 within 90 seconds, 8 refused the helper it injects, and 3 could not be started. Eight of the failures were run again alone, one copy each, and none opened. The release is from 2023 and the test machine runs a much newer Windows, which may cost it some. Of the 10 start addresses it named, 4 match the compiler's start code and we already had those. The rest are ordinary functions, so the real start was probably turned into Themida's own bytecode.
- `find_start.py` reads a dump and looks for the few instructions every compiler puts at the start of a program (Visual C++, mingw, Delphi, Visual Basic 6, Go), or the entry method of a .NET program. On the same 71 samples it names a start for 24, and 23 of those are not visible in the packed file. Where the debugger also found one, the two agree 8 times out of 8. For three Themida samples, all the same program, Themida had replaced the start with a jump to itself: the address is right, the code there is gone. In 64-bit Themida samples it usually finds nothing. L4 steals the first bytes of our own programs, which used to leave it without an answer there too. That is solved, see `--fix` below.
- Blind test: 150 more real samples that nobody looked at while the tools were written, picked by packer detection rules, with the list and the scoring rule fixed before the run. `oepdump` got readable code out of 59 (39%), `pe-sieve` out of 34. It opened 26 that `pe-sieve` did not, `pe-sieve` opened 1 that it did not. The 59 files are about 45 different programs, because 12 of the PECompact ones are the same program.
- 77 of those 150 already had readable code before any tool touched them, and apart from one they count as not opened. When we looked afterwards, 54 of them hold ordinary unpacked code, so the detection rule had matched something else in the file. The other 23 are mostly scrambled with some code in between, which our rule cannot score. On the 73 files that were locked to begin with, `oepdump` has 58 and `pe-sieve` 34: Themida 17 of 25, PECompact 25 of 28, ASPack 8 of 8, MPRESS 5 of 5, VMProtect 2 of 5, Enigma 1 of 2. That split was made after the run, so for the blind test 59 of 150 is the number to quote. The large run fixed the split beforehand.
- The blind test also found a fault in our debugger mode. In 20 samples both it and `find_start.py` name a start. They agree on 14. In the other 6 the compiler's start code sits at the address `find_start.py` gives and the debugger stopped somewhere later. The debugger only traps pages it saw being written, so a start on a page the packer also runs from slips past. `find_start.py --fix` puts the right address into the dump when it recognises the compiler's start code. On 248 dumps of our own programs it kept all 119 correct starts, repaired 72 wrong ones and gave no answer on 57. A later rule for starts whose first instructions were stolen (our L4) closed that gap on the 196 dumps we still have: 185 answers before, 196 now, all right, and no answer changed on 1,334 ordinary Windows programs.
- The first blind run was thrown away: one sample infects files and overwrote other samples' results. The second run used a fresh sandbox per batch with planted files to catch that. Four samples still overwrote files, each alone in its own sandbox, and one did not finish. None of those five count as opened.
- Large run: 1,106 samples from MalwareBazaar, drawn by packer label. 612 had readable code before any tool touched them and 24 were DLLs, so 470 were left. They ran on Windows 10 in Hyper-V machines with no network, each run from a clean checkpoint. 189 opened only with `oepdump`, 3 only with `pe-sieve`. The 359 files are 290 different programs, and the 21 PECompact ones only 8, so no percentage is given there.
- The packer names in that table are the labels the files came with. 21 of the 470 do not match the rule behind their label. Without them it is 342 and 163 of 449.
- Of the 111 that `oepdump` missed, 45 lacked a DLL and one more needed a function its DLL did not have, 11 are files Windows refuses to start, 9 had a result that was overwritten or not finished, and 45 are misses of the tool or wins of the packer.
- The 71 samples were run again in the same virtual machines: `oepdump` 29, `pe-sieve` 19, so the change from Windows Sandbox made little difference.
- The large run holds up when repeated. 200 of the 470, drawn before the run, went through both tools two more times. `oepdump` gave the same answer all three times for 198 of them and `pe-sieve` for 199.
- Nobody moved the mouse in the large run, and some malware waits for that. 52 samples that neither tool had opened, all seen starting, were run again with a moving pointer and, next to it, without one. None opened only with the mouse. Nobody clicked or typed, so that is still untested.
- The large run and its repeats were measured with `oepdump` 1.0.
- `find_start.py` can be wrong. On 1,227 ordinary programs from a Windows 11 machine it answered 1,144 times and was right 1,131 times (98.9%). Most of the 13 misses are Microsoft's own licensing tools, which run something else before the compiler's start.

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
