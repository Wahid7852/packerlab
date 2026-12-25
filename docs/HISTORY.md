# Test history and details

Everything behind the short list of [limits](../README.md#limits): what was run, what went wrong, and what the numbers do not say. None of the malware is stored here.

## The large run, 470 real samples

- Large run: 1,106 samples from MalwareBazaar, drawn by packer label. 612 had readable code before any tool touched them and 24 were DLLs, so 470 were left. They ran on Windows 10 in Hyper-V machines with no network, each run from a clean checkpoint. 189 opened only with `oepdump`, 3 only with `pe-sieve`. The 359 files are 290 different programs, and the 21 PECompact ones only 8, so no percentage is given there.
- Correction, 2026-12-25: the comparison was missing its main cause. `pe-sieve` was started 20 seconds after the sample, and 218 of the 470 had quit by then. `oepdump` opened 184 of those, `pe-sieve` could open none. Of the 195 that were still running they opened 175 and 173. So the gap shows when each tool looked, not which one unpacks better.
- Correction, 2026-12-25: 56 of the 612 files taken out as readable were locked. In a large scrambled section enough random bytes look like calls to pass the test. The 470 and their results do not change when such chance hits are subtracted.
- The packer names in that table are the labels the files came with. 21 of the 470 do not match the rule behind their label. Without them it is 342 and 163 of 449.
- Of the 111 that `oepdump` missed, 45 lacked a DLL and one more needed a function its DLL did not have, 11 are files Windows refuses to start, 9 had a result that was overwritten or not finished, and 45 are misses of the tool or wins of the packer.
- The large run holds up when repeated. 200 of the 470, drawn before the run, went through both tools two more times. `oepdump` gave the same answer all three times for 198 of them and `pe-sieve` for 199.
- Nobody moved the mouse in the large run, and some malware waits for that. 52 samples that neither tool had opened, all seen starting, were run again with a moving pointer and, next to it, without one. None opened only with the mouse. Nobody clicked or typed, so that is still untested.
- The large run and its repeats were measured with `oepdump` 1.0.

## The blind test, 150 real samples

- Blind test: 150 more real samples that nobody looked at while the tools were written, picked by packer detection rules, with the list and the scoring rule fixed before the run. `oepdump` got readable code out of 59 (39%), `pe-sieve` out of 34. It opened 26 that `pe-sieve` did not, `pe-sieve` opened 1 that it did not. The 59 files are about 45 different programs, because 12 of the PECompact ones are the same program.
- 77 of those 150 already had readable code before any tool touched them, and apart from one they count as not opened. When we looked afterwards, 54 of them hold ordinary unpacked code, so the detection rule had matched something else in the file. The other 23 are mostly scrambled with some code in between, which our rule cannot score. On the 73 files that were locked to begin with, `oepdump` has 58 and `pe-sieve` 34: Themida 17 of 25, PECompact 25 of 28, ASPack 8 of 8, MPRESS 5 of 5, VMProtect 2 of 5, Enigma 1 of 2. That split was made after the run, so for the blind test 59 of 150 is the number to quote. The large run fixed the split beforehand.
- The blind test also found a fault in our debugger mode. In 20 samples both it and `find_start.py` name a start. They agree on 14. In the other 6 the compiler's start code sits at the address `find_start.py` gives and the debugger stopped somewhere later. The debugger only traps pages it saw being written, so a start on a page the packer also runs from slips past. `find_start.py --fix` puts the right address into the dump when it recognises the compiler's start code. On 248 dumps of our own programs it kept all 119 correct starts, repaired 72 wrong ones and gave no answer on 57. A later rule for starts whose first instructions were stolen (our L4) closed that gap on the 196 dumps we still have: 185 answers before, 196 now, all right, and no answer changed on 1,334 ordinary Windows programs.
- The first blind run was thrown away: one sample infects files and overwrote other samples' results. The second run used a fresh sandbox per batch with planted files to catch that. Four samples still overwrote files, each alone in its own sandbox, and one did not finish. None of those five count as opened.

## The first 71 real samples

- On 71 real packed malware samples (Windows Sandbox, no network, none of them stored here), `oepdump` found the true start of 8: PECompact 5, MPRESS 2, Themida 1. The five PECompact files are the same program, so that is four different programs. Real samples have no known original, so this means readable compiled code, a working import list and a start that looks like one when read by hand. The dumper was fixed while looking at these samples, so this is not a blind test.
- Getting readable code back without the start is easier. `oepdump` did that for 28 of the 71 with its two modes together (Themida 19 of 36), `pe-sieve` for 20 (Themida 16). An earlier version of this page said `pe-sieve` unpacked none. That rule asked for an import list inside the dump, and `pe-sieve` writes the names to a separate file, so the rule was unfair to it.
- Themida notices the debugger. Seven stalled samples were rerun: all seven stay packed under a bare debugger with none of our tricks, and six of them unpack when nothing is attached. The five we asked for their window text all showed a message box saying a debugger was found, even with every debugger question that goes through ntdll answered "no". `oepdump -w` attaches no debugger and waits for the code to appear. It cannot tell where the program starts, so `tools/find_start.py` looks for it afterwards.
- `unlicense` 0.4.0, a public unpacker made for Themida, was run on the same 36 Themida samples. It uses no debugger. It gave readable code for 10, all of them among the 19 `oepdump` opens. On two samples whose code was never hidden it recovered the import list, 3 names before and about 90 after. It never reached the start of 13 within 90 seconds, 8 refused the helper it injects, and 3 could not be started. Eight of the failures were run again alone, one copy each, and none opened. The release is from 2023 and the test machine runs a much newer Windows, which may cost it some. Of the 10 start addresses it named, 4 match the compiler's start code and we already had those. The rest are ordinary functions, so the real start was probably turned into Themida's own bytecode.
- The 71 samples were run again in the same virtual machines: `oepdump` 29, `pe-sieve` 19, so the change from Windows Sandbox made little difference.

## Finding the start

- `find_start.py` reads a dump and looks for the few instructions every compiler puts at the start of a program (Visual C++, mingw, Delphi, Visual Basic 6, Go), or the entry method of a .NET program. On the same 71 samples it names a start for 24, and 23 of those are not visible in the packed file. Where the debugger also found one, the two agree 8 times out of 8. For three Themida samples, all the same program, Themida had replaced the start with a jump to itself: the address is right, the code there is gone. In 64-bit Themida samples it usually finds nothing. L4 steals the first bytes of our own programs, which used to leave it without an answer there too. That is solved, see `--fix` above.
- `find_start.py` can be wrong. On 1,227 ordinary programs from a Windows 11 machine it answered 1,144 times and was right 1,131 times (98.9%). Most of the 13 misses are Microsoft's own licensing tools, which run something else before the compiler's start.

## Our own boxes

- The packers are x86 only. `oepdump` also has a 64-bit build (`oepdump64`), checked live on 6 UPX and 5 MPRESS programs of our own: start and code exact, 98% of the imports.
- pe-sieve (and mal_unpack, built on it) is a detector and dumper, not an entry point finder. It recovers the code; its `oep-unrecovered` rows are outside what it sets out to do.
- These packers are much simpler than commercial protectors. Results describe the techniques here and nothing else.
- `oepdump` was developed against these samples, so 47 of 47 is not a claim about other packers. All three outside packers beat it on first contact:
  - UPX, 0 of 6: it calls TLS callbacks itself and keeps the import table in an executable section.
  - MPRESS 2.19, 0 of 5: the dumper stopped at the second stage of the stub. MPRESS refuses TLS callbacks, so the TLS directory is cleared first and `tls.exe` is left out.
  - Petite 2.4, 0 of 6: it changes the protection of its own code, which removed the dumper's page guards, and sends about half the imports through trampolines.

  Each was fixed with a general rule, not a check for that packer, but none of them is an unseen test now.
- Our own programs hid a bug from us. They all carry the `NX_COMPAT` flag, and without it Windows lets a program run code from any page, which blinded the dumper completely. Real malware showed it, not our tests. `tools/test_oepdump.py` now runs every packer without the flag too.
