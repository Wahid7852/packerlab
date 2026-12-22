# Security review, L1 packer, stub and web page

Date 2026-12-11. Scope: `src/packer.c`, `src/stub_x86.c`, `src/Makefile`, `tools/*`, `web/*`. Method: full manual read of the loader code, plus a mutation fuzzer (`tools/fuzz_packer.py`) against the ASAN and UBSAN build, 9,500 inputs over three seeds, 0 sanitizer reports. The `/security-review` skill could not run because the repo has no remote to diff against, so this review was done by hand and is not a substitute for a second pair of eyes.

## Fixed

- **Section RVA plus size wrapped uint32** (`packer.c`). A header with `rva=0xFFFFFF00` was accepted and produced a silently corrupt output, with `.pk` placed over an existing section. No memory corruption, but a wrong file with a success exit code. Now refused, regression case `wrapping_section` in `tools/test_l1.py`.
- **Unescaped value in the dashboard detail** (`web/app.js` as it was then; the page was rewritten on 2026-12-22 and keeps the same rule). `seconds` was interpolated into `innerHTML` raw. Every other dynamic string already went through `esc()`. Now escaped too. This matters once real samples are run: tool notes carry sample-controlled text (unipacker prints section names), and all of it is escaped.

## Accepted limits, documented in source

- **Thread race on `done`** (stub). A thread attaching during decryption would run encrypted code. Process attach is single threaded in the corpus, so it does not trigger. A lock is the real fix.
- **Output is W+X.** `.text` is made writable and `.pk` is RWX so the stub needs no `VirtualProtect`. Policies that forbid writable executable memory will refuse the output. That is part of why the live row runs on the lab machine.
- **No rebase.** `DYNAMICBASE` is cleared and the stub holds absolute VAs. A rebased load crashes.
- **Key stored in the stub in plaintext.** L1 is meant to be weak, the oracle control depends on it.
- **Beacon builds write `packerlab.bcn` to the current directory** with a relative `CreateFileA`. Beacon builds are for our own corpus only.
- **Beacon export lookup trusts the in-process module.** `find_export` does not range-check the export tables of kernelbase or kernel32. Those are system DLLs mapped by the loader, not input.
- **API and module lookups use 32-bit djb2 hashes.** No collision on Wine's kernelbase (tested). Confirmed on real Windows on 2026-12-12: the live run reached every expected beacon stage for L1 to L3.
- **L4 `-s N` trusts the caller's cut.** The packer bounds-checks the range and refuses a TLS callback inside it, but does not decode instructions. A cut through an instruction or over a relative branch gives a wrong output file, never an out-of-bounds write (`steal.py` picks safe cuts, fuzzed with `-s` on mutated headers). The stolen block is RWX in `.pk` next to the stub.
- **L4 second layer is a byte-add with a key derived from the first.** Weak on purpose, it exists to give a dumper two states to stop in, not to resist analysis.
- **`<out>.tmp` is a predictable name** in the packer. Single-user local tool, so a symlink attack needs an attacker who already controls the output directory.

## L5 (process hollowing), reviewed 2026-12-12

- **Payload PE headers parsed with no bounds checks at runtime** (`stub_hollow`). `pe`, `ibase`, `sizeimg`, section RVAs etc. are read directly from the decrypted embedded blob with no validation like `packer.c`'s own `rva2off`. Safe only because the payload is always our own corpus, packed from a file `packer.c` already validated once at pack time (same bytes). A malformed payload here is a packer bug, not attacker input; this stub must never be pointed at an untrusted file.
- **A failed hollow between `CreateProcessA` succeeding and `ResumeThread` leaks a permanently suspended child.** Every `DIE()` path after the process is created skips cleanup; nothing calls `TerminateProcess`. Not exercised in six runs across wine and real Windows, worth a `TerminateProcess` call on those paths if this ever gets exercised at scale.
- **`NtUnmapViewOfSection(child, NULL)` was tried first and failed under wine** (`STATUS_NOT_MAPPED_VIEW`). Fixed by reading the child's own `PebBaseAddress` via `NtQueryInformationProcess`, then its `ImageBaseAddress` via `ReadProcessMemory`, and unmapping that. Confirmed working on both wine and real Windows.
- **Manual IAT fixup resolves addresses in the parent and writes them into the child.** Correct only because `kernel32`/`ucrtbase`/apiset DLLs are KnownDLLs, mapped at the same base in every process of a boot session; a non-KnownDLL import in a future corpus program would need the DLL loaded inside the child instead. Our mingw corpus only imports KnownDLLs.
- **`ExitProcess` is not a `kernelbase` export under wine**, only `kernel32`'s. `stub_hollow` resolves it from `kernel32` specifically rather than reusing the kernelbase-preferred lookup used for everything else; found via a wine crash (hit the `ud2` fallback because the unresolved pointer was null), fixed before this ever reached real Windows.
- **The loader spawns a second, visible OS process** (a suspended copy of itself) for every run. That's not a bug, it is the artifact this layer exists to produce for stage 7's detection work; `live_run.py`'s `find_child` + `taskkill` clean it up after scanning, a manual run of the exe will leave the resumed child running to completion on its own like any other process.

## OEP-aware dumper (`tools/oepdump.c`) and the stub forwarder change, reviewed 2026-12-12

- **Stub `find_export` now follows forwarded exports** (3 hops max, `#ordinal` and API-set targets refused). It parses the forwarder string out of a system DLL's export directory, the same trust as every other export read in the stub. Reason for the change: L3 left kernel32 forwards (critical sections) as null IAT slots, the CRT's TLS callback called through one, and the loader swallows that exception only when no debugger is attached. Any debugger-based tool saw a crash that the plain run hid.
- **The dumper reads attacker-controlled memory once it meets real samples**: the target's own PE headers, and the export tables of every DLL the target loads (a sample can load a crafted one). One validator, `nt_of()`, accepts a header block (DOS magic, `e_lfanew` and the NT header inside the buffer, 32-bit optional header with all 16 data directories, whole section table inside the buffer). Found in review and fixed before first use on anything but the corpus: an unchecked `e_lfanew` in three places, `SizeOfOptionalHeader` moving the section table past the header buffer, `NumberOfSections` up to 65535 against a loop that assumed 20, a DLL name and export names that `strlen` could read past the end of the image copy (`str_at` bounds them to 256 bytes inside the copy), and an O(functions x names) export scan a hostile DLL could stretch to minutes (now one pass; the forwarder alias scan is capped at 8192 forwarders per module).
- **Not covered** (until 2026-12-22, see below): the dumper has only been run against our own corpus. There is no hostile-input test because a mangled header stops the sample from loading at all, so the post-load paths cannot be reached from a file. Run it on real samples only in the sandbox, and treat a crash there as a finding to fix, not noise.
- **Dump is not runnable.** The output has file alignment set to section alignment and a rebuilt import section (`.plimp`); it is for static analysis and scoring. Relocations are untouched.
- **Debugger-visible**: the dumper clears `PEB.BeingDebugged` and the debug-heap `NtGlobalFlag` bits, nothing else. A sample that checks `NtQueryInformationProcess(ProcessDebugPort)`, timing, or `CheckRemoteDebuggerPresent` still sees it. L2 only checks the PEB, so it is beaten; a stronger layer would not be. Changed 2026-12-22, see below.
- **Page-protection tracking needs DEP.** This note used to say a machine with DEP off was the only problem. That was wrong: Windows turns DEP off per program for any 32-bit exe without `NX_COMPAT`, and the dumper then saw nothing and reported no OEP. Every program in our corpus has the flag, so no test could catch it. Fixed 2026-12-22, see below.

## Dumper changes after the first real samples, reviewed 2026-12-22

- **Ordinary children were counted as unpacked programs.** The dumper treated every child process as a hollowed one, so real samples that start `cmd.exe` came back as clean dumps of `cmd.exe`. A child is now watched only when its headers in memory differ from its file. Known gap: a payload written under untouched headers passes for an ordinary child.
- **`NtProtectVirtualMemory` gets an int3** so a program cannot take the page guards off its own code. The arguments are read from the target's stack and are untrusted: base and size are range-checked before the page loop, and only pages inside the image are answered. Calls returning into ntdll (the loader) run for real. A sample can see the int3 by reading ntdll, and a direct syscall goes round it.
- **Import trampolines are walked, never executed.** `follow()` reads at most 16 instructions from an allow list and accepts the result only when it is an export of a loaded module.
- **DEP is forced on in the target.** `force_dep()` sets `NX_COMPAT` in the target's header in memory before its loader reads it, and `give_exec()` then lets such a program run code from unwatched pages, as it could before. Without the flag the dumper found 0 of 5 of our own programs, with the fix 5 of 5 (wine and live). The changed header bit is visible to a sample that checksums its header. A hollowed child whose payload lacks the flag is not covered.
- **Handler pages are opened before the program gets an exception.** Windows checks that a handler is executable and kills the program with `0xC00001A5` when it is not. `open_handlers()` walks at most 8 records of the target's own handler chain, a list the target controls, and only touches pages inside the image. Pages opened this way are no longer watched.
- **Code written into a later section counts as the packer's engine**, not as the program. A program whose real start is in a later section would be reported with `engine_only: 1` instead of a clean hit.
- **The int3 is never stepped over.** The first version single-stepped past it, and with several threads one step could reach the program as an exception and kill it. It happened on real samples. The hooked instruction is a plain `mov eax, number`, so the dumper does it itself.
- **A TLS callback in a non-executable page is skipped**, which is what the loader ends up doing without a debugger.
- **`tools/sandbox_lab.ps1` turns Smart App Control off.** It refuses to run unless the user is `WDAGUtilityAccount`, the account that exists only inside Windows Sandbox, so it cannot do that to a real desktop.

## 64-bit build and debugger checks, reviewed 2026-12-22

- **Three system calls carry an int3 now**: `NtProtectVirtualMemory`, `NtQueryInformationProcess` and `NtSetInformationThread`. The questions "is there a debugger" (debug port, object and flags) and "hide this thread from the debugger" are answered as if there were none, everything else runs for real. All arguments come from the target. The dumper writes its answers only into the target's own memory, at the addresses the target gave, and never uses them as addresses of its own.
- **What a sample can still do**: read ntdll and see the int3, make the system call itself without going through ntdll, call the 64-bit ntdll from a 32-bit program, ask about itself through a real handle instead of the usual pseudo handle, or time itself. None of these is answered.
- **Closing a bad handle** raises an exception only under a debugger. The dumper swallows it.
- **The 64-bit build shares the source.** It has no trampoline walk and no handler-page step (64-bit handlers come from tables in the file). A stub counts as finished when the stack pointer is back where it was at the entry point, which is weaker evidence than the saved registers the 32-bit build checks.
- **An instruction that runs over into the next page** faults at an address that is not its own. The dumper took that for a data read and looped until the time limit. Six real samples did this, none of ours did. There is a test for it now.
- **`-w` runs the target with no debugger**, so nothing holds it back between start and dump. It reads the target's memory every 20 ms with sizes from the header checked against the image size, freezes it, dumps and kills it. A child process it started is not killed, so use it on malware only in the sandbox.
- **The stub's `-k` option** only reads: three queries about its own process, then the same exit as `-a`. It exists so that the answers above have something to be tested against.
- **`tools/sandbox_mem.ps1` loads a memory driver** (WinPmem) as admin. Like the other script it runs only as the Windows Sandbox account, and it checks the program's sha256 first. The image holds everything in that sandbox's memory, so it is not kept in the repo. Only the trimmed plugin output is.

## Not a risk here, by construction

- The harness never executes samples on the host except our own corpus under Wine. unipacker emulates with Unicorn. Real malware stays in the no-network sandbox only, never this host (see the hard rules in the project README).
- `plate3d.js` uses `innerHTML` only on the constant slab table in the same file.
- Downloaded tools are hashed in `tools/manifest.json` and `web/vendor/MANIFEST.json`, never executed from their directory.

## Before real samples

Treat every string in `matrix.json` as hostile (already escaped in the page), keep `-I` on any Python that reads sample files, and re-run the fuzzer after any parser change.
