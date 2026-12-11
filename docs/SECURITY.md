# Security review, L1 packer, stub and dashboard

Date 2026-12-11. Scope: `src/packer.c`, `src/stub_x86.c`, `src/Makefile`, `tools/*`, `web/*`. Method: full manual read of the loader code, plus a mutation fuzzer (`tools/fuzz_packer.py`) against the ASAN and UBSAN build, 9,500 inputs over three seeds, 0 sanitizer reports. The `/security-review` skill could not run because the repo has no remote to diff against, so this review was done by hand and is not a substitute for a second pair of eyes.

## Fixed

- **Section RVA plus size wrapped uint32** (`packer.c`). A header with `rva=0xFFFFFF00` was accepted and produced a silently corrupt output, with `.pk` placed over an existing section. No memory corruption, but a wrong file with a success exit code. Now refused, regression case `wrapping_section` in `tools/test_l1.py`.
- **Unescaped value in the dashboard detail** (`web/app.js`). `seconds` was interpolated into `innerHTML` raw. Every other dynamic string already went through `esc()`. Now escaped too. This matters once real samples are run: tool notes carry sample-controlled text (unipacker prints section names), and all of it is escaped.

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

## Not a risk here, by construction

- The harness never executes samples on the host except our own corpus under Wine. unipacker emulates with Unicorn. Real malware stays in the no-network sandbox only, never this host (see the hard rules in the project README).
- `plate3d.js` uses `innerHTML` only on the constant slab table in the same file.
- Downloaded tools are hashed in `tools/manifest.json` and `web/vendor/MANIFEST.json`, never executed from their directory.

## Before real samples

Treat every string in `matrix.json` as hostile (already escaped in the page), keep `-I` on any Python that reads sample files, and re-run the fuzzer after any parser change.
