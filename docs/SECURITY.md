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

## Not a risk here, by construction

- The harness never executes samples on the host except our own corpus under Wine. unipacker emulates with Unicorn. Real malware stays in the no-network sandbox only, never this host (see the hard rules in the project README).
- `plate3d.js` uses `innerHTML` only on the constant slab table in the same file.
- Downloaded tools are hashed in `tools/manifest.json` and `web/vendor/MANIFEST.json`, never executed from their directory.

## Before real samples

Treat every string in `matrix.json` as hostile (already escaped in the page), keep `-I` on any Python that reads sample files, and re-run the fuzzer after any parser change.
