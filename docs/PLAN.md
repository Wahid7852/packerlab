# packerlab plan

Goal: a test bench that packs benign programs with our own packers, runs unpackers against them, and says why each run failed. See HANDOFF.md for motive and scope. This file is the working plan: where files come from, how each analysis mode works, and the build order.

## Decisions (2026-12-11)

- **32-bit PE first.** unipacker and speakeasy-class emulators handle x86 best. x64 follows once L1 round-trips on x86.
- **Corpus is built fresh from our own C source** (`corpus/src/`), not copied. The 24 original synthetic programs live on desktop-hf146qi (`data/benchmark/synth`), not on this machine, and rebuilding keeps every byte traceable to source we control.
- **Packer core in C** (stub + packer CLI). Harness, ground truth, scoring and the dashboard data layer in Python 3.11 (3.14 breaks lxml, per user rule).
- **Dashboard is a static site** (`web/`) that reads `results/matrix.json`. No backend. Three.js for the 3D piece, written procedurally because Blender is not installed.
- **Design flow:** Penpot mockups first (MCP, needs user OAuth), then build from the mockups with the ui-taste and impeccable skills. Warm palette, editorial type, no card grids, no neon.

## Where files come from

| Need | Source | Notes |
|---|---|---|
| Benign payloads | `corpus/src/*.c`, built with `i686-w64-mingw32-gcc` | installed. Template + feature flags give console/GUI, TLS, resources, DLL variants |
| Packer + stub | `src/` (ours) | stub built as a flat blob with `-nostdlib`, embedded in the packer |
| PE parsing | `pefile` (pip) | pinned in `requirements.txt` |
| Disassembly checks | `capstone` (pip), `objdump`, `radare2` | all installed except capstone |
| UPX | `pacman -S upx` | needs sudo, so a script in `~/` for the user to run |
| unipacker, speakeasy, Qiling | pip, into a Python 3.11 venv | pinned with hashes in `tools/manifest.json` |
| pe-sieve, Scylla | GitHub releases (hasherezade) | Windows only, fetched on desktop-hf146qi, sha256 recorded |
| YARA, Volatility3 | pip / pacman | stage 7 |
| Real malware | `~/research/malware/data/raw` | never copied here. Only touched in no-network sandbox on desktop-hf146qi |

Downloaded tools are untrusted data: each goes in its own directory under `tools/vendor/<name>/`, hash recorded, never run from inside that directory.

## Three analysis modes

- **Static** (no execution, any host): parse the PE, section entropy, import table, entry point, packer stub signatures, diff against ground truth. Runs everywhere, runs first, cannot hurt anything.
- **Dynamic** (controlled run, Linux, wine): run packed benign samples under wine with the beacon buffer, emulate with unipacker/speakeasy/Qiling. Fast iteration. Wine is a smoke test only: anti-debug timing and hollowing semantics differ from real Windows, so no result from wine is final.
- **Live** (real Windows, desktop-hf146qi host run): authoritative. Real debugger-based dumper (hardware breakpoints), pe-sieve, memory dumps for Volatility/malfind. Host run of benign own code is fine. Real malware goes in the no-network sandbox only, which is currently blocked by the Application Control policy (see HANDOFF.md).

Every result row carries its mode (`static`, `emulated` for unipacker-style emulation with no OS, `dynamic-wine`, `live`), so a wine or emulated number never gets mistaken for a live one.

## Stages

Each stage ends with: tests green, an audit pass (`/code-review`, plus `/security-review` where the stage touches loaders), and one commit per small task. Subject only, `git commit -s`, no body, no AI attribution.

0. **Scaffold.** git, `.gitignore`, `NOTES.md`, memory, docs, workspace plugin config, Penpot MCP registered.
1. **Corpus + ground truth.** Template program, build script, 6 variants. `groundtruth.py` extracts hash, OEP, imports, section hashes to JSON. Tests: schema, hash stability across rebuilds.
2. **L1 packer (x86).** XOR `.text`, stub decrypts, jumps to OEP. Manual round-trip: packed run output equals original run output under wine. Tests: byte-identical decrypted `.text`, OEP recorded.
3. **Beacons + harness.** Shared buffer stage markers (S0 to S6), runner, verdict logic (`tool-crashed`, `no-dump`, `sample-crashed`, `early-exit`, `anti-analysis-tripped`, `dumped-too-early`, `oep-unrecovered`, `imports-unrecovered`, or `recovered`; `dumped-too-late` waits for the live dumper), dump distance.
4. **First tool scored.** unipacker on L1 (dynamic, Linux), then pe-sieve on L1 (live, Windows). First real row in the matrix.
5. **L2 to L5**, one per stage, each adds a matrix row and an ablation toggle. L2 anti-debug, L3 API hashing + rebuilt IAT, L4 multi-layer + stolen OEP bytes, L5 hollowing/manual map.
6. **OEP-aware dumper** (Windows, C, Win32 debug API). Validate against ground truth before it ever sees real malware.
7. **Detection.** Artifacts from our runs, YARA + Sigma, test against pe-sieve/malfind/Volatility dumps.
8. **Dashboard.** Mockups in Penpot, static site, 3D PE-layer model, reads the matrix. Can start in parallel once stage 4 produces a real row, so it is never designed against fake data.
9. **Real samples.** Blocked on the Application Control fix. Not planned in detail until unblocked.

## Audit and test gates

- Every stage ships a runnable check (assert-based script or one small `test_*.py`). No framework unless asked.
- Packer and stub code get a second look for the usual C risks: bounds on every PE header read, no trusting section sizes, no integer wrap in size math.
- Ground truth is generated, never hand-written. A test rebuilds and compares.
- Wine results are tagged `mode: dynamic-wine`. Only `mode: live` rows feed the paper track.
- Benign-only rule is checked at stage boundaries: nothing in `corpus/` or `results/` is malware or derived from it.

## Open user actions

- Run `! sudo bash ~/install-packerlab-deps.sh` (upx etc.) when the stage needs it.
- Penpot: in the cli run `/mcp`, pick `penpot`, Authenticate, then in a Penpot file choose MCP, Connect.
- the web app connectors (Canva, Gmail, Drive, Docs, Sheets, Slides, Figma, the tool Docs) cannot be disabled per project from the CLI. Toggle them off in `/mcp` for this workspace if the context cost matters.
- Application Control policy on desktop-hf146qi, for stage 9 only.
