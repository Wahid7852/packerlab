# dashboard design target

`dashboard-target-1440.png` is the approved visual target, exported from the Penpot file "packerlab dashboard" (project "packerlab", board "dashboard / desktop 1440"). No image generation tool was available, so the Penpot mockup is the target the site is built against.

Direction: specimen plate. Warm paper ground, ink text, terracotta for failure, moss for recovered. Fraunces for display, Newsreader for the lede, IBM Plex Mono for data. The matrix is a ruled typographic table, not cards. A procedural 3D slab stack of the PE sections peels apart per packer layer.

Palette: paper `#F2ECE0`, plate `#E9E1D1`, ink `#1E1A15`, muted ink `#5B5247`, rule `#CBBFAA`, failure `#B2472A`, recovered `#4E6B3C`, partial `#B7871F`.

The timeline marker positions in the plate are schematic: they show the order of events (unipacker dumped before S0), not measured times.

## visual verification (2026-12-11)

Target: `dashboard-target-1440.png`, 1440 x 1280, hello.exe x unipacker selected.
Render: Chromium via Playwright, 1440 x 1280 and 390 x 844, fonts loaded, served with `python3 -m http.server` from the repo root, reading the real `results/matrix.json`. Captures: `render-1440.png`, `render-390.png`, `render-plate-failed.png`, `render-plate-recovered.png`.
Method: full-page capture compared against the target by eye, region by region (header, hero, stats, plate, matrix, detail). Fixed after the first pass: slab labels overlapped the slabs, the peeled `.pk` slab was clipped, a doubled rule above the detail block, the `.pk` note overflowed the plate, timeline labels collided at 390px, the matrix hid the unipacker column at 390px.
States exercised: failed (hello x unipacker), recovered (hello x oracle, `.text` turns pale green, `.pk` fades), results file missing (error state, headline and lede explain how to serve), 390px layout.

Known differences from the target and gaps:
- The 3D plate is orthographic and rotated, the target drew flat oblique parallelograms. Same structure, different projection.
- The page opens on the first failing non-control row (compute.exe), the target shows hello.exe. Clicking hello.exe reproduces the target values.
- Not checked: keyboard-only walkthrough, a contrast audit, the no-WebGL fallback, widths between 560 and 960 other than by CSS reading.
- This is not a pixel-exact 1:1 match, so do not claim one.

Update after the UPX layer and the unipacker wx tool landed: `render-1440.png` and `render-1440-upx.png` are recaptures on the 54-run matrix (UPX row selected shows the L1-only plate dimmed). `render-390.png` and the two plate captures are from the earlier 18-run data and were not retaken; the 390 layout was not re-verified with five tool columns.

Responsive recheck (2026-12-11): at 390 and 768 wide the five tool columns collided or scrolled sideways. The matrix now switches to dots and short column names (null, orcl, uni, uni+wx, upx-d) at 900px and below. Checked at 390, 768 and 1440, no horizontal page overflow at any of them. `render-390.png` is a recapture. `render-plate-failed.png` and `render-plate-recovered.png` are still from the 18-run data. Still not checked: keyboard-only walkthrough, contrast audit, no-WebGL fallback.
