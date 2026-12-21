#!/usr/bin/env bash
# builds dist/ for static hosting: landing page (site/), dashboard (web/) at /dashboard/, its data at /results/matrix.json, screenshots at /img/.
set -euo pipefail
cd "$(dirname "$0")/.."
find dist -mindepth 1 -maxdepth 1 ! -name .vercel -exec rm -rf {} + 2>/dev/null; mkdir -p dist/results dist/img
cp site/landing.css site/scene.js dist/; mkdir -p dist/vendor; cp web/vendor/three.module.min.js dist/vendor/; cp -r web dist/dashboard; cp -r web/fonts dist/fonts; cp site/fonts/* dist/fonts/
cp results/matrix.json dist/results/; cp docs/img/*.png dist/img/
cp site/index.html dist/
echo "dist/ ready"
