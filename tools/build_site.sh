#!/usr/bin/env bash
# builds dist/ for static hosting: the site (web/) at the root, its data at /results/matrix.json, screenshots at /img/.
set -euo pipefail
cd "$(dirname "$0")/.."
find dist -mindepth 1 -maxdepth 1 ! -name .vercel -exec rm -rf {} + 2>/dev/null; mkdir -p dist/results dist/img dist/dashboard
cp -r web/. dist/
cp results/matrix.json dist/results/; cp docs/img/*.png dist/img/
# the old dashboard address points at the full table
echo '<!doctype html><meta charset="utf-8"><title>packerlab</title><meta http-equiv="refresh" content="0; url=../#all"><a href="../#all">all results</a>' > dist/dashboard/index.html
echo "dist/ ready"
