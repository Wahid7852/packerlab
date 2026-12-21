#!/usr/bin/env python3
"""Record a real `packerlab why` run into docs/img/demo.gif: every line shown is the program's own output, at the pace it printed
(waits are capped). Usage: python3 tools/demo_gif.py   (needs Pillow and a monospace font)"""
import os, subprocess, textwrap, time
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CMD = "./packerlab why L4 hello -- .venv/bin/python -I tools/uni_api.py {in} {out} wx"
BG, BONE, DIM, EMBER, SAGE, BRASS = "#15100c", "#ece2cf", "#b9ad96", "#e4572e", "#9bb584", "#d4a64a"
FONT = subprocess.run(["fc-match", "-f", "%{file}", "monospace"], capture_output=True, text=True, check=True).stdout
font = ImageFont.truetype(FONT, 17)


def colour(line):
    if line.startswith("$"): return BRASS
    if line.startswith(("verdict", "blame")) or "stolen" in line and "only" in line: return EMBER
    if line.rstrip().endswith(("recovered", "yes")): return SAGE
    return BONE


def frame(lines):
    im = Image.new("RGB", (920, 390), BG); d = ImageDraw.Draw(im)
    for i, l in enumerate(lines):
        d.text((24, 22 + i * 24), l, font=font, fill=colour(l))
    return im


frames, ms = [], []
for n in range(0, len(CMD) + 1, 3):  # the command being typed
    frames.append(frame(["$ " + CMD[:n] + "_"])); ms.append(40)
lines = ["$ " + CMD]
p = subprocess.Popen(CMD, shell=True, cwd=ROOT, stdout=subprocess.PIPE, text=True, env=dict(os.environ, PYTHONUNBUFFERED="1"))
last = time.time()
for line in p.stdout:
    wait = int((time.time() - last) * 1000); last = time.time()
    frames.append(frame(lines)); ms.append(max(80, min(wait, 1200)))
    lines += textwrap.wrap(line.rstrip("\n"), 86, subsequent_indent=" " * 9) or [""]
assert p.wait() == 0 and any(l.startswith("blame:") for l in lines), lines
frames.append(frame(lines)); ms.append(6000)
out = os.path.join(ROOT, "docs/img/demo.gif")
frames[0].save(out, save_all=True, append_images=frames[1:], duration=ms, loop=0, optimize=True)
print(out, os.path.getsize(out) // 1024, "KB", len(frames), "frames")
