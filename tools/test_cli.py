#!/usr/bin/env python3
"""CLI checks, real runs. Run: .venv/bin/python tools/test_cli.py   (needs ./packerlab doctor --fix first)"""
import os, subprocess, sys, tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CLI = os.path.join(ROOT, "packerlab")
UNI = [".venv/bin/python", "-I", "tools/uni_api.py", "{in}", "{out}", "wx"]


def run(*args, stdin=""):
    r = subprocess.run([CLI, *args], capture_output=True, text=True, cwd=ROOT, input=stdin, timeout=900)
    return r.returncode, r.stdout + r.stderr


rc, out = run("exam", "--quick", "--", "cp", "{in}", "{out}")  # a "tool" that does nothing
assert rc == 0 and out.count("0/1") == 4 and "dumped-too-early" in out, out
rc, out = run("why", "L1", "hello", "--", "false", "{in}", "{out}")
assert "blame:   plain code encryption" in out, out
rc, out = run("why", "L1", "hello", "--", "upx", "-d", "{in}", "-o", "{out}")  # a refusal is not a crash
assert "no-dump" in out and "tool-crashed" not in out and "your tool said:" in out, out
rc, out = run("why", "L3", "hello", "--", *UNI)
assert "blame:   the hidden imports" in out, out
rc, out = run("why", "L4", "hello", "--", *UNI)
assert "blame:   the stolen entry bytes" in out, out
rc, out = run("exam", "--", "no-such-tool", "{in}", "{out}")
assert rc == 1 and "cannot find" in out, out
rc, out = run("exam", "--", "cp", "{in}")
assert rc == 1 and "{out}" in out, out
rc, out = run("learn", stdin="2\n2\n1\n2\n2\n")
assert rc == 0 and "5/5" in out, out
with tempfile.TemporaryDirectory() as d:
    rc, out = run("make", d); assert rc == 0, out
    rc, out = run("grade", d); assert rc == 0 and "0/6" in out, out  # packed files are not dumps
rc, out = run(stdin="q\n"); assert rc == 0, out
print("ok cli")
