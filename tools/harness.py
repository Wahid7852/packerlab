#!/usr/bin/env python3
"""Run unpackers against packed corpus programs, score against ground truth, label the cause, write results/matrix.json.

Usage: harness.py [--tools null,unipacker] [--layers L1] [--out results/matrix.json]

mode of a row says how it ran: `emulated` (unipacker, no OS), `dynamic-wine`, `live` (real Windows). Only `live` is final.
"""
import argparse, glob, json, os, re, shutil, subprocess, sys, tempfile, time
sys.path.insert(0, os.path.dirname(__file__))
from score import score
from steal import steal_len

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
KEY = "5a3c91e7"
LABELS = ["recovered", "tool-crashed", "no-dump", "sample-crashed", "early-exit", "anti-analysis-tripped",
          "dumped-too-early", "oep-unrecovered", "oep-bytes-stolen", "imports-unrecovered"]


def verdict(f):
    """f: tool_crashed, dump (path or None), score (dict or None), optional stages/exit_abnormal when the sample was observed."""
    if f.get("tool_crashed"):
        return "tool-crashed"
    stages = f.get("stages")
    if stages is not None and 4 not in stages:  # sample never took its tail jump while observed: the sample is the cause, dump or not
        if f.get("exit_abnormal"):
            return "anti-analysis-tripped" if 1 in stages else "sample-crashed"
        return "early-exit"
    if not f.get("dump"):
        return "no-dump"
    s = f["score"]
    if s["text_match"] < 0.5:
        return "dumped-too-early"
    if not s["oep_ok"]:
        return "oep-unrecovered"
    if not s.get("oep_bytes_ok", True):  # right entry, but the first bytes there are the packer's jmp, not the program's code
        return "oep-bytes-stolen"
    if s["imports"] < 0.9:
        return "imports-unrecovered"
    return "recovered"


def pack(layer, src, dst):
    """L1 is ours. UPX is a known packer used as a control: the scorer and the tools must work on it before L1 failures mean anything."""
    if layer == "UPX":
        r = subprocess.run(["upx", "-q", "--best", src, "-o", dst], capture_output=True, text=True, timeout=60)
        if r.returncode != 0:
            return None
        return {"key": None, "oep_rva": score(src, src)["orig_oep_rva"], "text_len": None}
    if layer in ("MPRESS", "PETITE"):  # Windows-only packers: samples are made there once and read from results/runs/ext/<LAYER>_<program>
        ready = os.path.join(ROOT, "results/runs/ext", f"{layer}_{os.path.basename(src)}")
        if not os.path.exists(ready):
            return None
        shutil.copy(ready, dst)
        return {"key": None, "oep_rva": score(src, src)["orig_oep_rva"], "text_len": None}
    assert layer in ("L1", "L2", "L3", "L4"), "unknown layer"
    flags = {"L2": ["-a"], "L3": ["-i"]}.get(layer, [])
    if layer == "L4":  # second decrypt layer plus stolen entry bytes, the cut chosen per program
        try:
            n = steal_len(src)
        except ValueError:  # entry point has no clean relative-free cut; skip this program for L4 like a packer refusal
            return None
        flags = ["-m", "-s", str(n)]  # each layer is L1 plus one toggle, so L1 vs L2/L3 is the ablation
    r = subprocess.run([os.path.join(ROOT, "build/packer")] + flags + [src, dst, KEY], capture_output=True, text=True, timeout=30, check=True)
    return json.loads(r.stdout)


def run_null(packed, work, info):
    return {"dump": packed, "tool_crashed": False, "note": "control: the packed file itself"}


def run_unipacker(packed, work, info):
    out = os.path.join(work, "uni_out"); os.makedirs(out, exist_ok=True)
    try:
        r = subprocess.run([os.path.join(ROOT, ".venv/bin/unipacker"), "-d", out, packed], input="ep\n\n", capture_output=True,
                           text=True, timeout=600)
    except subprocess.TimeoutExpired:
        return {"dump": None, "tool_crashed": True, "note": "timeout 600s"}
    dumps = glob.glob(os.path.join(out, "unpacked_*"))
    log = re.sub(r"\x1b\[[0-9;]*m", "", r.stdout + r.stderr)
    hop = next((l.strip() for l in log.splitlines() if "Section hopping" in l), None)
    return {"dump": dumps[0] if dumps else None, "tool_crashed": r.returncode != 0 and not dumps, "note": hop or ""}


def run_unipacker_wx(packed, work, info):
    """same unipacker, section-hop check off and write-then-execute check on (API only, the CLI cannot set it)"""
    out = os.path.join(work, "uni_wx.exe")
    try:
        r = subprocess.run([os.path.join(ROOT, ".venv/bin/python"), "-I", os.path.join(ROOT, "tools/uni_api.py"), packed, out, "wx"],
                           capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        return {"dump": None, "tool_crashed": True, "note": "timeout 300s"}
    log = re.sub(r"\x1b\[[0-9;]*m", "", r.stdout + r.stderr)
    hit = next((l.strip() for l in log.splitlines() if "written to before" in l), "")
    return {"dump": out if os.path.exists(out) else None, "tool_crashed": r.returncode != 0 and not os.path.exists(out), "note": hit}


def run_upx_d(packed, work, info):
    out = os.path.join(work, "upx_out.exe")
    r = subprocess.run(["upx", "-q", "-d", packed, "-o", out], capture_output=True, text=True, timeout=60)
    msg = (r.stdout + r.stderr).strip().splitlines()
    note = next((l.strip() for l in msg if "not packed" in l.lower() or "error" in l.lower()), "")
    ok = r.returncode == 0 and os.path.exists(out)
    note = note.replace(packed, os.path.basename(packed))  # no local paths in published results
    return {"dump": out if ok else None, "tool_crashed": False, "note": note or ("upx -d refused the file" if not ok else "")}


def run_oracle(packed, work, info):
    """Positive control: undo L1 with the known key and OEP. Proves the scorer can say recovered."""
    import pefile
    pe = pefile.PE(packed)
    t = next(x for x in pe.sections if x.Name.rstrip(b"\0") == b".text")
    k = int(info["key"], 16).to_bytes(4, "little")
    raw = pe.get_data(t.VirtualAddress, info["text_len"])
    if info.get("multilayer"):
        k2 = int(info["key2"], 16).to_bytes(4, "little"); raw = bytes((b - k2[i & 3]) & 255 for i, b in enumerate(raw))
    out_b = bytearray(b ^ k[i & 3] for i, b in enumerate(raw))
    if info.get("stolen_n"):
        o = info["oep_rva"] - t.VirtualAddress; out_b[o:o + info["stolen_n"]] = bytes.fromhex(info["stolen_hex"])
    pe.set_bytes_at_offset(t.PointerToRawData, bytes(out_b))
    pe.OPTIONAL_HEADER.AddressOfEntryPoint = info["oep_rva"]
    out = os.path.join(work, "oracle.exe"); pe.write(out)
    return {"dump": out, "tool_crashed": False, "note": "control: known key and OEP"}


# name: (mode, fn, layers it applies to). upx -d reads the file and never runs it, so its mode is static.
TOOLS = {"null": ("emulated", run_null, None), "oracle": ("emulated", run_oracle, {"L1", "L2", "L3", "L4"}),
         "unipacker": ("emulated", run_unipacker, None), "unipacker+wx": ("emulated", run_unipacker_wx, None), "upx-d": ("static", run_upx_d, None)}
LAYER_KIND = {"L1": "ours", "L2": "ours", "L3": "ours", "L4": "ours", "UPX": "known", "MPRESS": "known", "PETITE": "known"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tools", default="null,oracle,unipacker,unipacker+wx,upx-d"); ap.add_argument("--layers", default="L1,L2,L3,L4,UPX")
    ap.add_argument("--out", default=os.path.join(ROOT, "results/matrix.json"))
    a = ap.parse_args()
    rows = []
    with tempfile.TemporaryDirectory(prefix="harness-") as work:
        for layer in a.layers.split(","):
            for src in sorted(glob.glob(os.path.join(ROOT, "corpus/build/*.exe"))):
                name = os.path.basename(src)
                if layer in ("MPRESS", "PETITE"):  # these boxes were packed from the live corpus, so that build is the answer key
                    src = os.path.join(ROOT, "corpus/build-hold", name)
                packed = os.path.join(work, f"{layer}_{name}")
                info = pack(layer, src, packed)
                if info is None:
                    print(f"{layer} {name:12} skipped: packer refused the program", flush=True); continue
                for tool in a.tools.split(","):
                    mode, fn, only = TOOLS[tool]
                    if only and layer not in only:
                        continue
                    wd = os.path.join(work, f"{tool}_{layer}_{name}"); os.makedirs(wd)
                    t0 = time.time(); f = fn(packed, wd, info); dt = round(time.time() - t0, 1)
                    f["score"] = score(src, f["dump"]) if f.get("dump") else None
                    v = verdict(f)
                    rows.append({"program": name, "layer": layer, "tool": tool, "mode": mode, "verdict": v,
                                 "score": f["score"], "note": f.get("note", ""), "seconds": dt,
                                 "truth": {"oep_rva": info["oep_rva"], "key": info["key"]}})
                    tm = f["score"]["text_match"] if f["score"] else None
                    print(f"{layer} {name:12} {tool:10} {v:20} {tm} {f.get('note', '')[:50]}", flush=True)
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    layers = {l: {"kind": LAYER_KIND[l]} for l in a.layers.split(",")}
    if os.path.exists(a.out):  # keep what this run did not redo: other tools and layers, and live rows, which only live_ingest.py can make
        old = json.load(open(a.out)); redone = {(t, l) for t in a.tools.split(",") for l in a.layers.split(",")}
        rows += [r for r in old["rows"] if r["mode"] == "live" or (r["tool"], r["layer"]) not in redone]
        layers = {**old["layers"], **layers}
    json.dump({"schema": 1, "labels": LABELS, "layers": layers, "rows": rows}, open(a.out, "w"), indent=1, sort_keys=True)
    open(a.out, "a").write("\n")


if __name__ == "__main__":
    main()
