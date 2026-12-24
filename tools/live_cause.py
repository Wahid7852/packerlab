#!/usr/bin/env python
"""WINDOWS SIDE. Stdlib only. Tests why pe-sieve and mal_unpack fail on the boxes: every box runs once per variant, and a variant differs from its
control in one thing only. `entry` writes the program's real entry point into the header of the running process, so the tool reads the truth there.
Usage: python live_cause.py <bundle_dir> <pe-sieve32.exe> <mal_unpack.exe> <out_dir> [workers]
Our own harmless corpus only, never real malware."""
import ctypes, json, os, shutil, struct, subprocess, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor
K = ctypes.WinDLL("kernel32", use_last_error=True); N = ctypes.WinDLL("ntdll"); K.OpenProcess.restype = ctypes.c_void_p; V = ctypes.c_void_p
#          variant        tool        its control   extra flags                 fix the entry point in memory (2: and undo import trampolines)
VARIANTS = {"s": ("pe-sieve", None, ["/imp", "1"], False), "s_entry": ("pe-sieve", "s", ["/imp", "1"], True),
            "s_entry_r2": ("pe-sieve", "s_entry", ["/imp", "5"], True),
            "s_entry_r2_iat": ("pe-sieve", "s_entry_r2", ["/imp", "5"], 2),
            "m": ("mal_unpack", None, ["/imp", "1"], False), "m_hooks": ("mal_unpack", "m", ["/imp", "1", "/hooks"], False),
            "m_t": ("mal_unpack", "m", ["/imp", "1", "/trigger", "T"], False), "m_t_entry": ("mal_unpack", "m_t", ["/imp", "1", "/trigger", "T"], True),
            "m_t_hooks_entry": ("mal_unpack", "m_t_entry", ["/imp", "1", "/trigger", "T", "/hooks"], True),
            "m_t_entry_r2": ("mal_unpack", "m_t_entry", ["/imp", "5", "/trigger", "T"], True), "m_t_entry_r2_iat": ("mal_unpack", "m_t_entry_r2", ["/imp", "5", "/trigger", "T"], 2)}

def set_entry(pid, rva):
    """AddressOfEntryPoint of the main image of a 32-bit process. returns the old value, None if it could not be changed"""
    h = K.OpenProcess(0x0438, False, pid)   # query, read, write, change protection
    if not h: return None
    h = V(h); peb = ctypes.c_size_t(); b = ctypes.create_string_buffer(4); old = ctypes.c_ulong(); n = ctypes.c_size_t()
    rd = lambda a: struct.unpack("<I", b.raw)[0] if K.ReadProcessMemory(h, V(a), b, ctypes.c_size_t(4), ctypes.byref(n)) else None
    try:
        if N.NtQueryInformationProcess(h, 26, ctypes.byref(peb), ctypes.sizeof(peb), None) or not peb.value: return None   # 26: the 32-bit PEB
        base = rd(peb.value + 8); lfa = base and rd(base + 0x3C)
        if not lfa: return None
        a = base + lfa + 0x28; was = rd(a)
        if not K.VirtualProtectEx(h, V(a), ctypes.c_size_t(4), 4, ctypes.byref(old)): return None
        K.WriteProcessMemory(h, V(a), struct.pack("<I", rva), ctypes.c_size_t(4), ctypes.byref(n)); K.VirtualProtectEx(h, V(a), ctypes.c_size_t(4), old.value, ctypes.byref(old))
        return was if rd(a) == rva else None
    finally: K.CloseHandle(h)

def undo_trampolines(pid, slots):
    """import slots that lead through `push x; rol [esp], n; ret` (Petite) get the real address. slots: RVAs known from the original. returns how many"""
    h = V(K.OpenProcess(0x0438, False, pid)); peb = ctypes.c_size_t(); n = ctypes.c_size_t(); old = ctypes.c_ulong(); done = 0
    def rd(a, k):
        b = ctypes.create_string_buffer(k); return b.raw if K.ReadProcessMemory(h, V(a), b, ctypes.c_size_t(k), ctypes.byref(n)) else None
    N.NtQueryInformationProcess(h, 26, ctypes.byref(peb), ctypes.sizeof(peb), None); base = struct.unpack("<I", rd(peb.value + 8, 4))[0]
    for s in slots:
        v = rd(base + s, 4); c = v and rd(struct.unpack("<I", v)[0], 10)
        if not c or c[0] != 0x68 or c[5] != 0xC1 or c[6] not in (0x04, 0x0C) or c[7] != 0x24 or c[9] != 0xC3: continue
        x = struct.unpack("<I", c[1:5])[0]; r = c[8] & 31; r = (32 - r) & 31 if c[6] == 0x0C else r; x = (x << r | x >> (32 - r)) & 0xFFFFFFFF if r else x
        K.VirtualProtectEx(h, V(base + s), ctypes.c_size_t(4), 4, ctypes.byref(old)); done += bool(K.WriteProcessMemory(h, V(base + s), struct.pack("<I", x), ctypes.c_size_t(4), ctypes.byref(n)))
        K.VirtualProtectEx(h, V(base + s), ctypes.c_size_t(4), old.value, ctypes.byref(old))
    K.CloseHandle(h); return done

def pid_of(name):
    o = subprocess.run(["tasklist", "/fi", f"imagename eq {name}", "/fo", "csv", "/nh"], capture_output=True, text=True).stdout
    return next((int(l.split('","')[1]) for l in o.splitlines() if l.startswith(f'"{name}"')), None)

def run_one(a):
    e, v = a; tool, _, flags, fix = VARIANTS[v]; w = tempfile.mkdtemp(prefix="plc-"); name = f"{v}_{e['file']}"; exe = os.path.join(w, name)
    shutil.copy(os.path.join(sys.argv[1], e["file"]), exe); d = os.path.join(sys.argv[4], name + ".dumps"); os.makedirs(d, exist_ok=True)
    env = dict(os.environ, PACKERLAB_HOLD="1"); r = {**{k: e[k] for k in ("program", "layer", "file", "oep_rva")}, "variant": v, "entry_was": None, "rc": None}
    if tool == "pe-sieve":
        p = subprocess.Popen([exe], cwd=w, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); time.sleep(3)
        r["alive"] = p.poll() is None
        if fix == 2: r["slots"] = undo_trampolines(p.pid, e["iat"])
        if fix: r["entry_was"] = set_entry(p.pid, e["oep_rva"])
        r["rc"] = subprocess.run([sys.argv[2], "/pid", str(p.pid), "/dir", d, "/quiet"] + flags, capture_output=True, timeout=60).returncode
    else:
        def late():
            time.sleep(2); pid = pid_of(name)
            if fix == 2 and pid: r["slots"] = undo_trampolines(pid, e["iat"])
            r["entry_was"] = pid and set_entry(pid, e["oep_rva"])
        t = threading.Thread(target=late)
        if fix: t.start()
        try: r["rc"] = subprocess.run([sys.argv[3], "/exe", exe, "/dir", d, "/timeout", "5000"] + flags, cwd=w, env=env, capture_output=True, timeout=60).returncode
        except subprocess.TimeoutExpired: r["rc"] = -1
        if fix: t.join()
    subprocess.run(["taskkill", "/IM", name, "/F"], capture_output=True)
    fs = [os.path.join(x, f) for x, _, z in os.walk(d) for f in z if f.lower().endswith(".exe")]
    r["dumps"] = [[os.path.relpath(f, sys.argv[4]), os.path.getsize(f), os.path.getmtime(f)] for f in fs]
    if os.path.exists(os.path.join(w, "packerlab.bcn")): b = open(os.path.join(w, "packerlab.bcn"), "rb").read(); r["stages"] = [struct.unpack_from("<I", b, i)[0] for i in range(0, len(b) - 7, 8)]
    shutil.rmtree(w, ignore_errors=True); return r

if __name__ == "__main__":
    sys.argv[1:5] = map(os.path.abspath, sys.argv[1:5]); os.makedirs(sys.argv[4], exist_ok=True); only = sys.argv[6].split(",") if len(sys.argv) > 6 else VARIANTS
    J = [(e, v) for v in only for e in json.load(open(os.path.join(sys.argv[1], "manifest.json")))]
    with ThreadPoolExecutor(int(sys.argv[5]) if len(sys.argv) > 5 else 4) as x: R = list(x.map(run_one, J))
    json.dump({"host": os.environ.get("COMPUTERNAME", ""), "runs": R}, open(os.path.join(sys.argv[4], "raw_cause.json"), "w"), indent=1)
    for v in only: print(v, "dumped", sum(bool(r["dumps"]) for r in R if r["variant"] == v), "of", sum(r["variant"] == v for r in R), "entry changed", sum(r["entry_was"] is not None for r in R if r["variant"] == v))
