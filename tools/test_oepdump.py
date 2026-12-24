#!/usr/bin/env python3
"""OEP-aware dumper check under wine (dynamic-wine, smoke only). Run: .venv/bin/python tools/test_oepdump.py
Packs every corpus program with L1..L5, dumps with build/oepdump.exe, scores against the original.
UPX, Petite and MPRESS are packers that are not ours (skipped when absent: Petite is tools/vendor/petite/petite24.zip, MPRESS samples come
from the Windows box, results/runs/mp/bundle_mpress).
hello.exe is also run once per packer with NX_COMPAT cleared: Windows then turns DEP off, which used to blind the dumper.
Last check: a program that starts an ordinary child (cmd.exe) is not mistaken for a hollowed one.
Asserts the OEP is found exactly (oep_ok), code matches and imports are rebuilt (1.0 on every layer). L4 stolen bytes are put back from the trampoline."""
import glob, json, os, shutil, struct, subprocess, sys, tempfile, zipfile
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, os.path.dirname(__file__))
import pefile
from score import score
from steal import steal_len
from test_l1 import ENV, PACKER, ROOT, wine

DUMPER = os.path.join(ROOT, "build/oepdump.exe")
LAYERS = (("L1", []), ("L2", ["-a"]), ("L2k", ["-k"]), ("L3", ["-i"]), ("L4", ["-m", "-s"]), ("L5", ["-h"]), ("UPX", None))   # UPX: a packer that is not ours
PETITE = os.path.join(ROOT, "tools/vendor/petite/petite24.zip")
MPRESS = os.path.join(ROOT, "results/runs/mp/bundle_mpress")
PET = []
SPAWN = b"""#include <windows.h>
int main(void){STARTUPINFOA s={sizeof s};PROCESS_INFORMATION p;char c[]="cmd.exe /c exit";
return CreateProcessA(0,c,0,0,0,0,0,0,&s,&p)&&WaitForSingleObject(p.hProcess,20000)==0?7:1;}"""

# wine runs any handler, so this one only bites on real Windows: a build that leaves the handler's page closed ends in 0xC00001A5 there
SEH = rb'''#include <windows.h>
/* starts like PECompact: installs a handler inside the image, crashes into it, goes on */
static volatile int ok; static int *volatile nul;
static EXCEPTION_DISPOSITION __cdecl __attribute__((aligned(4096))) h(EXCEPTION_RECORD *r, void *f, CONTEXT *c, void *d){(void)r;(void)f;(void)d;ok=1;c->Eip+=2;return ExceptionContinueExecution;}
int main(void){DWORD fr[2];__asm__ volatile("movl %%fs:0,%%eax; movl %%eax,(%0); movl %1,4(%0); movl %0,%%fs:0; xorl %%eax,%%eax; movl %%ecx,(%%eax); movl (%0),%%eax; movl %%eax,%%fs:0"::"r"(fr),"r"(h):"eax","memory");return ok?7:1;}
'''

# PECompact's trick: the stub starts on the program's own entry point, puts the real bytes back (call into fresh code) and jumps there
SAME = rb'''
.text
.globl _start
_start: .byte 0xE9; .long stub-_start-5
.byte 0xE9; .long done-_start-10
.p2align 12
stub: pushl $old; pushl $0x40; pushl $0x3000; pushl $_start; call _VirtualProtect@16
movb $0xE8,_start; movl $fresh-_start-5,_start+1; movb $0xC3,fresh; jmp _start
done: pushl $7; call _ExitProcess@4
.p2align 12
fresh: .byte 0xCC
.p2align 12
.data
old: .long 0
'''

# one instruction across two pages: its second half faults at an address that is not the instruction's. Took real samples into an endless loop
SPAN = b""".text
.globl _start
.p2align 12
.fill 4093,1,0x90
_start: movl $7,%eax
pushl %eax; call _ExitProcess@4
"""

# asks for a debugger in every usual way, exit code = what it saw
ADBG = rb'''#include <windows.h>
/* the usual ways to ask "is there a debugger", one exit code bit each. 0 = none seen */
typedef LONG (NTAPI *Q)(HANDLE, int, void *, ULONG, ULONG *); typedef LONG (NTAPI *S)(HANDLE, int, void *, ULONG);
int main(void) {
    HMODULE n = GetModuleHandleA("ntdll.dll"); Q q = (Q)(void *)GetProcAddress(n, "NtQueryInformationProcess"); S s = (S)(void *)GetProcAddress(n, "NtSetInformationThread");
    HANDLE me = GetCurrentProcess(), o = 0; DWORD_PTR port = 0; DWORD fl = 1; BOOL rem = 0; int r = 0;
    if (IsDebuggerPresent()) r |= 1;
    if (CheckRemoteDebuggerPresent(me, &rem) && rem) r |= 2;
    if (q(me, 7, &port, sizeof port, 0) == 0 && port) r |= 4;
    if (q(me, 0x1E, &o, sizeof o, 0) == 0) r |= 8;
    if (q(me, 0x1F, &fl, sizeof fl, 0) == 0 && !fl) r |= 16;
    s(GetCurrentThread(), 0x11, 0, 0);          /* a real one would make the debugger miss everything after this */
    CloseHandle((HANDLE)(DWORD_PTR)0xDEAD0);    /* raises only under a debugger: unhandled here, so it would end the program */
    return r;
}
'''


# a program that decodes nothing but changes its first section and then wipes its own header in memory, so that dumpers find no PE there
WIPE = b'''#include <windows.h>
#include <string.h>
__attribute__((noinline)) int pad(int x){volatile int y=x;for(int i=0;i<50;i++)y=y*3+i;return y;}
int main(void){DWORD o;char *b=(char*)GetModuleHandleA(0);VirtualProtect((void*)pad,64,PAGE_EXECUTE_READWRITE,&o);memset((void*)pad,0x90,16);
VirtualProtect(b,4096,PAGE_READWRITE,&o);memset(b,0,4096);Sleep(4000);return 0;}'''

# the same trick inside a stub, before it jumps to the program: SAME plus the wipe
SAMEW = SAME.replace(b"movb $0xE8,_start", b"pushl $old; pushl $4; pushl $4096; pushl $___ImageBase; call _VirtualProtect@16\nmovl $___ImageBase,%edi; xorl %eax,%eax; movl $1024,%ecx; rep stosl\nmovb $0xE8,_start")
assert SAMEW != SAME


def dump(exe, t, *fl):
    out = exe + ".dump"; r = wine([DUMPER, *fl, exe, out], tempfile.mkdtemp(dir=t))
    try: return json.loads(r.stdout.strip().splitlines()[-1]), out
    except Exception: return {"found": 0}, out


def clear_nx(exe):
    b = bytearray(open(exe, "rb").read()); at = struct.unpack_from("<I", b, 0x3C)[0] + 24 + 70; f = struct.unpack_from("<H", b, at)[0]
    assert f & 0x100, exe; struct.pack_into("<H", b, at, f & ~0x100); open(exe, "wb").write(b)


def one(t, src, layer, fl, nx=True):
    if not nx: t = tempfile.mkdtemp(dir=t)
    n = os.path.basename(src); exe = os.path.join(t, f"{layer}_{n}")
    if layer == "L4":
        try: fl = fl + [str(steal_len(src))]
        except ValueError: return None
    if layer == "UPX":
        subprocess.run(["upx", "-q", "--best", src, "-o", exe], check=True, capture_output=True)
    elif layer == "PETITE":
        wine([PET[0], "-p0", "-y", "-b0", "-9", f"-oPETITE_{n}", src], t); assert os.path.exists(exe), exe
    elif layer == "MPRESS":
        shutil.copy(os.path.join(MPRESS, f"MPRESS_{n}"), exe); src = src.replace("corpus/build/", "corpus/build-hold/")
    else:
        subprocess.run([PACKER, "-b"] + fl + [src, exe, "5a3c91e7"], check=True, capture_output=True)
    if not nx: clear_nx(exe)
    j, out = dump(exe, t); s = score(src, out) if j["found"] and os.path.exists(out) else {}
    ok = bool(s) and not j["engine_only"] and s["oep_ok"] and s["imports"] >= 1.0 and s["text_match"] == 1.0 and s["oep_bytes_ok"]
    print(f"{'ok ' if ok else 'BAD'} {layer} {n:10}{'' if nx else ' no-nx'} found={j['found']} oep={j.get('oep_rva')} {s and {k: s[k] for k in ('text_match','oep_ok','oep_bytes_ok','imports')}}", flush=True)
    return ok or (layer, n)


with tempfile.TemporaryDirectory(prefix="od-") as t:
    layers = [x for x in LAYERS if x[0] != "UPX" or shutil.which("upx")]
    if os.path.exists(PETITE):
        zipfile.ZipFile(PETITE).extract("petite.exe", t); PET.append(os.path.join(t, "petite.exe")); layers.append(("PETITE", None))
    with ThreadPoolExecutor(4) as pool:
        srcs = sorted(glob.glob(os.path.join(ROOT, "corpus/build/*.exe")))
        jobs = [(src, l, f) for src in srcs for l, f in layers] + [(src, "MPRESS", None) for src in srcs if os.path.exists(os.path.join(MPRESS, "MPRESS_" + os.path.basename(src)))]
        jobs += [(*j, False) for j in jobs if os.path.basename(j[0]) == "hello.exe"]
        res = list(pool.map(lambda a: one(t, *a), jobs))
    bad = [r for r in res if isinstance(r, tuple)]
    assert not bad, bad
    exe = os.path.join(t, "spawn.exe"); subprocess.run(["i686-w64-mingw32-gcc", "-O2", "-x", "c", "-", "-o", exe], input=SPAWN, check=True)
    j, _ = dump(exe, t); assert j["found"] == 0 and j["exit_code"] == 7, j
    exe = os.path.join(t, "seh.exe"); subprocess.run(["i686-w64-mingw32-gcc", "-O2", "-x", "c", "-", "-o", exe], input=SEH, check=True)
    for nx in (True, False):
        if not nx: clear_nx(exe)
        j, _ = dump(exe, t); assert j["found"] == 0 and j["exit_code"] == 7, j
    exe = os.path.join(t, "adbg.exe"); subprocess.run(["i686-w64-mingw32-gcc", "-O2", "-x", "c", "-", "-o", exe], input=ADBG, check=True)
    j, _ = dump(exe, t); assert j["exit_code"] == 0 and j["debugger_checks"] >= 5, j
    with tempfile.TemporaryDirectory(prefix="od-") as t2:
        exe = os.path.join(t2, "same.exe"); subprocess.run(["i686-w64-mingw32-gcc", "-nostdlib", "-x", "assembler", "-", "-o", exe, "-Wl,-e,_start", "-lkernel32"], input=SAME, check=True)
        j, _ = dump(exe, t2); assert j["found"] == 1 and j["oep_rva"] == 0x1000, j
        exe = os.path.join(t2, "samew.exe"); subprocess.run(["i686-w64-mingw32-gcc", "-nostdlib", "-x", "assembler", "-", "-o", exe, "-Wl,-e,_start", "-lkernel32"], input=SAMEW, check=True)
        j, out = dump(exe, t2); assert j["found"] == 1 and j["oep_rva"] == 0x1000 and pefile.PE(out).FILE_HEADER.NumberOfSections, j
        exe = os.path.join(t2, "wipe.exe"); subprocess.run(["i686-w64-mingw32-gcc", "-O2", "-x", "c", "-", "-o", exe], input=WIPE, check=True)
        j, out = dump(exe, t2, "-w"); assert j["code_only"] == 1 and j["imports_rebuilt"] > 20 and pefile.PE(out).FILE_HEADER.NumberOfSections, j
    with tempfile.TemporaryDirectory(prefix="od-") as t2:
        exe = os.path.join(t2, "span.exe"); subprocess.run(["i686-w64-mingw32-gcc", "-nostdlib", "-x", "assembler", "-", "-o", exe, "-Wl,-e,_start", "-lkernel32"], input=SPAN, check=True)
        j, _ = dump(exe, t2); assert j["exit_code"] == 7, j
print(f"ok oepdump: OEP found exactly on all {sum(r is True for r in res)} packed samples under wine, ordinary child ignored, own exception handler works, debugger not seen, wiped header put back")
