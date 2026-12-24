/* oepdump: OEP-aware dumper. Win32 debug API. Build with the i686 compiler for 32-bit targets, x86_64 for 64-bit ones.
 * Usage: oepdump [-t ms] [-n] <target.exe> <out.exe>      stdout: one JSON line. exit 0 = dumped, 2 = no OEP event, 1 = usage/error.
 *
 * Idea: the packer writes the program's code, then jumps into it. So watch the main image's code pages:
 * start them PAGE_NOACCESS, let the first write (the unpacker) through and mark the page written, then the first
 * EXECUTE of a written page is the tail jump. That address is the OEP. Dump the live image there, entry point set to it.
 * The target runs under us as a debuggee, so PEB.BeingDebugged and the debug-heap NtGlobalFlag bits are cleared first.
 * Written code in a later section than the first is the packer's engine and is let run; engine_only:1 in the output means nothing after it was seen.
 * TLS callbacks that live in written code (the CRT has them) run before the OEP: they are let through under a DR0 breakpoint on their return address.
 * Imports are rebuilt from the live IAT by address (see rebuild_imports), -n skips that.
 * ponytail: page granularity (a page the stub both runs from and writes to looks like a hit, not seen in this corpus),
 * only the main image of the launched process and of one hollowed child (a third process is ignored).
 *
 * L5 (hollowing): the loader process exits after handing off. The child image was written by the parent, so its code pages start out
 * WRITTEN and the first non-callback execute is the OEP. */
#define PSAPI_VERSION 2
#include <windows.h>
#include <psapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>

#define PG 0x1000u
enum { UNTRACKED = 0, CLEAN = 1, WRITTEN = 2 };

/* one source, two builds: oepdump.exe for 32-bit programs, oepdump64.exe for 64-bit ones. A is an address or an IAT slot in the target. */
typedef DWORD_PTR A;
#define SL ((DWORD)sizeof(A))
#ifdef _WIN64
typedef IMAGE_NT_HEADERS64 NTH; typedef IMAGE_TLS_DIRECTORY64 TLSD;
#define OPT_MAGIC IMAGE_NT_OPTIONAL_HDR64_MAGIC
#define BY_ORD 0x8000000000000000ull
#define TOP 0x7fffffff0000ull
#define IP Rip
#define SP Rsp
#define AX Rax
#define PEB_AT 0x60
#define NGF_AT 0xBC
#else
typedef IMAGE_NT_HEADERS32 NTH; typedef IMAGE_TLS_DIRECTORY32 TLSD;
#define OPT_MAGIC IMAGE_NT_OPTIONAL_HDR32_MAGIC
#define BY_ORD 0x80000000u
#define TOP 0x7fff0000u
#define IP Eip
#define SP Esp
#define AX Eax
#define PEB_AT 0x30
#define NGF_AT 0x68
#endif

/* per debuggee state. Two at most: the launched process and, for L5 (hollowing), the child it spawns. The macros below make every helper act on `cur`. */
struct P {
    DWORD pid; HANDLE h; DWORD_PTR base; DWORD simg; unsigned char *st; DWORD *orig;
    A tlscb[64]; int ntls;                  /* callback VAs from the live TLS directory, loaded on first need */
    A retva; DWORD relax[256]; int incb, nrelax;  /* inside a TLS callback: where it returns, pages let run meanwhile */
    A modbase[64]; int nmodbase; int bp_seen, pending, armed, nload;
    unsigned char hooked[4], fhdr[PG]; int plain, nodep; DWORD sysno[4], slo[20], shi[20]; int nsec;   /* which stubs hold our int3 and their system call numbers; first page of the image's own file */
};
static struct P ps[2] = {{.ntls = -1}, {.ntls = -1}}, *cur = ps; static int nps; static DWORD nhid;
#define hp cur->h
#define base cur->base
#define simg cur->simg
#define st cur->st
#define orig cur->orig
#define tlscb cur->tlscb
#define ntls cur->ntls
#define retva cur->retva
#define relax cur->relax
#define incb cur->incb
#define nrelax cur->nrelax
#define modbase cur->modbase
#define nmodbase cur->nmodbase

static void protect(DWORD page, DWORD prot) { DWORD old; VirtualProtectEx(hp, (void *)(base + page * PG), PG, prot, &old); }

static void restore_all(void) { for (DWORD i = 0; i < simg / PG; i++) if (st[i]) { protect(i, orig[i]); st[i] = UNTRACKED; } }


static int rd(DWORD_PTR a, void *b, SIZE_T n) { SIZE_T got; return ReadProcessMemory(hp, (void *)a, b, n, &got) && got == n; }

/* Everything read out of a debuggee is untrusted (a packed sample controls its own headers, and any DLL it loads). nt_of() is the one place that
 * decides a header block is usable: DOS magic, NT header, optional header of this build's size with all 16 data directories, and the whole section table inside
 * the first `size` bytes. Code after it indexes sections and directories without re-checking those. */
static NTH *nt_of(unsigned char *h, DWORD size) {
    if (size < sizeof(IMAGE_DOS_HEADER) || ((IMAGE_DOS_HEADER *)h)->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    DWORD o = (DWORD)((IMAGE_DOS_HEADER *)h)->e_lfanew;
    if (o > size || size - o < sizeof(NTH)) return 0;
    NTH *nt = (void *)(h + o);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != OPT_MAGIC || nt->FileHeader.SizeOfOptionalHeader < sizeof nt->OptionalHeader) return 0;
    DWORD so = o + 4 + (DWORD)sizeof(IMAGE_FILE_HEADER) + nt->FileHeader.SizeOfOptionalHeader;
    if (so > size || (DWORD)nt->FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER) > size - so) return 0;
    return nt;
}

static int is_tls_cb(DWORD_PTR va) {
    if (ntls < 0) {
        unsigned char h[PG]; DWORD tva = 0; A arr = 0; ntls = 0;
        if (!rd(base, h, PG)) return 0;
        NTH *nt = nt_of(h, PG); if (!nt) return 0;
        tva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress;
        if (tva && rd(base + tva + offsetof(TLSD, AddressOfCallBacks), &arr, SL) && arr)   /* a VA */
            for (; ntls < 63 && rd(arr + SL * ntls, &tlscb[ntls], SL) && tlscb[ntls]; ntls++) ;
    }
    for (int i = 0; i < ntls; i++) if (tlscb[i] == va) return 1;
    return 0;
}

/* registers as the packed file's own entry point got them, caught with an int3 there (Windows drops a debug register set this
 * early). a stub that saves them with pushad and then runs freshly written code (MPRESS's second stage) still has that
 * frame on the stack: not the OEP yet. 64-bit code has no pushad, there the stack pointer itself must be back where it was at the entry point */
static A ep_va, ep_regs[8];   /* in pushad's memory order: edi esi ebp esp ebx edx ecx eax. ep_regs[3] == 0 until caught */

/* a packer can call the program's TLS callbacks from its own stub and drop them from the TLS directory (UPX does), so the
 * directory alone misses them. recognise the call instead: callback(image base, DLL_PROCESS_ATTACH, ...). an exe's entry
 * point never has these arguments. ponytail: exe targets only, a DLL entry point looks exactly like this */
static int called_as_cb(DWORD tid) {
    HANDLE t = OpenThread(THREAD_GET_CONTEXT, 0, tid); CONTEXT c; A a[2] = {0, 0}; int ok;
    if (!t) return 0;
    c.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
    ok = GetThreadContext(t, &c);
#ifdef _WIN64
    a[0] = c.Rcx; a[1] = (DWORD)c.Rdx; ok = ok && c.Rsp != ep_regs[3];   /* arguments left in registers by a stub that then jumps to the OEP (UPX): a real call has pushed */
#else
    ok = ok && rd(c.Esp + 4, a, sizeof a);
#endif
    ok = ok && a[0] == base && a[1] == DLL_PROCESS_ATTACH;
    CloseHandle(t); return ok;
}

static unsigned char ep_byte;

static void poke(DWORD_PTR a, unsigned char v) {
    DWORD old, x; VirtualProtectEx(hp, (void *)a, 1, PAGE_EXECUTE_READWRITE, &old); WriteProcessMemory(hp, (void *)a, &v, 1, 0);
    VirtualProtectEx(hp, (void *)a, 1, old, &x); FlushInstructionCache(hp, (void *)a, 1);
}

static void watch_ep(void) {
    unsigned char h[PG]; NTH *nt;
    if (!rd(base, h, PG) || !(nt = nt_of(h, PG))) return;
    ep_va = base + nt->OptionalHeader.AddressOfEntryPoint;
    if (rd(ep_va, &ep_byte, 1)) poke(ep_va, 0xCC); else ep_va = 0;
}

static void caught_ep(DWORD tid) {
    HANDLE t = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, 0, tid); CONTEXT c;
    poke(ep_va, ep_byte);
    if (!t) return;
    c.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
    if (GetThreadContext(t, &c)) {
        c.IP = ep_va;
#ifdef _WIN64
        ep_regs[3] = c.Rsp;
#else
        A r[8] = {c.Edi, c.Esi, c.Ebp, c.Esp, c.Ebx, c.Edx, c.Ecx, c.Eax}; memcpy(ep_regs, r, sizeof r);
#endif
        SetThreadContext(t, &c);
    }
    CloseHandle(t);
}

static int frame_live(DWORD tid) {
    HANDLE t; CONTEXT c; int ok;
    if (!ep_regs[3] || !(t = OpenThread(THREAD_GET_CONTEXT, 0, tid))) return 0;
    c.ContextFlags = CONTEXT_CONTROL;
#ifdef _WIN64
    ok = GetThreadContext(t, &c) && c.Rsp != ep_regs[3];
#else
    DWORD m[8]; ok = GetThreadContext(t, &c) && c.Esp <= ep_regs[3] - 32 && rd(ep_regs[3] - 32, m, sizeof m) && !memcmp(m, ep_regs, sizeof m);
#endif
    CloseHandle(t); return ok;
}

/* hardware exec breakpoint (DR0) on the callback's return address, so its pages run until it is back in the loader */
static int set_dr0(DWORD tid, DWORD_PTR *ret) {
    HANDLE t = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, 0, tid); CONTEXT c; int ok = 0;
    if (!t) return 0;
    c.ContextFlags = CONTEXT_CONTROL | CONTEXT_DEBUG_REGISTERS;
    if (GetThreadContext(t, &c) && rd(c.SP, &retva, SL)) { c.Dr0 = retva; c.Dr7 = 1; ok = SetThreadContext(t, &c); *ret = retva; }
    CloseHandle(t); return ok;
}

static int in_tracked(DWORD_PTR va) { return st && va >= base && va - base < simg && st[(va - base) / PG]; }

static void end_cb(DWORD tid) {
    HANDLE t = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, 0, tid); CONTEXT c;
    if (t) { c.ContextFlags = CONTEXT_DEBUG_REGISTERS; if (GetThreadContext(t, &c)) { c.Dr7 = 0; c.Dr0 = 0; SetThreadContext(t, &c); } CloseHandle(t); }
    while (nrelax) protect(relax[--nrelax], PAGE_READWRITE);
    incb = 0;
}

/* a TLS callback in a page that is not executable (Petite puts one there) faults under DEP. The loader swallows that and moves on, but with a debugger
 * attached the same fault is fatal. So do the loader's part: leave the callback at once, `ret 12`. */
static int skip_cb(DWORD tid) {
    HANDLE t = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, 0, tid); CONTEXT c; A ret; int ok = 0;
    if (!t) return 0;
    c.ContextFlags = CONTEXT_CONTROL;
    if (GetThreadContext(t, &c) && rd(c.SP, &ret, SL)) { c.IP = ret; c.SP += SL == 8 ? 8 : 16; ok = SetThreadContext(t, &c); }
    CloseHandle(t); return ok;
}

/* Everything here rests on written pages not being executable, and Windows turns that off (DEP) for a 32-bit program without the NX_COMPAT flag, which
 * is most old or packed ones. The loader reads the flag from the image in memory, so set it there before the loader runs. A program like that may
 * run code from any page it likes: give_exec() lets it, for pages that are not watched.
 * ponytail: the flag stays set in memory and in the dump, a packer that checksums its own header would notice. */
static void force_dep(void) {
    if (SL == 8) return;   /* always on for 64-bit programs */
    unsigned char h[PG]; NTH *nt; if (!rd(base, h, PG) || !(nt = nt_of(h, PG)) || nt->OptionalHeader.DllCharacteristics & IMAGE_DLLCHARACTERISTICS_NX_COMPAT) return;
    WORD v = nt->OptionalHeader.DllCharacteristics | IMAGE_DLLCHARACTERISTICS_NX_COMPAT; DWORD old; char *at = (char *)base + ((unsigned char *)&nt->OptionalHeader.DllCharacteristics - h);
    if (!VirtualProtectEx(hp, at, 2, PAGE_READWRITE, &old)) return;
    cur->nodep = WriteProcessMemory(hp, at, &v, 2, 0) != 0; VirtualProtectEx(hp, at, 2, old, &old);
}
static int give_exec(DWORD_PTR va) {
    MEMORY_BASIC_INFORMATION m; DWORD old;
    if (!cur->nodep || !VirtualQueryEx(hp, (void *)va, &m, sizeof m) || m.State != MEM_COMMIT || !(m.Protect & 0x0E) || m.Protect & PAGE_GUARD) return 0;
    return VirtualProtectEx(hp, (void *)(va & ~(DWORD_PTR)(PG - 1)), PG, (m.Protect & 0x0E) << 4, &old) != 0;   /* READONLY, READWRITE, WRITECOPY to their EXECUTE_ twins */
}

static void patch_peb(HANDLE th, void *tls_base) {
    (void)th; A peb = 0; unsigned char z = 0; DWORD ngf = 0;
    if (!rd((DWORD_PTR)tls_base + PEB_AT, &peb, SL) || !peb) return;
    WriteProcessMemory(hp, (void *)(peb + 2), &z, 1, 0);                    /* BeingDebugged */
    if (rd(peb + NGF_AT, &ngf, 4)) { ngf &= ~0x70u; WriteProcessMemory(hp, (void *)(peb + NGF_AT), &ngf, 4, 0); }
}

/* System calls answered from here. Each gets an int3 on the first instruction of its stub in the target's ntdll; that instruction is done here when the
 * call should run for real, so nothing is ever single stepped.
 * NtProtectVirtualMemory: a program can call VirtualProtect on its own code (Petite does, before unpacking into it), which would take our page guards
 * off and hide every write after it. Calls that touch watched pages are answered here: remember the protection the program asked for, keep ours on
 * the page, report success. Calls made from inside ntdll run for real: that is the loader filling in imports, and its writes are not the packer's
 * (MPRESS has its entry point and import table on one page).
 * NtQueryInformationProcess, NtSetInformationThread: the ways a program asks whether a debugger is attached, or hides a thread from it. Answered as
 * if there were none.
 * ponytail: our own ntdll address is used for the target's (same base for every process of one boot), direct syscalls are not seen, and a stub that
 * starts with anything else (hooked by an antivirus) is left alone. */
enum { H_PROTECT, H_QUERY, H_HIDE, NHOOK };
static const char *const hook_name[NHOOK] = {"NtProtectVirtualMemory", "NtQueryInformationProcess", "NtSetInformationThread"};
static A hook_va[NHOOK], ntlo, nthi;

static void set_hooks(void) {
    for (int i = 0; i < NHOOK; i++) {
        unsigned char b[8]; int at = SL == 8 ? 3 : 0;   /* 64-bit stubs start with mov r10, rcx */
        if (!hook_va[i] || cur->hooked[i] || !rd(hook_va[i], b, 8) || b[at] != 0xB8 || (at && memcmp(b, "\x4C\x8B\xD1", 3))) continue;
        memcpy(&cur->sysno[i], b + at + 1, 4); cur->hooked[i] = 1; poke(hook_va[i], 0xCC);
    }
}

static int put(A at, const void *v, DWORD n) { return WriteProcessMemory(hp, (void *)at, v, n, 0) != 0; }

static int protect_call(const A *a, A ret) {   /* a: process, *base, *size, new, *old. 1 = answered */
    A b = 0, n = 0, lo, hi; DWORD old = 0; int ours = 0;
    if ((ret >= ntlo && ret < nthi) || a[0] != (A)-1 || !rd(a[1], &b, SL) || !rd(a[2], &n, SL) || !n || n > 0x10000000u || b > TOP) return 0;
    lo = b & ~(A)(PG - 1); hi = (b + n + PG - 1) & ~(A)(PG - 1);
    for (A p = lo; p < hi; p += PG) if (in_tracked(p)) { ours = 1; break; }
    if (!ours) return 0;
    for (A p = lo; p < hi; p += PG) {
        DWORD was = PAGE_NOACCESS;
        if (in_tracked(p)) { was = orig[(p - base) / PG]; orig[(p - base) / PG] = (DWORD)a[3]; }
        else VirtualProtectEx(hp, (void *)p, PG, (DWORD)a[3], &was);
        if (p == lo) old = was;
    }
    n = hi - lo; put(a[4], &old, 4); put(a[1], &lo, SL); put(a[2], &n, SL); return 1;
}

static int query_call(const A *a, DWORD *status) {   /* a: process, class, *out, size, *written */
    A zero = 0; DWORD one = 1, n = a[1] == 0x1F ? 4 : SL;
    if (a[0] != (A)-1 || (a[1] != 7 && a[1] != 0x1E && a[1] != 0x1F) || (DWORD)a[3] != n) return 0;   /* DebugPort, DebugObjectHandle, DebugFlags. A wrong size is the real call's error to give */
    if (!put(a[2], a[1] == 0x1F ? (void *)&one : (void *)&zero, n) || (a[4] && !put(a[4], &n, 4))) return 0;
    *status = a[1] == 0x1E ? 0xC0000353u : 0; return 1;   /* STATUS_PORT_NOT_SET */
}

static void on_hook(DWORD tid, int i) {
    HANDLE t = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, 0, tid); CONTEXT c; A a[5] = {0}, ret = 0; DWORD status = 0; int done = 0, ok;
    if (!t) return;
    c.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
    if (!GetThreadContext(t, &c)) { CloseHandle(t); return; }
#ifdef _WIN64
    a[0] = c.Rcx; a[1] = c.Rdx; a[2] = c.R8; a[3] = c.R9; ok = rd(c.Rsp, &ret, SL) && rd(c.Rsp + 0x28, &a[4], SL);
    if (i == H_QUERY) a[1] = (DWORD)a[1];
    if (i == H_PROTECT || i == H_QUERY) a[3] = (DWORD)a[3];
#else
    ok = rd(c.Esp, &ret, SL) && rd(c.Esp + 4, a, sizeof a);
#endif
    if (ok) done = i == H_PROTECT ? protect_call(a, ret) : i == H_QUERY ? query_call(a, &status) : (DWORD)a[1] == 0x11 && !(DWORD)a[2] && !(DWORD)a[3];   /* ThreadHideFromDebugger */
    if (done) { nhid += i != H_PROTECT; c.AX = status; c.IP = ret; c.SP += SL == 8 ? 8 : i == H_HIDE ? 20 : 24; }
    else {
        c.AX = cur->sysno[i]; c.IP = hook_va[i] + (SL == 8 ? 8 : 5);
#ifdef _WIN64
        c.R10 = c.Rcx;
#endif
    }
    SetThreadContext(t, &c); CloseHandle(t);
}

/* track every executable section of the main image. returns pages tracked. written=1 for a hollowed child: its code was written by the parent already. */
static int arm(int written) {
    unsigned char hdr[PG]; if (!rd(base, hdr, PG)) return -1;
    NTH *nt = nt_of(hdr, PG); if (!nt) return -1;
    simg = nt->OptionalHeader.SizeOfImage;
    if (simg == 0 || simg > 0x10000000u) return -1;
    st = calloc(simg / PG + 1, 1); orig = calloc(simg / PG + 1, sizeof *orig);
    IMAGE_SECTION_HEADER *s = IMAGE_FIRST_SECTION(nt); int n = 0;
    for (int i = 0; i < nt->FileHeader.NumberOfSections && i < 20; i++) {
        if (!(s[i].Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
        DWORD lo = s[i].VirtualAddress / PG, hi = (s[i].VirtualAddress + s[i].Misc.VirtualSize + PG - 1) / PG;
        if (hi > lo) { cur->slo[cur->nsec] = lo; cur->shi[cur->nsec++] = hi; }
        for (DWORD p = lo; p < hi && p < simg / PG; p++) {
            MEMORY_BASIC_INFORMATION m;
            if (!VirtualQueryEx(hp, (void *)(base + p * PG), &m, sizeof m)) continue;
            orig[p] = m.Protect; st[p] = written ? WRITTEN : CLEAN; protect(p, PAGE_NOACCESS); n++;
        }
    }
    return n;
}

/* PECompact puts its own start on top of the program's and restores the bytes there before jumping back. That page has already run, so it is no longer
 * watched and the first thing seen is what the real start calls (MSVC: call __security_init_cookie). If the return address says so, the entry
 * point in the file is the OEP. */
static DWORD_PTR from_ep(DWORD tid, DWORD_PTR va) {
    HANDLE t = OpenThread(THREAD_GET_CONTEXT, 0, tid); CONTEXT c; A ret; LONG rel; unsigned char op; DWORD_PTR r = va;
    if (!t) return va;
    c.ContextFlags = CONTEXT_CONTROL;
    if (ep_va && GetThreadContext(t, &c) && rd(c.SP, &ret, SL) && ret >= ep_va + 5 && ret <= ep_va + 16 && rd(ret - 5, &op, 1) && op == 0xE8 && rd(ret - 4, &rel, 4) && ret + rel == va) r = ep_va;   /* 64-bit starts have a sub rsp first */
    CloseHandle(t); return r;
}

/* A program's own code is in its first executable section. Written code that starts in a later one is the packer's engine (Themida unpacks its own
 * first), so stop watching that section and wait for the real start. Returns 1 when that was done. */
static int engine(DWORD pg) {
    for (int i = 1; i < cur->nsec; i++) if (pg >= cur->slo[i] && pg < cur->shi[i]) {
        for (DWORD p = cur->slo[i]; p < cur->shi[i] && p < simg / PG; p++) if (st[p]) { protect(p, PAGE_EXECUTE_READWRITE); st[p] = UNTRACKED; }
        return 1;
    }
    return 0;
}

/* Windows refuses an exception handler that sits in a page it cannot execute, and kills the program. Ours are like that while watched, and some
 * packers start by crashing into their own handler (PECompact). So open the pages of the first few handlers before the program gets an exception.
 * ponytail: a page opened here is no longer watched, and handlers outside the image are left alone. */
static void open_handlers(DWORD tid) {
#ifdef _WIN64
    (void)tid;   /* 64-bit handlers come from tables in the file, there is no chain to check */
#else
    HANDLE t = OpenThread(THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, 0, tid); CONTEXT c; LDT_ENTRY l; DWORD at, f[2];
    if (!t) return;
    c.ContextFlags = CONTEXT_SEGMENTS;
    if (GetThreadContext(t, &c) && GetThreadSelectorEntry(t, c.SegFs, &l) && rd(l.BaseLow | l.HighWord.Bytes.BaseMid << 16 | (DWORD)l.HighWord.Bytes.BaseHi << 24, &at, 4))
        for (int i = 0; i < 8 && at != 0xffffffffu && rd(at, f, 8); i++, at = f[0]) {
            if (in_tracked(f[1])) { DWORD p = (f[1] - (DWORD)base) / PG; protect(p, st[p] == WRITTEN ? PAGE_EXECUTE_READWRITE : orig[p]); st[p] = UNTRACKED; }
            if (st && f[1] >= base && f[1] - base < simg) give_exec(f[1]);
        }
    CloseHandle(t);
#endif
}

/* A child is only worth watching when its image was replaced after it was created (hollowing). An ordinary child (cmd.exe, a helper) still has
 * the headers of its own file, and its first instruction is not anybody's OEP: real malware starts those all the time.
 * ponytail: headers only, a payload written under untouched headers would pass for an ordinary child. */
static int replaced(void) {
    unsigned char m[PG]; NTH *a = nt_of(cur->fhdr, PG), *b;
    if (!rd(base, m, PG) || !(b = nt_of(m, PG))) return 0;   /* also a 64-bit child */
    return !a || memcmp(&a->FileHeader, &b->FileHeader, sizeof a->FileHeader) || a->OptionalHeader.AddressOfEntryPoint != b->OptionalHeader.AddressOfEntryPoint
        || a->OptionalHeader.SizeOfImage != b->OptionalHeader.SizeOfImage;
}
static void arm_child(void) { cur->pending = 0; if (replaced()) cur->armed = arm(1); else cur->plain = 1; }

/* ---- import rebuild: find IAT runs by address, name them from the loaded DLLs' export tables ----
 * The packer may have hidden the import table (L3 deletes a descriptor), but the program still calls through IAT slots
 * that now hold real DLL addresses. So scan the non-code sections for runs of slots that are export addresses of a
 * loaded module, turn each run into an import descriptor whose FirstThunk is the slot run itself, append the lot as a
 * new section. Forwarded exports (kernel32 -> kernelbase -> ntdll) are indexed under the forwarding name too, so a
 * run resolved to kernelbase.dll is still named kernel32.dll when kernel32 forwards those names.
 * ponytail: one DLL per run (a run is split where the module changes), no bound/delay imports, ordinal-only exports
 * named by ordinal, an isolated single slot is kept only inside a section that already has a longer run. */
typedef struct { A addr; int mod; const char *name; DWORD ord; } Exp;
static struct { A mb; unsigned char *img; DWORD size; const char *name; } mods[64]; static int nmods;
static Exp *ex; static int nex, capex;

static void add_exp(A addr, int mod, const char *name, DWORD ord) {
    if (nex == capex) { capex = capex ? capex * 2 : 8192; ex = realloc(ex, capex * sizeof *ex); if (!ex) exit(1); }
    ex[nex++] = (Exp){addr, mod, name, ord};
}
static int cmp_exp(const void *a, const void *b) { const Exp *x = a, *y = b; return x->addr < y->addr ? -1 : x->addr > y->addr ? 1 : x->mod - y->mod; }
/* a non-empty NUL-terminated string at rva inside the image copy, at most 256 bytes, or NULL. strlen on a debuggee-supplied name could run off the buffer. */
static const char *str_at(const unsigned char *img, DWORD sz, DWORD rva) {
    if (rva >= sz) return 0;
    DWORD n = sz - rva < 256 ? sz - rva : 256;
    return memchr(img + rva, 0, n) && img[rva] ? (const char *)img + rva : 0;   /* empty name counts as none */
}
static int inb(DWORD sz, DWORD off, DWORD len) { return off <= sz && len <= sz - off; }
static int mod_by_name(const char *want, size_t n) {   /* "KERNELBASE" or "kernelbase" against module name minus .dll */
    for (int i = 0; i < nmods; i++) { size_t l = strlen(mods[i].name); if (l > 4 && !_strnicmp(mods[i].name + l - 4, ".dll", 4)) l -= 4; if (l == n && !_strnicmp(mods[i].name, want, n)) return i; }
    return -1;
}

static void load_mod(A b) {
    unsigned char h[PG]; if (nmods >= 64 || !rd(b, h, PG)) return;
    NTH *nt = nt_of(h, PG); if (!nt) return;
    DWORD sz = nt->OptionalHeader.SizeOfImage; if (!sz || sz > 0x4000000) return;
    unsigned char *img = calloc(sz, 1); if (!img) return;
    for (DWORD o = 0; o < sz; o += PG) rd(b + o, img + o, sz - o < PG ? sz - o : PG);
    nt = nt_of(img, sz); if (!nt) { free(img); return; }
    IMAGE_DATA_DIRECTORY ed = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!ed.VirtualAddress || !inb(sz, ed.VirtualAddress, 40)) { free(img); return; }
    IMAGE_EXPORT_DIRECTORY *x = (void *)(img + ed.VirtualAddress);
    const char *nm = str_at(img, sz, x->Name); if (!nm || strlen(nm) > 63) nm = "?";
    mods[nmods].mb = b; mods[nmods].img = img; mods[nmods].size = sz; mods[nmods].name = nm; nmods++;
}

static int mlo[64], mhi[64];   /* this module's exports (before the alias pass) are ex[mlo..mhi) */

/* function index -> export name (or NULL), O(nf + nn). Returns the table (caller frees) and the directory pieces, or NULL if the export directory is not sane. */
static const char **export_names(int mi, IMAGE_EXPORT_DIRECTORY **xo, IMAGE_DATA_DIRECTORY *edo, const DWORD **fno) {
    unsigned char *img = mods[mi].img; DWORD sz = mods[mi].size;
    NTH *nt = nt_of(img, sz); if (!nt) return 0;
    IMAGE_DATA_DIRECTORY ed = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!inb(sz, ed.VirtualAddress, sizeof(IMAGE_EXPORT_DIRECTORY))) return 0;
    IMAGE_EXPORT_DIRECTORY *x = (void *)(img + ed.VirtualAddress);
    DWORD nf = x->NumberOfFunctions, nn = x->NumberOfNames;
    if (nf > 0x10000 || nn > 0x10000 || !inb(sz, x->AddressOfFunctions, nf * 4) || !inb(sz, x->AddressOfNames, nn * 4) || !inb(sz, x->AddressOfNameOrdinals, nn * 2)) return 0;
    const DWORD *names = (void *)(img + x->AddressOfNames); const WORD *ords = (void *)(img + x->AddressOfNameOrdinals);
    const char **nm = calloc(nf ? nf : 1, sizeof *nm); if (!nm) return 0;
    for (DWORD k = 0; k < nn; k++) if (ords[k] < nf && !nm[ords[k]]) nm[ords[k]] = str_at(img, sz, names[k]);
    *xo = x; *edo = ed; *fno = (void *)(img + x->AddressOfFunctions); return nm;
}

static void index_exports(int mi) {
    IMAGE_EXPORT_DIRECTORY *x; IMAGE_DATA_DIRECTORY ed; const DWORD *fn; const char **nm = export_names(mi, &x, &ed, &fn);
    mlo[mi] = mhi[mi] = nex; if (!nm) return;
    for (DWORD i = 0; i < x->NumberOfFunctions; i++) {
        DWORD rva = fn[i]; if (!rva) continue;
        if (rva >= ed.VirtualAddress && rva - ed.VirtualAddress < ed.Size) continue;   /* forwarder, second pass */
        add_exp(mods[mi].mb + rva, mi, nm[i], x->Base + i);
    }
    mhi[mi] = nex; free(nm);
}

/* ponytail: at most 8192 forwarders per module, each scanned against the target module's exports (<= 65536): bounds a hostile DLL at ~5e8 compares */
static void index_forwards(int mi) {
    IMAGE_EXPORT_DIRECTORY *x; IMAGE_DATA_DIRECTORY ed; const DWORD *fn; const char **nm = export_names(mi, &x, &ed, &fn); if (!nm) return;
    int nfwd = 0;
    for (DWORD i = 0; i < x->NumberOfFunctions && nfwd < 8192; i++) {
        DWORD rva = fn[i];
        if (!rva || rva < ed.VirtualAddress || rva - ed.VirtualAddress >= ed.Size || !nm[i]) continue;
        nfwd++;
        const char *f = str_at(mods[mi].img, mods[mi].size, rva), *dot = f ? strchr(f, '.') : 0;
        if (!dot) continue;
        int t = mod_by_name(f, (size_t)(dot - f)); if (t < 0 || t == mi) continue;
        for (int k = mlo[t]; k < mhi[t]; k++) if (ex[k].name && !strcmp(ex[k].name, dot + 1)) { add_exp(ex[k].addr, mi, nm[i], x->Base + i); break; }  /* alias: same address, forwarding module's name */
    }
    free(nm);
}

static int prio(int mi) {   /* tie-break when a run fits several modules: the API-set front doors first */
    const char *n = mods[mi].name; return !_stricmp(n, "kernel32.dll") ? 0 : !_stricmp(n, "kernelbase.dll") ? 1 : !_stricmp(n, "ntdll.dll") ? 2 : 3;
}
static int lookup(A v, int *first) { /* index of first Exp with addr==v, or -1 */
    int lo = 0, hi = nex; while (lo < hi) { int m = (lo + hi) / 2; if (ex[m].addr < v) lo = m + 1; else hi = m; }
    if (lo < nex && ex[lo].addr == v) { *first = lo; return 1; } return 0;
}
/* several exports can share one address (wine: lstrcpy and lstrcpyA). No way to know which the program imported, so prefer the A/W-suffixed name: that is what the C headers import. */
static int has_mod(A v, int mi, int *at) {
    int f, found = 0; if (!lookup(v, &f)) return 0;
    for (; f < nex && ex[f].addr == v; f++) {
        if (ex[f].mod != mi) continue;
        int aw = ex[f].name && (ex[f].name[strlen(ex[f].name) - 1] == 'A' || ex[f].name[strlen(ex[f].name) - 1] == 'W');
        if (!found || aw) { *at = f; found = 1; if (aw) break; }
    }
    return found;
}

typedef struct { DWORD rva; int cnt, mod; } Run;

/* ucrtbase exports an _o_<name> twin for every API-set function (api-ms-win-crt-*.dll!calloc lands on ucrtbase!_o_calloc). Report the name the program imported. */
static const char *iname(const Exp *x) { return x->name && !strncmp(x->name, "_o_", 3) && !_stricmp(mods[x->mod].name, "ucrtbase.dll") ? x->name + 3 : x->name; }

/* A packer can point an IAT slot at a trampoline of its own that ends up in the real function (Petite: push x; rol [esp], n; ret). Walk it: only
 * push imm32, rotate/add/sub/xor on [esp], jmp rel32, nop and ret are understood, anything else means it is not one. Returns the target or 0.
 * `jmp [slot]` is left out on purpose: that is a compiler's ordinary import stub, a pointer to one is not an IAT slot. */
static A follow(const unsigned char *m, DWORD size, A v) {
#ifdef _WIN64
    (void)m; (void)size; (void)v; return 0;   /* ponytail: the shapes below are 32-bit code, no 64-bit packer that does this was met yet */
#else
    static DWORD_PTR rlo, rhi; static int rok; DWORD top = 0, im; int have = 0;
    for (int i = 0; i < 16; i++) {
        unsigned char b[8];
        if (v >= base && v - base < size && size - (v - base) >= 8) memcpy(b, m + (v - base), 8);
        else {
            if (v < 0x10000) return 0;
            if (v < rlo || v >= rhi) {   /* outside the image: private executable memory only, one region remembered */
                MEMORY_BASIC_INFORMATION q; if (!VirtualQueryEx(hp, (void *)(DWORD_PTR)v, &q, sizeof q)) return 0;
                rlo = (DWORD_PTR)q.BaseAddress; rhi = rlo + q.RegionSize; rok = q.State == MEM_COMMIT && q.Type == MEM_PRIVATE && (q.Protect & 0xF0);
            }
            if (!rok || !rd(v, b, 8)) return 0;
        }
        if (b[0] == 0x90) v++;
        else if (b[0] == 0x68) { memcpy(&top, b + 1, 4); have = 1; v += 5; }
        else if (b[0] == 0xE9) { memcpy(&im, b + 1, 4); v += 5 + im; if (lookup(v, &(int){0})) return v; }
        else if (have && b[0] == 0xC1 && (b[1] == 0x04 || b[1] == 0x0C) && b[2] == 0x24) {
            int n = b[3] & 31; if (b[1] == 0x0C) n = (32 - n) & 31;
            if (n) top = top << n | top >> (32 - n);
            v += 4;
        } else if (have && b[0] == 0x81 && b[2] == 0x24 && (b[1] == 0x04 || b[1] == 0x2C || b[1] == 0x34)) {
            memcpy(&im, b + 3, 4); top = b[1] == 0x04 ? top + im : b[1] == 0x2C ? top - im : top ^ im; v += 7;
        } else return have && b[0] == 0xC3 && lookup(top, &(int){0}) ? top : 0;
    }
    return 0;
#endif
}

/* returns the new image (realloc'd, bigger) and updates *size, or the input unchanged if nothing found. m is a full in-memory image copy. */
static unsigned char *rebuild_imports(unsigned char *m, DWORD *size, int *nimp, int *nrun) {
    *nimp = *nrun = 0;
    for (int i = 0; i < nmodbase; i++) load_mod(modbase[i]);
    for (int i = 0; i < nmods; i++) index_exports(i);
    for (int i = 0; i < nmods; i++) index_forwards(i);
    qsort(ex, nex, sizeof *ex, cmp_exp);
    NTH *nt = nt_of(m, *size); if (!nt) return m; IMAGE_SECTION_HEADER *sh = IMAGE_FIRST_SECTION(nt);
    int ns = nt->FileHeader.NumberOfSections; DWORD simg0 = *size;
    for (int si = 0; si < ns; si++) {
        DWORD lo = sh[si].VirtualAddress, hi = lo + (sh[si].Misc.VirtualSize ? sh[si].Misc.VirtualSize : sh[si].SizeOfRawData); A t; if (hi > simg0) hi = simg0;
        for (DWORD a = lo; a + SL <= hi; a += SL) { A v = *(A *)(m + a); if (!lookup(v, &(int){0}) && (t = follow(m, simg0, v))) *(A *)(m + a) = t; }
    }
    Run *runs = calloc(4096, sizeof *runs); int nr = 0; if (!runs) return m;
    for (int si = 0; si < ns; si++) {
        int code = (sh[si].Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;   /* scanned too: UPX keeps the IAT in an executable section */
        DWORD lo = sh[si].VirtualAddress, hi = lo + (sh[si].Misc.VirtualSize ? sh[si].Misc.VirtualSize : sh[si].SizeOfRawData); if (hi > simg0) hi = simg0;
        int first_in_sec = nr, longest = 0;
        for (DWORD a = lo; a + SL <= hi; ) {
            A v = *(A *)(m + a); int f;
            if (!lookup(v, &f)) { a += SL; continue; }
            DWORD end = a; while (end + SL <= hi && lookup(*(A *)(m + end), &f)) end += SL;   /* contiguous mapped region [a,end) */
            while (a < end) {
                int votes[64] = {0}, best = -1;
                for (DWORD q = a; q < end; q += SL) { int k; lookup(*(A *)(m + q), &k); int seen[64] = {0}; for (; k < nex && ex[k].addr == *(A *)(m + q); k++) if (!seen[ex[k].mod]) { seen[ex[k].mod] = 1; votes[ex[k].mod]++; } }
                for (int i = 0; i < nmods; i++) if (votes[i] && (best < 0 || votes[i] > votes[best] || (votes[i] == votes[best] && prio(i) < prio(best)))) best = i;
                DWORD q = a; int at; while (q < end && has_mod(*(A *)(m + q), best, &at)) q += SL;
                if (q == a) q = a + SL;   /* cannot happen: first slot always has a candidate; guard against a stuck loop */
                /* in code, one export-looking dword can be an immediate. a real one-import table sits between nulls */
                int stray = code && q - a == SL && !(a >= lo + SL && !*(A *)(m + a - SL) && q + SL <= hi && !*(A *)(m + q));
                if (!stray && nr < 4096) { runs[nr].rva = a; runs[nr].cnt = (int)((q - a) / SL); runs[nr].mod = best; if (runs[nr].cnt > longest) longest = runs[nr].cnt; nr++; }
                a = q;
            }
        }
        if (longest < 2) nr = first_in_sec;   /* a lone slot in a section with no real run is a stray pointer, not an IAT */
    }
    if (!nr) { free(runs); return m; }
    /* layout of the new section: descriptors, then per run: thunk array, hint/name entries, dll name */
    DWORD need = (DWORD)(nr + 1) * 20 + SL;
    for (int r = 0; r < nr; r++) {
        need += (DWORD)(runs[r].cnt + 1) * SL + SL + (DWORD)strlen(mods[runs[r].mod].name) + 1;
        for (int k = 0; k < runs[r].cnt; k++) { int at; has_mod(*(A *)(m + runs[r].rva + k * SL), runs[r].mod, &at); need += 2 + (ex[at].name ? (DWORD)strlen(iname(&ex[at])) : 0) + 2; }
    }
    DWORD secsz = (need + PG - 1) & ~(PG - 1), nsec_off = (DWORD)((unsigned char *)(sh + ns) - m);
    if (nsec_off + 40 > PG || simg0 > 0x20000000u) { free(runs); return m; }   /* no room in the header page for one more section */
    unsigned char *n = realloc(m, simg0 + secsz); if (!n) { free(runs); return m; }
    memset(n + simg0, 0, secsz); m = n;
    nt = nt_of(m, simg0); sh = IMAGE_FIRST_SECTION(nt);   /* m was realloc'd */
    DWORD desc = simg0, cur = simg0 + (DWORD)(nr + 1) * 20, minslot = 0xffffffffu, maxslot = 0;
    for (int r = 0; r < nr; r++) {
        cur = (cur + SL - 1) & ~(SL - 1); DWORD oft = cur; cur += (DWORD)(runs[r].cnt + 1) * SL;
        for (int k = 0; k < runs[r].cnt; k++) {
            int at; DWORD slot = runs[r].rva + (DWORD)k * SL; has_mod(*(A *)(m + slot), runs[r].mod, &at);
            if (slot < minslot) minslot = slot;
            if (slot + SL > maxslot) maxslot = slot + SL;
            if (ex[at].name) { *(A *)(m + oft + k * SL) = cur; size_t l = strlen(iname(&ex[at])); memcpy(m + cur + 2, iname(&ex[at]), l); cur += 2 + (DWORD)l + 1; cur = (cur + 1) & ~1u; }
            else *(A *)(m + oft + k * SL) = BY_ORD | ex[at].ord;
            (*nimp)++;
        }
        size_t l = strlen(mods[runs[r].mod].name); memcpy(m + cur, mods[runs[r].mod].name, l); DWORD nameva = cur; cur += (DWORD)l + 1;
        IMAGE_IMPORT_DESCRIPTOR *id = (void *)(m + desc + (DWORD)r * 20);
        id->OriginalFirstThunk = oft; id->Name = nameva; id->FirstThunk = runs[r].rva;
    }
    *nrun = nr;
    IMAGE_SECTION_HEADER *ns_ = &sh[ns]; memset(ns_, 0, sizeof *ns_); memcpy(ns_->Name, ".plimp", 6);
    ns_->Misc.VirtualSize = need; ns_->VirtualAddress = simg0; ns_->SizeOfRawData = secsz; ns_->PointerToRawData = simg0; ns_->Characteristics = 0xC0000040u;
    nt->FileHeader.NumberOfSections = (WORD)(ns + 1); nt->OptionalHeader.SizeOfImage = simg0 + secsz; nt->OptionalHeader.SizeOfHeaders = PG;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT] = (IMAGE_DATA_DIRECTORY){desc, (DWORD)(nr + 1) * 20};
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT] = (IMAGE_DATA_DIRECTORY){minslot, maxslot - minslot};
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT] = (IMAGE_DATA_DIRECTORY){0, 0};
    *size = simg0 + secsz; free(runs); return m;
}

/* Stolen entry bytes (L4): the packer moved the first k bytes of the program to a trampoline and left `jmp trampoline` at the OEP.
 * Trampoline shape: k stolen bytes, then `jmp OEP+k`. So if the OEP starts with an E9 whose target ends in an E9 that lands back at
 * OEP+k, those k bytes are the program's and go back where they came from. Returns k, 0 if the shape is not there.
 * ponytail: rel32 jmp only, no pad check. A packer that mutates the stolen instructions or chains trampolines is not undone. */
static int repair_stolen(unsigned char *m, DWORD size, DWORD oep) {
    if (!inb(size, oep, 5) || m[oep] != 0xE9) return 0;
    DWORD t = oep + 5 + *(DWORD *)(m + oep + 1);
    for (DWORD k = 5; k <= 32; k++) {
        if (!inb(size, t, k + 5) || !inb(size, oep, k)) return 0;
        if (m[t + k] == 0xE9 && t + k + 5 + *(DWORD *)(m + t + k + 1) == oep + k) { memcpy(m + oep, m + t, k); return (int)k; }
    }
    return 0;
}

/* the live image becomes the file: file alignment = section alignment, raw = virtual, entry = OEP */
static unsigned char hdr0[PG];   /* the header as it was before the program ran */
static int dump(const char *path, DWORD oep_rva, int rebuild, int *nimp, int *nrun, int *nstolen) {
    unsigned char *m = calloc(simg, 1); if (!m) return 0;
    for (DWORD p = 0; p < simg; p += PG) rd(base + p, m + p, PG); /* unreadable page stays zero */
    NTH *nt = nt_of(m, simg), *was = nt_of(hdr0, PG);
    if (was && (!nt || !nt->FileHeader.NumberOfSections)) { memcpy(m, hdr0, PG); nt = nt_of(m, simg); }   /* wiped to stop dumpers */
    if (!nt) { free(m); return 0; }
    nt->OptionalHeader.AddressOfEntryPoint = oep_rva;
    *nstolen = repair_stolen(m, simg, oep_rva);
    nt->OptionalHeader.FileAlignment = nt->OptionalHeader.SectionAlignment;
    nt->OptionalHeader.CheckSum = 0;
    IMAGE_SECTION_HEADER *s = IMAGE_FIRST_SECTION(nt);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        DWORD sz = s[i].Misc.VirtualSize ? s[i].Misc.VirtualSize : s[i].SizeOfRawData;
        sz = (sz + PG - 1) & ~(PG - 1);
        if (s[i].VirtualAddress + sz > simg) sz = simg > s[i].VirtualAddress ? simg - s[i].VirtualAddress : 0;
        s[i].PointerToRawData = s[i].VirtualAddress; s[i].SizeOfRawData = sz;
    }
    DWORD size = simg; *nimp = *nrun = 0;
    if (rebuild) m = rebuild_imports(m, &size, nimp, nrun);
    FILE *f = fopen(path, "wb"); int ok = f && fwrite(m, 1, size, f) == size; if (f) fclose(f);
    free(m); return ok;
}

/* -w: no debugger at all, for packers that refuse to run under one (Themida says so in a message box). Start the program, wait until its first section
 * has changed and then stayed the same for a moment, freeze it and dump. Gives the code and the imports, never the entry point: nobody saw it start.
 * ponytail: polls every 20 ms, so a program that unpacks and exits within 300 ms is missed, and a hollowed child is not followed. */
static int watch_only(char *exe, const char *out, DWORD tmo, int rebuild) {
    STARTUPINFOA si = {0}; si.cb = sizeof si; PROCESS_INFORMATION pi; CONTEXT c; A peb; unsigned char h[PG]; NTH *nt;
    if (!CreateProcessA(exe, 0, 0, 0, 0, CREATE_SUSPENDED, 0, 0, &si, &pi)) { fprintf(stderr, "createprocess %lu\n", GetLastError()); return 1; }
    hp = pi.hProcess; c.ContextFlags = CONTEXT_INTEGER; int ok = 0, nimp = 0, nrun = 0, nst = 0; DWORD code = 0, took = 0;
    if (GetThreadContext(pi.hThread, &c)) {
#ifdef _WIN64
        peb = c.Rdx;
#else
        peb = c.Ebx;
#endif
        if (rd(peb + 2 * SL, &base, SL) && rd(base, h, PG) && (nt = nt_of(h, PG)) && nt->FileHeader.NumberOfSections) { ok = 1; memcpy(hdr0, h, PG); }
    }
    if (ok) {
        IMAGE_SECTION_HEADER *s = IMAGE_FIRST_SECTION(nt); simg = nt->OptionalHeader.SizeOfImage;
        DWORD at = s->VirtualAddress, n = s->Misc.VirtualSize, same = 0, ep = nt->OptionalHeader.AddressOfEntryPoint, t0 = GetTickCount(); ok = 0;
        unsigned char *a = 0, *b = 0, *z = 0;
        if (simg && simg <= 0x10000000u && at < simg && n && n <= simg - at && (a = calloc(n, 1)) && (b = calloc(n, 1)) && (z = calloc(n, 1))) {
            for (DWORD o = 0; o < n; o += PG) rd(base + at + o, a + o, n - o < PG ? n - o : PG);
            memcpy(z, a, n); ResumeThread(pi.hThread);
            while (GetTickCount() - t0 < tmo && WaitForSingleObject(hp, 20) == WAIT_TIMEOUT) {
                for (DWORD o = 0; o < n; o += PG) rd(base + at + o, b + o, n - o < PG ? n - o : PG);
                if (memcmp(a, b, n)) { memcpy(a, b, n); same = GetTickCount(); }
                else if (same && memcmp(a, z, n) && GetTickCount() - same >= 300) { ok = 1; break; }
            }
        }
        free(a); free(b); free(z); took = GetTickCount() - t0;
        if (ok) {
            LONG (NTAPI *stop)(HANDLE) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtSuspendProcess"); if (stop) stop(hp);
            HMODULE m[64]; DWORD got = 0; if (EnumProcessModules(hp, m, sizeof m, &got)) for (DWORD i = 0; i < got / sizeof *m && i < 64; i++) if ((A)m[i] != base) modbase[nmodbase++] = (A)m[i];
            ok = dump(out, ep, rebuild, &nimp, &nrun, &nst);
        }
    }
    GetExitCodeProcess(hp, &code); TerminateProcess(hp, 0);
    printf("{\"found\":0,\"code_only\":%d,\"base\":%llu,\"imports_rebuilt\":%d,\"import_runs\":%d,\"ms\":%lu,\"exit_code\":%d}\n", ok, (unsigned long long)base, nimp, nrun, (unsigned long)took, code == STILL_ACTIVE ? -1 : (int)code);
    return ok ? 0 : 2;
}

int main(int argc, char **argv) {
    DWORD tmo = 15000; int a = 1, rebuild = 1, plain = 0, nimp = 0, nrun = 0, nstolen = 0;
    for (; a + 1 < argc && argv[a][0] == '-'; a++) {
        if (!strcmp(argv[a], "-t") && a + 2 < argc) tmo = (DWORD)atoi(argv[++a]);
        else if (!strcmp(argv[a], "-n")) rebuild = 0;   /* raw dump, imports exactly as found in memory */
        else if (!strcmp(argv[a], "-w")) plain = 1;    /* watch without a debugger */
        else break;
    }
    if (argc - a != 2) { fprintf(stderr, "usage: oepdump [-t ms] [-n] [-w] <target.exe> <out.exe>\n"); return 1; }
    if (plain) return watch_only(argv[a], argv[a + 1], tmo, rebuild);
    STARTUPINFOA si = {0}; si.cb = sizeof si; PROCESS_INFORMATION pi; DEBUG_EVENT e;
    /* DEBUG_PROCESS, not ONLY_THIS: an L5 loader hands off to a child process and exits, and the OEP event is in the child */
    if (!CreateProcessA(argv[a], 0, 0, 0, 0, DEBUG_PROCESS, 0, 0, &si, &pi)) { fprintf(stderr, "createprocess %lu\n", GetLastError()); return 1; }
    unsigned char *ntdll = (void *)GetModuleHandleA("ntdll.dll"); NTH *nth = nt_of(ntdll, PG);
    if (nth) { ntlo = (A)ntdll; nthi = ntlo + nth->OptionalHeader.SizeOfImage; for (int i = 0; i < NHOOK; i++) hook_va[i] = (A)GetProcAddress((HMODULE)ntdll, hook_name[i]); }
    ps[0].pid = pi.dwProcessId; CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    DWORD t0 = GetTickCount(), nevt = 0, nw = 0, ncb = 0; int hit = 0, exitcode = -1, root_gone = 0, only = 0; DWORD_PTR oep = 0, eng = 0;
    while (!hit) {
        DWORD left = tmo - (GetTickCount() - t0);
        if ((int)left <= 0 || !WaitForDebugEvent(&e, left)) break;
        nevt++; DWORD cont = DBG_CONTINUE;
        if (nps > 0 && e.dwProcessId == ps[0].pid) cur = &ps[0]; else if (nps > 1 && e.dwProcessId == ps[1].pid) cur = &ps[1];
        else if (nps > 0 && e.dwDebugEventCode != CREATE_PROCESS_DEBUG_EVENT) {   /* a process we do not watch: let it run */
            if (e.dwDebugEventCode == EXCEPTION_DEBUG_EVENT && e.u.Exception.ExceptionRecord.ExceptionCode != EXCEPTION_BREAKPOINT) cont = DBG_EXCEPTION_NOT_HANDLED;
            if (e.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && e.u.LoadDll.hFile) CloseHandle(e.u.LoadDll.hFile);
            ContinueDebugEvent(e.dwProcessId, e.dwThreadId, cont); continue;
        }
        switch (e.dwDebugEventCode) {
        case CREATE_PROCESS_DEBUG_EVENT:
            if (nps == 2 && ps[1].plain) { cur = &ps[1]; memset(cur, 0, sizeof *cur); ntls = -1; nps = 1; }   /* the last child was an ordinary one, watch this one instead */
            if (nps < 2) {
                cur = &ps[nps]; DWORD got; if (e.u.CreateProcessInfo.hFile) ReadFile(e.u.CreateProcessInfo.hFile, cur->fhdr, PG, &got, 0); cur->pid = e.dwProcessId; hp = e.u.CreateProcessInfo.hProcess; base = (DWORD_PTR)e.u.CreateProcessInfo.lpBaseOfImage;
                patch_peb(e.u.CreateProcessInfo.hThread, e.u.CreateProcessInfo.lpThreadLocalBase);
                force_dep(); if (nps == 0) watch_ep();                    /* before arm(), which makes the page unreadable */
                if (nps == 0) rd(base, hdr0, PG);   /* the child's header is replaced later, so its first one is no use */
                if (nps == 0) cur->armed = arm(0); else cur->pending = 1;   /* child: its image is replaced after this event, arm at its first breakpoint or second DLL load */
                set_hooks(); nps++;
            }
            if (e.u.CreateProcessInfo.hFile) CloseHandle(e.u.CreateProcessInfo.hFile);
            break;
        case EXCEPTION_DEBUG_EVENT: {
            EXCEPTION_RECORD *r = &e.u.Exception.ExceptionRecord;
            cont = DBG_EXCEPTION_NOT_HANDLED;
            int hk = NHOOK; if (r->ExceptionCode == EXCEPTION_BREAKPOINT) for (hk = 0; hk < NHOOK && !(cur->hooked[hk] && (A)r->ExceptionAddress == hook_va[hk]); hk++) ;
            if (hk < NHOOK) { on_hook(e.dwThreadId, hk); cont = DBG_CONTINUE; break; }
            if (r->ExceptionCode == 0xC0000008) { cont = DBG_CONTINUE; break; }   /* closing a bad handle only raises this under a debugger */
            if (r->ExceptionCode == EXCEPTION_BREAKPOINT && cur == &ps[0] && ep_va && !ep_regs[3] && (DWORD_PTR)r->ExceptionAddress == ep_va) {
                caught_ep(e.dwThreadId); cont = DBG_CONTINUE; break;
            }
            if (r->ExceptionCode == EXCEPTION_BREAKPOINT && !cur->bp_seen && (A)r->ExceptionAddress >= ntlo && (A)r->ExceptionAddress < nthi) {   /* the loader's own initial int3. One in the program is the program's: it may be waiting for its handler */
                cur->bp_seen = 1; cont = DBG_CONTINUE;
                if (cur->pending) arm_child();  /* hollowed child: image is in place, loader init done, nothing of it has run */
                break;
            }
            if (incb && !(r->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && r->NumberParameters >= 2 && in_tracked(r->ExceptionInformation[1]))) {
                end_cb(e.dwThreadId);   /* it returned (DR0 trap), or died on an exception the loader swallows: either way it is over */
                if (r->ExceptionCode == EXCEPTION_SINGLE_STEP) { cont = DBG_CONTINUE; break; }
            }
            if (r->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || !e.u.Exception.dwFirstChance || r->NumberParameters < 2) break;
            DWORD_PTR va = r->ExceptionInformation[1]; DWORD pg = (DWORD)((va - base) / PG);
            if (r->ExceptionInformation[0] == 8 && !in_tracked(va) && give_exec(va)) { cont = DBG_CONTINUE; break; }
            if (r->ExceptionInformation[0] == 8 && va == (DWORD_PTR)r->ExceptionAddress && !in_tracked(va) && (is_tls_cb(va) || called_as_cb(e.dwThreadId)) && skip_cb(e.dwThreadId)) { ncb++; cont = DBG_CONTINUE; break; }
            if (!st || va < base || va - base >= simg || !st[pg]) break;
            cont = DBG_CONTINUE;
            if (r->ExceptionInformation[0] == 1) { st[pg] = WRITTEN; nw++; protect(pg, PAGE_READWRITE); }  /* RW is not executable: force_dep() */
            else if (r->ExceptionInformation[0] == 8 || va == (DWORD_PTR)r->ExceptionAddress) {   /* execute. The two differ when an instruction runs over into this page */
                if (st[pg] == WRITTEN && incb) {                                              /* callee page of a TLS callback */
                    if (nrelax < 256) relax[nrelax++] = pg;
                    protect(pg, PAGE_EXECUTE_READWRITE);
                } else if (st[pg] == WRITTEN && va != (DWORD_PTR)r->ExceptionAddress) {           /* running on from the page before, so not a start */
                    protect(pg, PAGE_EXECUTE_READWRITE); st[pg] = UNTRACKED;
                } else if (st[pg] == WRITTEN && (is_tls_cb(va) || called_as_cb(e.dwThreadId))) {                              /* CRT or program TLS callback, not the OEP */
                    DWORD_PTR rv;
                    if (set_dr0(e.dwThreadId, &rv)) { incb = 1; nrelax = 0; relax[nrelax++] = pg; protect(pg, PAGE_EXECUTE_READWRITE); ncb++; }
                    else { hit = 1; oep = va; }                                               /* no DR support: fall back to first exec */
                } else if (st[pg] == WRITTEN && cur == &ps[0] && from_ep(e.dwThreadId, va) != va) { hit = 1; oep = ep_va;   /* asked first: a call pushes, which looks like a live stub to the 64-bit check */
                } else if (st[pg] == WRITTEN && cur == &ps[0] && frame_live(e.dwThreadId)) {      /* a later stage of the stub */
                    protect(pg, PAGE_EXECUTE_READWRITE); st[pg] = UNTRACKED;                      /* ponytail: misses an OEP sharing this page */
                } else if (st[pg] == WRITTEN && engine(pg)) { if (!eng) eng = va; }
                else if (st[pg] == WRITTEN) { hit = 1; oep = va; }
                else { protect(pg, orig[pg]); st[pg] = UNTRACKED; }                            /* original code running, stop watching it */
            } else protect(pg, PAGE_READONLY);                                                 /* read of a clean page */
            break;
        }
        case OUTPUT_DEBUG_STRING_EVENT: cont = DBG_EXCEPTION_NOT_HANDLED; break;   /* it is an exception underneath: a program that raises one expects its own handler to run */
        case EXIT_PROCESS_DEBUG_EVENT:
            exitcode = (int)e.u.ExitProcess.dwExitCode;
            if (cur == &ps[1] && (cur->plain || cur->pending) && !root_gone) { cur->plain = 1; cur->pending = 0; break; }   /* gone before it was worth watching */
            if (cur == &ps[0] && nps > 1 && !ps[1].plain && !root_gone) { root_gone = 1; break; }   /* the L5 loader exits right after handoff, the child is the target */
            goto out;
        case LOAD_DLL_DEBUG_EVENT:
            if (nmodbase < 64) modbase[nmodbase++] = (A)e.u.LoadDll.lpBaseOfDll;
            /* hollowed child, real Windows: PEB.BeingDebugged is cleared so there is no initial int3. The first DLL after ntdll (mapped at process
             * creation) is loaded by the child's own loader init, which only runs after the parent resumed it, i.e. after the image was written. */
            set_hooks();
            if (cur->pending && ++cur->nload == 2) arm_child();
            if (e.u.LoadDll.hFile) CloseHandle(e.u.LoadDll.hFile);
            break;
        }
        if (hit) break;
        if (e.dwDebugEventCode == EXCEPTION_DEBUG_EVENT && cont == DBG_EXCEPTION_NOT_HANDLED && e.u.Exception.dwFirstChance) open_handlers(e.dwThreadId);
        ContinueDebugEvent(e.dwProcessId, e.dwThreadId, cont);
    }
out:;
    int child = hit && cur == &ps[1], armed = cur->armed;
    DWORD_PTR rbase = base;
    if (!hit && eng && cur == &ps[0]) { hit = only = 1; oep = eng; }   /* the program itself never started: dump what there is, and say so */
    if (child) memset(hdr0, 0, PG);
    if (hit) { restore_all(); hit = dump(argv[a + 1], (DWORD)(oep - base), rebuild, &nimp, &nrun, &nstolen); }
    for (int i = 0; i < nps; i++) if (!(i == 0 && root_gone)) TerminateProcess(ps[i].h, 0);
    printf("{\"found\":%d,\"engine_only\":%d,\"child\":%d,\"oep_rva\":%lu,\"base\":%llu,\"tracked_pages\":%d,\"written_faults\":%lu,\"tls_callbacks_skipped\":%lu,\"stolen_repaired\":%d,\"imports_rebuilt\":%d,\"import_runs\":%d,\"debugger_checks\":%lu,\"events\":%lu,\"exit_code\":%d}\n",
           hit, only, child, hit ? (unsigned long)(oep - rbase) : 0ul, (unsigned long long)rbase, armed, (unsigned long)nw, (unsigned long)ncb, nstolen, nimp, nrun, (unsigned long)nhid, (unsigned long)nevt, exitcode);
    return hit ? 0 : 2;
}
