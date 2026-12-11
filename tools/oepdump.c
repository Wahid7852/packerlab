/* oepdump: OEP-aware dumper. Win32 debug API, x86 targets, benign corpus only.
 * Usage: oepdump [-t ms] <target.exe> <out.exe>      stdout: one JSON line. exit 0 = dumped, 2 = no OEP event, 1 = usage/error.
 *
 * Idea: the packer writes the program's code, then jumps into it. So watch the main image's code pages:
 * start them PAGE_NOACCESS, let the first write (the unpacker) through and mark the page written, then the first
 * EXECUTE of a written page is the tail jump. That address is the OEP. Dump the live image there, entry point set to it.
 * The target runs under us as a debuggee, so PEB.BeingDebugged and the debug-heap NtGlobalFlag bits are cleared first.
 * TLS callbacks that live in written code (the CRT has them) run before the OEP: they are let through under a DR0 breakpoint on their return address.
 * ponytail: page granularity (a page the stub both runs from and writes to looks like a hit, not seen in this corpus),
 * main image only (no child process yet), imports are copied as found in memory, not rebuilt. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PG 0x1000u
enum { UNTRACKED = 0, CLEAN = 1, WRITTEN = 2 };

static HANDLE hp; static DWORD_PTR base; static DWORD simg; static unsigned char *st; static DWORD *orig;

static void protect(DWORD page, DWORD prot) { DWORD old; VirtualProtectEx(hp, (void *)(base + page * PG), PG, prot, &old); }

static void restore_all(void) { for (DWORD i = 0; i < simg / PG; i++) if (st[i]) { protect(i, orig[i]); st[i] = UNTRACKED; } }

static DWORD tlscb[64]; static int ntls = -1;           /* callback VAs from the live TLS directory, loaded on first need */
static DWORD retva, relax[256]; static int incb, nrelax;  /* inside a TLS callback: where it returns, pages let run meanwhile */

static int rd(DWORD_PTR a, void *b, SIZE_T n) { SIZE_T got; return ReadProcessMemory(hp, (void *)a, b, n, &got) && got == n; }

static int is_tls_cb(DWORD_PTR va) {
    if (ntls < 0) {
        unsigned char h[PG]; DWORD tva = 0, arr = 0; ntls = 0;
        if (!rd(base, h, PG)) return 0;
        IMAGE_NT_HEADERS32 *nt = (void *)(h + ((IMAGE_DOS_HEADER *)h)->e_lfanew);
        tva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress;
        if (tva && rd(base + tva + 12, &arr, 4) && arr)   /* IMAGE_TLS_DIRECTORY32.AddressOfCallBacks, a VA */
            for (; ntls < 63 && rd(arr + 4 * ntls, &tlscb[ntls], 4) && tlscb[ntls]; ntls++) ;
    }
    for (int i = 0; i < ntls; i++) if (tlscb[i] == va) return 1;
    return 0;
}

/* hardware exec breakpoint (DR0) on the callback's return address, so its pages run until it is back in the loader */
static int set_dr0(DWORD tid, DWORD_PTR *ret) {
    HANDLE t = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, 0, tid); CONTEXT c; int ok = 0;
    if (!t) return 0;
    c.ContextFlags = CONTEXT_CONTROL | CONTEXT_DEBUG_REGISTERS;
    if (GetThreadContext(t, &c) && rd(c.Esp, &retva, 4)) { c.Dr0 = retva; c.Dr7 = 1; ok = SetThreadContext(t, &c); *ret = retva; }
    CloseHandle(t); return ok;
}

static int in_tracked(DWORD_PTR va) { return st && va >= base && va - base < simg && st[(va - base) / PG]; }

static void end_cb(DWORD tid) {
    HANDLE t = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, 0, tid); CONTEXT c;
    if (t) { c.ContextFlags = CONTEXT_DEBUG_REGISTERS; if (GetThreadContext(t, &c)) { c.Dr7 = 0; c.Dr0 = 0; SetThreadContext(t, &c); } CloseHandle(t); }
    while (nrelax) protect(relax[--nrelax], PAGE_READWRITE);
    incb = 0;
}

static void patch_peb(HANDLE th, void *tls_base) {
    (void)th; DWORD peb = 0; unsigned char z = 0; DWORD ngf = 0;
    if (!rd((DWORD_PTR)tls_base + 0x30, &peb, 4) || !peb) return;
    WriteProcessMemory(hp, (void *)(peb + 2), &z, 1, 0);                    /* BeingDebugged */
    if (rd(peb + 0x68, &ngf, 4)) { ngf &= ~0x70u; WriteProcessMemory(hp, (void *)(peb + 0x68), &ngf, 4, 0); }
}

/* track every executable section of the main image. returns pages tracked */
static int arm(void) {
    unsigned char hdr[PG]; if (!rd(base, hdr, PG)) return -1;
    IMAGE_DOS_HEADER *d = (void *)hdr; IMAGE_NT_HEADERS32 *nt = (void *)(hdr + d->e_lfanew);
    if ((DWORD)d->e_lfanew > PG - sizeof *nt - 40 * 20 || nt->Signature != IMAGE_NT_SIGNATURE) return -1;
    simg = nt->OptionalHeader.SizeOfImage;
    if (simg == 0 || simg > 0x10000000u) return -1;
    st = calloc(simg / PG + 1, 1); orig = calloc(simg / PG + 1, sizeof *orig);
    IMAGE_SECTION_HEADER *s = IMAGE_FIRST_SECTION(nt); int n = 0;
    for (int i = 0; i < nt->FileHeader.NumberOfSections && i < 20; i++) {
        if (!(s[i].Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
        DWORD lo = s[i].VirtualAddress / PG, hi = (s[i].VirtualAddress + s[i].Misc.VirtualSize + PG - 1) / PG;
        for (DWORD p = lo; p < hi && p < simg / PG; p++) {
            MEMORY_BASIC_INFORMATION m;
            if (!VirtualQueryEx(hp, (void *)(base + p * PG), &m, sizeof m)) continue;
            orig[p] = m.Protect; st[p] = CLEAN; protect(p, PAGE_NOACCESS); n++;
        }
    }
    return n;
}

/* the live image becomes the file: file alignment = section alignment, raw = virtual, entry = OEP */
static int dump(const char *path, DWORD oep_rva) {
    unsigned char *m = calloc(simg, 1); if (!m) return 0;
    for (DWORD p = 0; p < simg; p += PG) rd(base + p, m + p, PG); /* unreadable page stays zero */
    IMAGE_DOS_HEADER *d = (void *)m; IMAGE_NT_HEADERS32 *nt = (void *)(m + d->e_lfanew);
    nt->OptionalHeader.AddressOfEntryPoint = oep_rva;
    nt->OptionalHeader.FileAlignment = nt->OptionalHeader.SectionAlignment;
    nt->OptionalHeader.CheckSum = 0;
    IMAGE_SECTION_HEADER *s = IMAGE_FIRST_SECTION(nt);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        DWORD sz = s[i].Misc.VirtualSize ? s[i].Misc.VirtualSize : s[i].SizeOfRawData;
        sz = (sz + PG - 1) & ~(PG - 1);
        if (s[i].VirtualAddress + sz > simg) sz = simg > s[i].VirtualAddress ? simg - s[i].VirtualAddress : 0;
        s[i].PointerToRawData = s[i].VirtualAddress; s[i].SizeOfRawData = sz;
    }
    FILE *f = fopen(path, "wb"); int ok = f && fwrite(m, 1, simg, f) == simg; if (f) fclose(f);
    free(m); return ok;
}

int main(int argc, char **argv) {
    DWORD tmo = 15000; int a = 1;
    if (argc > 2 && !strcmp(argv[1], "-t")) { tmo = (DWORD)atoi(argv[2]); a = 3; }
    if (argc - a != 2) { fprintf(stderr, "usage: oepdump [-t ms] <target.exe> <out.exe>\n"); return 1; }
    STARTUPINFOA si = {0}; si.cb = sizeof si; PROCESS_INFORMATION pi; DEBUG_EVENT e;
    if (!CreateProcessA(argv[a], 0, 0, 0, 0, DEBUG_ONLY_THIS_PROCESS, 0, 0, &si, &pi)) { fprintf(stderr, "createprocess %lu\n", GetLastError()); return 1; }
    hp = pi.hProcess; DWORD t0 = GetTickCount(), nevt = 0, nw = 0, ncb = 0; int hit = 0, armed = 0, exitcode = -1; DWORD_PTR oep = 0;
    while (!hit) {
        DWORD left = tmo - (GetTickCount() - t0);
        if ((int)left <= 0 || !WaitForDebugEvent(&e, left)) break;
        nevt++; DWORD cont = DBG_CONTINUE;
        switch (e.dwDebugEventCode) {
        case CREATE_PROCESS_DEBUG_EVENT:
            base = (DWORD_PTR)e.u.CreateProcessInfo.lpBaseOfImage;
            patch_peb(e.u.CreateProcessInfo.hThread, e.u.CreateProcessInfo.lpThreadLocalBase);
            armed = arm();
            if (e.u.CreateProcessInfo.hFile) CloseHandle(e.u.CreateProcessInfo.hFile);
            break;
        case EXCEPTION_DEBUG_EVENT: {
            EXCEPTION_RECORD *r = &e.u.Exception.ExceptionRecord;
            cont = DBG_EXCEPTION_NOT_HANDLED;
            if (r->ExceptionCode == EXCEPTION_BREAKPOINT && nevt < 8) { cont = DBG_CONTINUE; break; } /* the loader's own initial int3 */
            if (incb && !(r->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && r->NumberParameters >= 2 && in_tracked(r->ExceptionInformation[1]))) {
                end_cb(e.dwThreadId);   /* it returned (DR0 trap), or died on an exception the loader swallows: either way it is over */
                if (r->ExceptionCode == EXCEPTION_SINGLE_STEP) { cont = DBG_CONTINUE; break; }
            }
            if (r->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || !e.u.Exception.dwFirstChance || r->NumberParameters < 2) break;
            DWORD_PTR va = r->ExceptionInformation[1]; DWORD pg = (DWORD)((va - base) / PG);
            if (va < base || va - base >= simg || !st[pg]) break;
            cont = DBG_CONTINUE;
            if (r->ExceptionInformation[0] == 1) { st[pg] = WRITTEN; nw++; protect(pg, PAGE_READWRITE); }  /* ponytail: assumes RW is NX under DEP, see test */
            else if (va == (DWORD_PTR)r->ExceptionAddress) {                                   /* execute */
                if (st[pg] == WRITTEN && incb) {                                              /* callee page of a TLS callback */
                    if (nrelax < 256) relax[nrelax++] = pg;
                    protect(pg, PAGE_EXECUTE_READWRITE);
                } else if (st[pg] == WRITTEN && is_tls_cb(va)) {                              /* CRT or program TLS callback, not the OEP */
                    DWORD_PTR rv;
                    if (set_dr0(e.dwThreadId, &rv)) { incb = 1; nrelax = 0; relax[nrelax++] = pg; protect(pg, PAGE_EXECUTE_READWRITE); ncb++; }
                    else { hit = 1; oep = va; }                                               /* no DR support: fall back to first exec */
                } else if (st[pg] == WRITTEN) { hit = 1; oep = va; }
                else { protect(pg, orig[pg]); st[pg] = UNTRACKED; }                            /* original code running, stop watching it */
            } else protect(pg, PAGE_READONLY);                                                 /* read of a clean page */
            break;
        }
        case EXIT_PROCESS_DEBUG_EVENT: exitcode = (int)e.u.ExitProcess.dwExitCode; goto out;
        case LOAD_DLL_DEBUG_EVENT: if (e.u.LoadDll.hFile) CloseHandle(e.u.LoadDll.hFile); break;
        }
        if (!hit) ContinueDebugEvent(e.dwProcessId, e.dwThreadId, cont);
    }
out:
    if (hit) { restore_all(); hit = dump(argv[a + 1], (DWORD)(oep - base)); TerminateProcess(hp, 0); }
    else if (exitcode < 0) TerminateProcess(hp, 0);
    printf("{\"found\":%d,\"oep_rva\":%lu,\"base\":%lu,\"tracked_pages\":%d,\"written_faults\":%lu,\"tls_callbacks_skipped\":%lu,\"events\":%lu,\"exit_code\":%d}\n",
           hit, hit ? (unsigned long)(oep - base) : 0ul, (unsigned long)base, armed, (unsigned long)nw, (unsigned long)ncb, (unsigned long)nevt, exitcode);
    return hit ? 0 : 2;
}
