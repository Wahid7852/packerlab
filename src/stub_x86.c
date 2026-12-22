/* packerlab stub, x86, freestanding and position independent. benign research code.
 * Layout of the flat blob: params (struct params, size grows with the field list below), stub_tls_cb, stub_entry, C helpers, stub_end.
 * No imports: with the beacon flag set it finds kernelbase/kernel32 by walking the PEB and appends
 * 8-byte {stage, tsc_lo} records to packerlab.bcn in the cwd. Stages: 0 entered, 1 anti-debug checked (L2 only),
 * 2 imports resolved (L3 only), 3 decrypted (both layers done), 4 tail jump.
 * L5 (flags bit 5, hollowing): stub_unpack branches straight to stub_hollow and never returns from it; the usual
 * stage meanings bend for this layer only: 2 = hollowing APIs resolved, 3 = payload decrypted and written into the
 * child, 4 = child resumed. stub_hollow always calls ExitProcess on every exit path (success or failure), so the
 * asm epilogue's own stage-4 mark and tail jump in stub_entry are unreachable code for this layer, not a bug.
 * Forwarded exports are followed to the DLL they name (up to 3 hops, API-set and ordinal forwards excluded). kernelbase is tried first, kernel32 is the fallback.
 * L3 (flags bit 2): the packer deletes KERNEL32.dll's import descriptor and stores a {hash, IAT-slot VA} table
 * at iat_va instead (format: u32 count, then count pairs). This stub resolves kernel32 once by hash and, for
 * each table entry, writes the resolved address straight into the old IAT slot, which the compiled code still
 * calls through.
 * Known limit: params.done is set before decrypting, so a thread attaching mid-decrypt would run encrypted code.
 * Setting it after would double-decrypt, a lock is the real fix. Process attach is single threaded. */
typedef unsigned char u8; typedef unsigned short u16; typedef unsigned int u32;
struct params { u32 done, text_va, text_len, key, oep_va, flags, cf, wf, ch, resv, iat_va, key2, payload_va, payload_len; }; /* resv holds ExitProcess */

__asm__(
    ".intel_syntax noprefix\n"
    ".text\n"
    ".global stub_params\n"
    "stub_params:\n"
    "  .fill 14,4,0\n"
    ".global stub_tls_cb\n"
    "stub_tls_cb:\n"                       /* stdcall (hinst, reason, reserved) */
    "  pushad\n"
    "  call 1f\n"
    "1: pop ebx\n"
    "  .byte 0x81, 0xeb\n  .long 1b - stub_params\n" /* sub ebx, imm32. binutils 2.45 rejects the mnemonic form */
    "  push ebx\n"
    "  call _stub_unpack\n"
    "  add esp, 4\n"
    "  popad\n"
    "  ret 12\n"
    ".global stub_entry\n"
    "stub_entry:\n"
    "  pushad\n"
    "  call 2f\n"
    "2: pop ebx\n"
    "  .byte 0x81, 0xeb\n  .long 2b - stub_params\n"
    "  push ebx\n"
    "  call _stub_unpack\n"
    "  add esp, 4\n"
    "  push 4\n"
    "  push ebx\n"
    "  call _stub_mark\n"
    "  add esp, 8\n"
    "  popad\n"
    "  call 3f\n"
    "3: pop eax\n"
    "  .byte 0x2d\n  .long 3b - stub_params\n"       /* sub eax, imm32 */
    "  jmp dword ptr [eax+16]\n"          /* tail jump to the original entry point */
    ".att_syntax prefix\n");

#define H_KERNELBASE 0xa721952bu
#define H_KERNEL32   0x7040ee75u
#define H_CREATEFILEA 0xeb96c5fau
#define H_WRITEFILE   0x663cecb0u
#define H_CLOSEHANDLE 0x3870ca07u
#define H_EXITPROCESS 0xb769339eu
#define H_NTDLL 0x22d3b5edu
#define H_NTUNMAPVIEWOFSECTION 0x595014adu
#define H_CREATEPROCESSA 0xaeb52e19u
#define H_GETMODULEFILENAMEA 0x13b8a14du
#define H_VIRTUALALLOCEX 0xf36e5ab4u
#define H_WRITEPROCESSMEMORY 0x6f22e8c8u
#define H_GETTHREADCONTEXT 0xeba2cfc2u
#define H_SETTHREADCONTEXT 0x7e20964eu
#define H_RESUMETHREAD 0x74162a6eu
#define H_NTQUERYINFORMATIONPROCESS 0xd034fc62u
#define H_READPROCESSMEMORY 0xb8932459u
#define H_GETSTDHANDLE 0xf178843cu
#define H_LOADLIBRARYA 0x5fbff0fbu
#define H_GETPROCADDRESS 0xcf31bb1fu
#define H_SLEEP 0x0e19e5feu

typedef void *(__attribute__((stdcall)) *CF)(const char *, u32, u32, void *, u32, u32, void *);
typedef int (__attribute__((stdcall)) *WF)(void *, const void *, u32, u32 *, void *);
typedef int (__attribute__((stdcall)) *CH)(void *);

static u32 find_module(u32 want) {
    u32 peb; __asm__("movl %%fs:0x30, %0" : "=r"(peb));
    u32 head = *(u32 *)(*(u32 *)(peb + 0x0C) + 0x14);
    u32 e = *(u32 *)head;
    for (int n = 0; e != head && n < 128; n++, e = *(u32 *)e) {
        u32 len = *(u16 *)(e + 0x24) / 2; const u16 *s = *(const u16 **)(e + 0x28);
        u32 h = 5381;
        for (u32 i = 0; i < len; i++) { u32 c = s[i]; if (c >= 'A' && c <= 'Z') c += 32; h = h * 33 + c; }
        if (h == want) return *(u32 *)(e + 0x10);
    }
    return 0;
}

static u32 find_export_d(u32 base, u32 want, int depth) {
    u32 pe = base + *(u32 *)(base + 0x3C);
    u32 ed = *(u32 *)(pe + 0x78), edsz = *(u32 *)(pe + 0x7C);
    if (!ed) return 0;
    u32 exp = base + ed, n = *(u32 *)(exp + 0x18);
    const u32 *fn = (const u32 *)(base + *(u32 *)(exp + 0x1C)), *nm = (const u32 *)(base + *(u32 *)(exp + 0x20));
    const u16 *ord = (const u16 *)(base + *(u32 *)(exp + 0x24));
    for (u32 i = 0; i < n; i++) {
        const u8 *s = (const u8 *)(base + nm[i]); u32 h = 5381;
        while (*s) h = h * 33 + *s++;
        if (h != want) continue;
        u32 rva = fn[ord[i]];
        if (rva < ed || rva >= ed + edsz) return base + rva;
        /* forwarded ("NTDLL.RtlEnterCriticalSection"): hash "<dll>.dll" lowercase like find_module does, then the name. kernel32 forwards many
         * of what mingw imports (critical sections), and an unresolved slot is a null call that only a debugger notices: without one the
         * loader swallows the exception in the TLS callback. API-set targets and "#ordinal" forwards stay unresolved. */
        if (depth >= 3) return 0;
        const u8 *f = (const u8 *)(base + rva); u32 mh = 5381;
        while (*f && *f != '.') { u32 c = *f++; if (c >= 'A' && c <= 'Z') c += 32; mh = mh * 33 + c; }
        if (*f != '.' || f[1] == '#') return 0;
        mh = ((((mh * 33 + '.') * 33 + 'd') * 33 + 'l') * 33 + 'l');
        u32 fh = 5381; for (f++; *f; f++) fh = fh * 33 + *f;
        u32 m = find_module(mh);
        return m ? find_export_d(m, fh, depth + 1) : 0;
    }
    return 0;
}
static u32 find_export(u32 base, u32 want) { return find_export_d(base, want, 0); }

static void resolve(struct params *p) {
    u32 m = find_module(H_KERNELBASE);
    if (m && (!find_export(m, H_CREATEFILEA) || !find_export(m, H_WRITEFILE) || !find_export(m, H_CLOSEHANDLE) || !find_export(m, H_EXITPROCESS))) m = 0;
    if (!m) m = find_module(H_KERNEL32);
    if (!m) return;
    p->cf = find_export(m, H_CREATEFILEA); p->wf = find_export(m, H_WRITEFILE); p->ch = find_export(m, H_CLOSEHANDLE); p->resv = find_export(m, H_EXITPROCESS);
}

__attribute__((used)) static void stub_mark(struct params *p, u32 stage) {
    if (!(p->flags & 1)) return;
    if (!p->cf) resolve(p);
    if (!p->cf || !p->wf || !p->ch) return;
    u32 name[4]; /* "packerlab.bcn" built from immediate stores: no .rdata/.data reference, so the blob stays relocation free */
    name[0] = 0x6b636170; name[1] = 0x616c7265; name[2] = 0x63622e62; name[3] = 0x0000006e;
    void *h = ((CF)p->cf)((const char *)name, 0x00100004 /* FILE_APPEND_DATA|SYNCHRONIZE */, 3, 0, 4 /* OPEN_ALWAYS */, 0x80, 0);
    if (h == (void *)-1) return;
    u32 rec[2], w; __asm__ volatile("rdtsc" : "=a"(rec[1]) : : "edx");
    rec[0] = stage;
    ((WF)p->wf)(h, rec, 8, &w, 0); ((CH)p->ch)(h);
}

__attribute__((used)) static void stub_fix_iat(struct params *p) {
    if (!p->iat_va) return;
    u32 k = find_module(H_KERNEL32); if (!k) return; /* unresolved slots are left as-is; the later call faults */
    u32 *tab = (u32 *)p->iat_va, cnt = *tab++;
    for (u32 i = 0; i < cnt; i++) {
        u32 fn = find_export(k, tab[i * 2]);
        if (fn) *(u32 *)tab[i * 2 + 1] = fn;
    }
}

static u32 pl_rva2off(const u8 *pl, u32 tbl, u16 nsec, u32 rva) { /* trusts the payload: it is always our own corpus */
    for (u16 i = 0; i < nsec; i++) {
        u32 h = tbl + (u32)i * 40, srva = *(const u32 *)(pl + h + 12), srawsz = *(const u32 *)(pl + h + 16), sraw = *(const u32 *)(pl + h + 20);
        if (rva >= srva && rva - srva < srawsz) return sraw + (rva - srva);
    }
    return 0;
}

/* L5 process hollowing: spawn a suspended copy of our own exe, replace its image with the decrypted payload,
 * park its main thread's EAX at the payload entry (the long-established trick for a freshly suspended main
 * thread), resume. Every path out of here ends the process: there is no caller to return to that would make
 * sense (the loader's own .text was never meant to run). ponytail: no PEB-read of the child's real image base,
 * NtUnmapViewOfSection(child, NULL) is the documented-by-long-practice shortcut; read ProcessBasicInformation if
 * that ever stops working on a future Windows build. */
__attribute__((used, noreturn)) static void stub_hollow(struct params *p) {
    u32 nt = find_module(H_NTDLL);
    u32 unmap = nt ? find_export(nt, H_NTUNMAPVIEWOFSECTION) : 0, nqip = nt ? find_export(nt, H_NTQUERYINFORMATIONPROCESS) : 0;
    u32 k = find_module(H_KERNELBASE); /* kernelbase has the real code; kernel32 often just forwards to it, see resolve() */
    if (!k) k = find_module(H_KERNEL32);
    u32 k32 = find_module(H_KERNEL32); /* ExitProcess is not a kernelbase export (confirmed under wine); kernel32 always has it */
    u32 ep = k32 ? find_export(k32, H_EXITPROCESS) : 0;
    u32 gmf = k ? find_export(k, H_GETMODULEFILENAMEA) : 0, cpa = k ? find_export(k, H_CREATEPROCESSA) : 0;
    u32 vaex = k ? find_export(k, H_VIRTUALALLOCEX) : 0, wpm = k ? find_export(k, H_WRITEPROCESSMEMORY) : 0;
    u32 gtc = k ? find_export(k, H_GETTHREADCONTEXT) : 0, stc = k ? find_export(k, H_SETTHREADCONTEXT) : 0;
    u32 rt = k ? find_export(k, H_RESUMETHREAD) : 0, rpm = k ? find_export(k, H_READPROCESSMEMORY) : 0;
    u32 gsh = k ? find_export(k, H_GETSTDHANDLE) : 0;
    u32 llib = k ? find_export(k, H_LOADLIBRARYA) : 0, gpa = k ? find_export(k, H_GETPROCADDRESS) : 0;
    u32 slp = k ? find_export(k, H_SLEEP) : 0;
#define DIE(code) { if (ep) ((void (__attribute__((stdcall)) *)(u32))ep)(code); for (;;) __asm__ volatile("ud2"); }
    if (!unmap || !nqip || !gmf || !cpa || !vaex || !wpm || !gtc || !stc || !rt || !rpm || !gsh || !llib || !gpa || !slp) DIE(1)

    u8 *pl = (u8 *)p->payload_va; u32 key = p->key;
    for (u32 i = 0; i < p->payload_len; i++) { pl[i] ^= (u8)key; key = (key >> 8) | (key << 24); }
    stub_mark(p, 2);

    char path[260];
    if (!((u32 (__attribute__((stdcall)) *)(void *, char *, u32))gmf)(0, path, 260)) DIE(2)
    u32 si[17] = {0}, pi[4] = {0}; si[0] = 68; /* STARTUPINFOA.cb */
    si[11] = 0x100; /* dwFlags = STARTF_USESTDHANDLES, so the child gets our own (possibly redirected) std handles */
    si[14] = ((u32 (__attribute__((stdcall)) *)(u32))gsh)((u32)-10); /* hStdInput  @ offset 56 */
    si[15] = ((u32 (__attribute__((stdcall)) *)(u32))gsh)((u32)-11); /* hStdOutput @ offset 60 */
    si[16] = ((u32 (__attribute__((stdcall)) *)(u32))gsh)((u32)-12); /* hStdError  @ offset 64 */
    if (!((int (__attribute__((stdcall)) *)(const char *, void *, void *, void *, int, u32, void *, void *, void *, void *))
          cpa)(path, 0, 0, 0, 1 /* inherit std handles */, 4 /* CREATE_SUSPENDED */, 0, 0, si, pi)) DIE(3)
    u32 hproc = pi[0], hthread = pi[1];
    u32 pbi[6] = {0}; /* PROCESS_BASIC_INFORMATION: ExitStatus, PebBaseAddress, ... */
    ((u32 (__attribute__((stdcall)) *)(void *, u32, void *, u32, void *))nqip)((void *)hproc, 0, pbi, 24, 0);
    u32 childbase = 0;
    if (pbi[1]) ((int (__attribute__((stdcall)) *)(void *, u32, void *, u32, void *))rpm)((void *)hproc, pbi[1] + 8, &childbase, 4, 0);
    if (!childbase) DIE(7) /* could not learn the child's own image base, nothing safe to unmap */
    ((u32 (__attribute__((stdcall)) *)(void *, u32))unmap)((void *)hproc, childbase);

    u32 pe = *(u32 *)(pl + 0x3C);
    u32 ibase = *(u32 *)(pl + pe + 24 + 28), sizeimg = *(u32 *)(pl + pe + 24 + 56), sizehdr = *(u32 *)(pl + pe + 24 + 60);
    u16 nsec = *(u16 *)(pl + pe + 6), optsz = *(u16 *)(pl + pe + 20);
    u32 newbase = ((u32 (__attribute__((stdcall)) *)(void *, u32, u32, u32, u32))vaex)((void *)hproc, ibase, sizeimg, 0x3000, 0x40);
    if (!newbase) DIE(4)
    ((int (__attribute__((stdcall)) *)(void *, u32, const void *, u32, void *))wpm)((void *)hproc, newbase, pl, sizehdr, 0);
    u32 tbl = pe + 24 + optsz;
    for (u16 i = 0; i < nsec; i++) {
        u32 h = tbl + (u32)i * 40, srva = *(u32 *)(pl + h + 12), sraw = *(u32 *)(pl + h + 20), srawsz = *(u32 *)(pl + h + 16);
        if (srawsz) ((int (__attribute__((stdcall)) *)(void *, u32, const void *, u32, void *))wpm)((void *)hproc, newbase + srva, pl + sraw, srawsz, 0);
    }

    /* Manual IAT fixup: VirtualAllocEx+WriteProcessMemory never ran the real PE loader over this image, so its
     * import table is still the raw, unbound file content. Resolve each import in the PARENT with the real
     * LoadLibraryA/GetProcAddress (no hashing needed here, L5 hides nothing) and patch the CHILD's FirstThunk
     * slots directly, exactly what the loader would have done. ponytail: relies on kernel32/ucrtbase landing at
     * the same base in parent and child, true for same-session KnownDLLs (what mingw actually imports), not a
     * general guarantee; a non-KnownDLL import would need the DLL loaded inside the child instead. */
    u32 idir_rva = *(const u32 *)(pl + pe + 24 + 96 + 1 * 8);
    if (idir_rva) for (u32 cnt = 0; ; cnt++) {
        u32 doff = pl_rva2off(pl, tbl, nsec, idir_rva + cnt * 20); if (!doff) break;
        u32 name_rva = *(const u32 *)(pl + doff + 12); if (!name_rva) break;
        u32 noff = pl_rva2off(pl, tbl, nsec, name_rva); if (!noff) continue;
        u32 hmod = ((u32 (__attribute__((stdcall)) *)(const char *))llib)((const char *)(pl + noff));
        u32 oft_rva = *(const u32 *)(pl + doff), ft_rva = *(const u32 *)(pl + doff + 16);
        u32 use_rva = oft_rva ? oft_rva : ft_rva, toff = pl_rva2off(pl, tbl, nsec, use_rva);
        if (!hmod || !toff) continue;
        for (u32 i = 0; ; i++) {
            u32 thunk = *(const u32 *)(pl + toff + i * 4); if (!thunk) break;
            const char *fn; u32 ioff;
            if (thunk & 0x80000000u) fn = (const char *)(thunk & 0xffffu);
            else { ioff = pl_rva2off(pl, tbl, nsec, thunk); if (!ioff) continue; fn = (const char *)(pl + ioff + 2); }
            u32 addr = ((u32 (__attribute__((stdcall)) *)(u32, const char *))gpa)(hmod, fn);
            if (addr) ((int (__attribute__((stdcall)) *)(void *, u32, const void *, u32, void *))wpm)((void *)hproc, newbase + ft_rva + i * 4, &addr, 4, 0);
        }
    }
    stub_mark(p, 3);

    u32 ctx[716 / 4] = {0}; ctx[0] = 0x10007; /* CONTEXT_FULL */
    if (!((int (__attribute__((stdcall)) *)(void *, void *))gtc)((void *)hthread, ctx)) DIE(5)
    ctx[176 / 4] = newbase + *(u32 *)(pl + pe + 24 + 16); /* Eax <- payload entry VA, the classic suspended-thread trick */
    if (!((int (__attribute__((stdcall)) *)(void *, const void *))stc)((void *)hthread, ctx)) DIE(6)
    ((u32 (__attribute__((stdcall)) *)(void *))rt)((void *)hthread);
    stub_mark(p, 4);
    ((void (__attribute__((stdcall)) *)(u32))slp)(50); /* ponytail: fixed cushion so the child is scheduled before we vanish; raise if a slower host ever races */
    DIE(0)
#undef DIE
}

/* -k: the PEB bits above can be cleared from outside, so ask the kernel too: debug port, debug object, debug flags. Any one is enough. */
static int kernel_sees_debugger(void) {
    u32 nt = find_module(H_NTDLL), q = nt ? find_export(nt, H_NTQUERYINFORMATIONPROCESS) : 0, port = 0, obj = 0, fl = 1;
    if (!q) return 0;
#define ASK(cls, out) ((int (__attribute__((stdcall)) *)(u32, u32, void *, u32, void *))q)(0xffffffffu, cls, out, 4, 0)
    return (ASK(7, &port) == 0 && port) | (ASK(0x1E, &obj) == 0) | (ASK(0x1F, &fl) == 0 && !fl);
#undef ASK
}

__attribute__((used)) static void stub_unpack(struct params *p) {
    if (p->done) return;
    p->done = 1;
    stub_mark(p, 0);
    if (p->flags & 32) stub_hollow(p); /* L5: never returns */
    if (p->flags & 2) { /* L2: PEB.BeingDebugged or NtGlobalFlag heap-debug bits. S1 is written either way, so a trip dies after S1. */
        u32 peb; __asm__("movl %%fs:0x30, %0" : "=r"(peb));
        int bad = *(u8 *)(peb + 2) || (*(u32 *)(peb + 0x68) & 0x70);
        if (p->flags & 64) bad |= kernel_sees_debugger();
        stub_mark(p, 1);
        if (bad) { /* ExitProcess(0xdeb), not a fault: an exception inside a TLS callback is swallowed by some loaders (wine). Nonzero exit after S1 reads as anti-analysis-tripped. */
            if (!p->cf) resolve(p);
            if (p->resv) ((void (__attribute__((stdcall)) *)(u32))p->resv)(0xdeb);
            for (;;) __asm__ volatile("ud2"); /* ExitProcess unresolved: fault anyway */
        }
    }
    if (p->flags & 4) { stub_fix_iat(p); stub_mark(p, 2); }
    u8 *t = (u8 *)p->text_va; u32 key = p->key;
    if (p->flags & 8) { /* L4 outer layer: byte-add pass, undone first */
        u32 k2 = p->key2;
        for (u32 i = 0; i < p->text_len; i++) { t[i] -= (u8)k2; k2 = (k2 >> 8) | (k2 << 24); }
    }
    for (u32 i = 0; i < p->text_len; i++) { t[i] ^= (u8)key; key = (key >> 8) | (key << 24); }
    stub_mark(p, 3);
}

__asm__(".global stub_end\nstub_end:\n");
