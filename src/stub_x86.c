/* packerlab stub, x86, freestanding and position independent. benign research code.
 * Layout of the flat blob: params (48 bytes), stub_tls_cb, stub_entry, C helpers, stub_end.
 * No imports: with the beacon flag set it finds kernelbase/kernel32 by walking the PEB and appends
 * 8-byte {stage, tsc_lo} records to packerlab.bcn in the cwd. Stages: 0 entered, 1 anti-debug checked (L2 only),
 * 2 imports resolved (L3 only), 3 decrypted (both layers done), 4 tail jump.
 * Forwarded exports are not followed (kernelbase exports are real functions; kernel32 is the fallback).
 * L3 (flags bit 2): the packer deletes KERNEL32.dll's import descriptor and stores a {hash, IAT-slot VA} table
 * at iat_va instead (format: u32 count, then count pairs). This stub resolves kernel32 once by hash and, for
 * each table entry, writes the resolved address straight into the old IAT slot, which the compiled code still
 * calls through.
 * Known limit: params.done is set before decrypting, so a thread attaching mid-decrypt would run encrypted code.
 * Setting it after would double-decrypt, a lock is the real fix. Process attach is single threaded. */
typedef unsigned char u8; typedef unsigned short u16; typedef unsigned int u32;
struct params { u32 done, text_va, text_len, key, oep_va, flags, cf, wf, ch, resv, iat_va, key2; }; /* resv holds ExitProcess */

__asm__(
    ".intel_syntax noprefix\n"
    ".text\n"
    ".global stub_params\n"
    "stub_params:\n"
    "  .fill 12,4,0\n"
    ".global stub_tls_cb\n"
    "stub_tls_cb:\n"                       /* stdcall (hinst, reason, reserved) */
    "  pushad\n"
    "  call 1f\n"
    "1: pop ebx\n"
    "  sub ebx, offset 1b - offset stub_params\n"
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
    "  sub ebx, offset 2b - offset stub_params\n"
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
    "  sub eax, offset 3b - offset stub_params\n"
    "  jmp dword ptr [eax+16]\n"          /* tail jump to the original entry point */
    ".att_syntax prefix\n");

#define H_KERNELBASE 0xa721952bu
#define H_KERNEL32   0x7040ee75u
#define H_CREATEFILEA 0xeb96c5fau
#define H_WRITEFILE   0x663cecb0u
#define H_CLOSEHANDLE 0x3870ca07u
#define H_EXITPROCESS 0xb769339eu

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

static u32 find_export(u32 base, u32 want) {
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
        return (rva >= ed && rva < ed + edsz) ? 0 : base + rva; /* forwarded: unsupported */
    }
    return 0;
}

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

__attribute__((used)) static void stub_unpack(struct params *p) {
    if (p->done) return;
    p->done = 1;
    stub_mark(p, 0);
    if (p->flags & 2) { /* L2: PEB.BeingDebugged or NtGlobalFlag heap-debug bits. S1 is written either way, so a trip dies after S1. */
        u32 peb; __asm__("movl %%fs:0x30, %0" : "=r"(peb));
        int bad = *(u8 *)(peb + 2) || (*(u32 *)(peb + 0x68) & 0x70);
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
