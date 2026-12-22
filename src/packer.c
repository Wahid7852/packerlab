/* packerlab L1 packer: XOR the .text of a 32-bit PE, add a stub section, hook entry and TLS callbacks.
 * Benign research tool. Usage: packer [-b] [-a] [-k] [-i] [-m] [-s N] [-h] <in.exe> <out.exe> [hexkey32]
 *   -k: L2 again, but the stub also asks the kernel for a debugger (turns -a on)
 *   -b: stub writes stage beacons to packerlab.bcn   -a: L2 anti-debug check   -i: L3 API hashing (kernel32 only, see below)
 *   -m: L4 second decrypt layer (outer byte-add pass with a key derived from the key, undone before the XOR pass)
 *   -s N: L4 stolen OEP bytes: the first N bytes at the entry point (instruction boundary, no relative operands, the
 *         caller's job, see tools/steal.py) move into .pk followed by a jmp back to entry+N, and entry becomes
 *         jmp .pk + int3 pad. Needs no stub code: entry -> jmp .pk -> stolen bytes -> jmp entry+N.
 * -h: L5 process hollowing. The whole pristine input file is embedded encrypted in .pk; the outer file's own
 *     sections are never touched (left as a readable, unmodified copy of the original, a documented quirk, not
 *     a security property) and its entry just hijacks into stub_hollow. At runtime: CreateProcessA a suspended
 *     copy of the loader's own exe, NtUnmapViewOfSection(child, NULL) its image, VirtualAllocEx + WriteProcessMemory
 *     the decrypted payload at its own preferred base, set the suspended thread's EAX to the payload's entry VA
 *     (the classic trick: a fresh CREATE_SUSPENDED main thread is parked with EAX holding the about-to-run entry
 *     address), ResumeThread, then the loader process exits. Cannot combine with -a/-i/-m/-s: a different layer.
 * Limits (documented, deliberate): x86 only, no ASLR (DYNAMICBASE cleared, preferred base must be free),
 * .text becomes writable instead of calling VirtualProtect. If the loader ever rebases the image, relocations hit the
 * encrypted .text and the stub's absolute VAs are not in the reloc table, so the output crashes (not detected here).
 * -i (L3): only the KERNEL32.dll import descriptor is hidden. mingw's CRT imports come through api-ms-win-crt-*.dll
 * apiset forwarders, which the stub's PEB walk does not resolve (no apiset support, no forward-following), so those
 * stay as normal imports. Each kernel32 import's name is hashed and then scrubbed from the file (the name itself
 * is never stored); the descriptor is deleted from the import table outright (every normal process gets kernel32
 * mapped regardless of its import table, so this is safe), and the stub resolves each hash by walking the PEB at
 * S2 and patches the address straight into the old IAT slot, which the compiled code still calls through.
 * Refuses a kernel32 ordinal import (none in this corpus) rather than silently leaving it unresolved.
 * Prints a JSON info line on stdout. */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include "stub_blob.h"

#define MAXFILE (64u * 1024 * 1024)
#define SCN_WRITE 0x80000000u
#define SCN_PK 0xE0000060u /* code|init data|exec|read|write */

static uint8_t *buf; static size_t len;
static void die(const char *m) { fprintf(stderr, "packer: %s\n", m); exit(1); }
static uint16_t r16(size_t o) { if (o > len || len - o < 2) die("read past end"); return (uint16_t)(buf[o] | buf[o + 1] << 8); }
static uint32_t r32(size_t o) { if (o > len || len - o < 4) die("read past end"); return buf[o] | buf[o + 1] << 8 | (uint32_t)buf[o + 2] << 16 | (uint32_t)buf[o + 3] << 24; }
static void w16(size_t o, uint16_t v) { if (o > len || len - o < 2) die("write past end"); buf[o] = (uint8_t)v; buf[o + 1] = (uint8_t)(v >> 8); }
static void w32(size_t o, uint32_t v) { if (o > len || len - o < 4) die("write past end"); for (int i = 0; i < 4; i++) buf[o + i] = (uint8_t)(v >> (8 * i)); }
static uint32_t align_up(uint32_t v, uint32_t a) { if (!a || (a & (a - 1))) die("bad alignment"); if (v > UINT32_MAX - (a - 1)) die("align overflow"); return (v + a - 1) & ~(a - 1); }

struct sec { uint32_t rva, vsize, raw, rawsize; };
static struct sec secs[96]; static uint32_t nsec;

static int rva2off(uint32_t rva, size_t need, size_t *off) {
    for (uint32_t i = 0; i < nsec; i++) {
        uint32_t span = secs[i].rawsize;
        if (rva >= secs[i].rva && rva - secs[i].rva < span && span - (rva - secs[i].rva) >= need) {
            size_t o = (size_t)secs[i].raw + (rva - secs[i].rva);
            if (o > len || len - o < need) return 0;
            *off = o; return 1;
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    uint32_t beacon = 0, steal_n = 0;
    while (argc > 1 && (!strcmp(argv[1], "-b") || !strcmp(argv[1], "-a") || !strcmp(argv[1], "-k") || !strcmp(argv[1], "-i") || !strcmp(argv[1], "-m") || !strcmp(argv[1], "-s") || !strcmp(argv[1], "-h"))) {
        /* flags word: bit0 beacons, bit1 L2 anti-debug, bit2 L3 API hashing, bit3 L4 second layer, bit4 L4 stolen bytes, bit5 L5 hollowing, bit6 L2 asks the kernel */
        char c = argv[1][1];
        if (c == 's') {
            char *e; if (argc < 3) die("-s needs a byte count");
            unsigned long v = strtoul(argv[2], &e, 10);
            if (!*argv[2] || *e || v < 5 || v > 32) die("-s: byte count must be 5 to 32");
            steal_n = (uint32_t)v; argc--; argv++;
        }
        beacon |= c == 'b' ? 1 : c == 'a' ? 2 : c == 'k' ? 64 | 2 : c == 'i' ? 4 : c == 'm' ? 8 : c == 's' ? 16 : 32; argc--; argv++;
    }
    if (argc < 3 || argc > 4) { fprintf(stderr, "usage: packer [-b] [-a] [-k] [-i] [-m] [-s N] [-h] in.exe out.exe [hexkey32]\n"); return 2; }
    if ((beacon & 32) && (beacon & (2 | 4 | 8 | 16))) die("-h: L5 hollowing is its own layer, cannot combine with -a/-k/-i/-m/-s");
    uint32_t key;
    if (argc == 4) {
        char *end; errno = 0; unsigned long long k = strtoull(argv[3], &end, 16);
        if (errno || *argv[3] == 0 || *end || k > UINT32_MAX) die("key must be hex, at most 32 bits");
        key = (uint32_t)k;
    }
    else { FILE *u = fopen("/dev/urandom", "rb"); if (!u || fread(&key, 4, 1, u) != 1) die("urandom"); fclose(u); }
    if (!key) die("zero key");

    if (!strcmp(argv[1], argv[2])) die("input and output must differ");
    FILE *f = fopen(argv[1], "rb"); if (!f) die("open input");
    fseek(f, 0, SEEK_END); long sz = ftell(f); rewind(f);
    if (sz < 0x200 || (unsigned long)sz > MAXFILE) die("bad input size");
    size_t flen = (size_t)sz;
    size_t extra = 0x10000 + (beacon & 32 ? flen : 0); /* -h embeds a whole second copy of the input */
    buf = calloc(1, flen + extra); if (!buf) die("oom");
    if (fread(buf, 1, flen, f) != flen) die("read input");
    fclose(f);
    len = flen;

    if (r16(0) != 0x5A4D) die("no MZ");
    uint32_t pe = r32(0x3C);
    if (pe > len || len - pe < 0x18 + 0xE0 || r32(pe) != 0x4550) die("no PE signature");
    if (r16(pe + 4) != 0x14C) die("not x86");
    uint32_t n = r16(pe + 6), optsz = r16(pe + 20);
    size_t opt = pe + 24;
    if (optsz < 0xE0 || r16(opt) != 0x10B) die("not PE32");
    if (n == 0 || n > 90) die("bad section count");
    if (r32(opt + 92) < 16) die("fewer than 16 data directories");
    size_t tbl = opt + optsz;
    if (tbl > len || len - tbl < (size_t)(n + 1) * 40) die("section table overruns file");
    uint32_t base = r32(opt + 28), secalign = r32(opt + 32), filealign = r32(opt + 36);
    uint32_t entry = r32(opt + 16);
    uint32_t first_raw = UINT32_MAX, end_rva = 0; int ti = -1;
    nsec = n;
    for (uint32_t i = 0; i < n; i++) {
        size_t h = tbl + (size_t)i * 40;
        secs[i] = (struct sec){ r32(h + 12), r32(h + 8), r32(h + 20), r32(h + 16) };
        if (secs[i].raw && secs[i].raw < first_raw) first_raw = secs[i].raw;
        uint64_t raw_end = (uint64_t)secs[i].rva + (secs[i].vsize > secs[i].rawsize ? secs[i].vsize : secs[i].rawsize);
        if (raw_end > 0x7FFF0000u) die("section range out of bounds"); /* also stops uint32 wrap */
        uint32_t e = align_up((uint32_t)raw_end, secalign);
        if (e > end_rva) end_rva = e;
        if (!memcmp(buf + h, ".text\0\0\0", 8)) ti = (int)i;
    }
    if (ti < 0) die("no .text");
    if (first_raw < tbl + (size_t)(n + 1) * 40) die("no room for a new section header");
    struct sec *t = &secs[ti];
    uint32_t enc = t->vsize < t->rawsize ? t->vsize : t->rawsize;
    if (!enc || (size_t)t->raw + enc > len) die(".text range invalid");
    if (entry < t->rva || entry - t->rva >= enc) die("entry point not inside .text");

    /* TLS directory (mingw always has one). L5 skips the redirect: the outer file's own TLS callback still runs
     * in the loader process pointing at the (untouched) original code, harmless noise, not scored. */
    uint32_t tls_rva = r32(opt + 96 + 9 * 8), ncb = 0, cbs[32]; size_t tls_off = 0;
    if (tls_rva && !(beacon & 32)) {
        if (!rva2off(tls_rva, 24, &tls_off)) die("bad TLS directory");
        uint32_t cb_va = r32(tls_off + 12);
        if (cb_va) {
            size_t co;
            if (cb_va < base || !rva2off(cb_va - base, 4, &co)) die("bad TLS callback array");
            for (;; ncb++) {
                if (ncb >= 31) die("too many TLS callbacks");
                if (co + (size_t)ncb * 4 + 4 > len) die("TLS callback array overruns file");
                uint32_t v = r32(co + (size_t)ncb * 4);
                if (!v) break;
                cbs[ncb] = v;
            }
        }
    }

    /* L3: pull KERNEL32.dll's imports out of the import table entirely. For each one, hash its name (the
     * name itself is never stored) and record where in the IAT the resolved address must land, then delete
     * the descriptor (every normal process gets kernel32 mapped regardless of its import table) and scrub
     * the now-orphaned name strings and thunk arrays so no plaintext API name survives in the file. */
    uint32_t ih_slot_va[32], ih_hash[32], ih_n = 0; /* ih_slot_va holds VAs (base + IAT slot), like the other *_va params */
    if (beacon & 4) {
        uint32_t dir_rva = r32(opt + 96 + 1 * 8), dir_sz = r32(opt + 96 + 1 * 8 + 4);
        if (!dir_rva || dir_sz < 40) die("-i: no import directory");
        uint32_t cnt = 0, ki = UINT32_MAX;
        for (; cnt < dir_sz / 20 && cnt < 64; cnt++) {
            size_t doff;
            if (!rva2off(dir_rva + cnt * 20, 20, &doff)) die("-i: bad import descriptor");
            if (!memcmp(buf + doff, (uint8_t[20]){0}, 20)) break; /* terminator */
            size_t noff;
            uint32_t name_rva = r32(doff + 12);
            if (!name_rva || !rva2off(name_rva, 12, &noff)) die("-i: bad import name");
            if (!strncasecmp((char *)buf + noff, "KERNEL32.DLL", 13)) ki = cnt;
        }
        if (ki == UINT32_MAX) die("-i: no KERNEL32.dll import descriptor");
        size_t koff; if (!rva2off(dir_rva + ki * 20, 20, &koff)) die("-i: bad import descriptor");
        uint32_t oft = r32(koff), name_rva = r32(koff + 12), ft = r32(koff + 16);
        if (!oft || !ft) die("-i: kernel32 import has no lookup table");
        size_t oft_off, ft_off, noff;
        if (!rva2off(oft, 4, &oft_off) || !rva2off(ft, 4, &ft_off) || !rva2off(name_rva, 13, &noff)) die("-i: bad kernel32 thunk array");
        for (;; ih_n++) {
            if (ih_n >= 32) die("-i: too many kernel32 imports");
            uint32_t v = r32(ft_off + (size_t)ih_n * 4);
            if (!v) break;
            if (v & 0x80000000u) die("-i: ordinal import to kernel32 unsupported");
            size_t ioff; if (!rva2off(v, 3, &ioff)) die("-i: bad IMPORT_BY_NAME");
            size_t nlen = 0; while (nlen < 128 && ioff + 2 + nlen < len && buf[ioff + 2 + nlen]) nlen++;
            if (nlen >= 128) die("-i: import name too long");
            uint32_t hh = 5381; for (size_t j = 0; j < nlen; j++) hh = hh * 33 + buf[ioff + 2 + j];
            ih_hash[ih_n] = hh; ih_slot_va[ih_n] = base + ft + ih_n * 4;
            memset(buf + ioff, 0, 2 + nlen); /* scrub the plaintext name; the hash above is all that survives */
        }
        memset(buf + oft_off, 0, (ih_n + 1) * 4); memset(buf + ft_off, 0, (ih_n + 1) * 4); memset(buf + noff, 0, 13);
        for (uint32_t s = ki; s + 1 < cnt; s++) { /* delete descriptor ki by shifting the rest down one slot */
            size_t src, dst;
            if (!rva2off(dir_rva + (s + 1) * 20, 20, &src) || !rva2off(dir_rva + s * 20, 20, &dst)) die("-i: bad import descriptor");
            memmove(buf + dst, buf + src, 20);
        }
        size_t last; if (!rva2off(dir_rva + (cnt - 1) * 20, 20, &last)) die("-i: bad import descriptor");
        memset(buf + last, 0, 20);
        for (uint32_t s = 0; s < nsec; s++) /* the stub patches resolved addresses into the old IAT slots */
            if (ft >= secs[s].rva && ft - secs[s].rva < secs[s].rawsize)
                w32(tbl + (size_t)s * 40 + 36, r32(tbl + (size_t)s * 40 + 36) | SCN_WRITE);
    }

    uint32_t pk_rva = end_rva;
    uint32_t tls_arr_off = (STUB_END + 3u) & ~3u;
    uint32_t ih_arr_off = tls_rva ? tls_arr_off + (ncb + 2) * 4 : tls_arr_off; /* already 4-aligned */
    uint32_t content = (beacon & 4) ? ih_arr_off + (1 + ih_n * 2) * 4 : ih_arr_off;
    uint32_t steal_off = (content + 3u) & ~3u;
    if (beacon & 16) content = steal_off + steal_n + 5;
    uint32_t payload_off = (content + 3u) & ~3u;
    if (beacon & 32) content = payload_off + (uint32_t)flen; /* whole pristine input, encrypted, for the hollowed child */
    uint32_t pk_raw = align_up((uint32_t)len, filealign), pk_rawsize = align_up(content, filealign);
    size_t newlen = (size_t)pk_raw + pk_rawsize;
    if (newlen > flen + extra || newlen > MAXFILE) die("output too large");
    memset(buf + len, 0, newlen - len); len = newlen;

    /* L5: copy the pristine input (still untouched at buf[0..flen), since -h excludes every other mutating flag)
     * into .pk and encrypt the copy. The outer file's own buf[0..flen) is left exactly as read. */
    if (beacon & 32) { memcpy(buf + pk_raw + payload_off, buf, flen); for (uint32_t i = 0; i < flen; i++) buf[pk_raw + payload_off + i] ^= (uint8_t)(key >> (8 * (i & 3))); }

    /* L4 stolen bytes: runs before encryption so the patched entry is encrypted with the rest of .text */
    uint8_t stolen[32] = {0};
    if (beacon & 16) {
        uint32_t eo = entry - t->rva;
        if (eo > enc || enc - eo < steal_n) die("-s: stolen range leaves .text");
        for (uint32_t c = 0; c < ncb; c++) if (cbs[c] >= base + entry && cbs[c] - base - entry < steal_n) die("-s: a TLS callback starts inside the stolen range");
        memcpy(stolen, buf + t->raw + eo, steal_n);
        memcpy(buf + pk_raw + steal_off, stolen, steal_n);
        buf[pk_raw + steal_off + steal_n] = 0xE9; w32(pk_raw + steal_off + steal_n + 1, (entry + steal_n) - (pk_rva + steal_off + steal_n + 5));
        buf[t->raw + eo] = 0xE9; w32(t->raw + eo + 1, (pk_rva + steal_off) - (entry + 5));
        memset(buf + t->raw + eo + 5, 0xCC, steal_n - 5);
    }

    /* byte i is xored with key byte (i mod 4); the stub does xor dl, then ror edx,8 which yields the same sequence.
     * L5 leaves the outer .text alone: its code never runs, only the embedded copy above does. */
    if (!(beacon & 32)) for (uint32_t i = 0; i < enc; i++) buf[t->raw + i] ^= (uint8_t)(key >> (8 * (i & 3)));

    uint32_t key2 = ((key >> 13) | (key << 19)) ^ 0x6d2b79f5u;
    if (beacon & 8) for (uint32_t i = 0; i < enc; i++) buf[t->raw + i] = (uint8_t)(buf[t->raw + i] + (uint8_t)(key2 >> (8 * (i & 3))));

    memcpy(buf + pk_raw, STUB_BLOB, STUB_END);
    w32(pk_raw + 44, key2);
    w32(pk_raw + 4, base + t->rva); w32(pk_raw + 8, enc); w32(pk_raw + 12, key); w32(pk_raw + 16, base + entry); w32(pk_raw + 20, beacon);
    if (beacon & 4) {
        w32(pk_raw + 40, base + pk_rva + ih_arr_off);
        w32(pk_raw + ih_arr_off, ih_n);
        for (uint32_t i = 0; i < ih_n; i++) { w32(pk_raw + ih_arr_off + 4 + i * 8, ih_hash[i]); w32(pk_raw + ih_arr_off + 4 + i * 8 + 4, ih_slot_va[i]); }
    }
    if (beacon & 32) { w32(pk_raw + 48, base + pk_rva + payload_off); w32(pk_raw + 52, (uint32_t)flen); }
    if (tls_rva && !(beacon & 32)) {
        uint32_t a = pk_raw + tls_arr_off;
        w32(a, base + pk_rva + STUB_TLS_CB);
        for (uint32_t i = 0; i < ncb; i++) w32(a + 4 + i * 4, cbs[i]);
        w32(a + 4 + ncb * 4, 0);
        w32(tls_off + 12, base + pk_rva + tls_arr_off);
    }

    size_t h = tbl + (size_t)n * 40;
    memset(buf + h, 0, 40); memcpy(buf + h, ".pk", 3);
    w32(h + 8, content); w32(h + 12, pk_rva); w32(h + 16, pk_rawsize); w32(h + 20, pk_raw); w32(h + 36, SCN_PK);
    w32(tbl + (size_t)ti * 40 + 36, r32(tbl + (size_t)ti * 40 + 36) | SCN_WRITE);
    w16(pe + 6, (uint16_t)(n + 1));
    w32(opt + 16, pk_rva + STUB_ENTRY);
    w32(opt + 56, align_up(pk_rva + content, secalign));
    w32(opt + 64, 0);                                   /* checksum */
    w16(opt + 70, (uint16_t)(r16(opt + 70) & ~0x60u));  /* DllCharacteristics: clear DYNAMICBASE, HIGH_ENTROPY_VA */
    w32(opt + 96 + 4 * 8, 0); w32(opt + 96 + 4 * 8 + 4, 0);   /* security dir */
    w32(opt + 96 + 11 * 8, 0); w32(opt + 96 + 11 * 8 + 4, 0); /* bound imports */

    char tmp[4096];
    if (snprintf(tmp, sizeof tmp, "%s.tmp", argv[2]) >= (int)sizeof tmp) die("output path too long");
    FILE *o = fopen(tmp, "wb"); if (!o) die("open output");
    if (fwrite(buf, 1, len, o) != len || fclose(o)) { remove(tmp); die("write output"); }
    if (rename(tmp, argv[2])) { remove(tmp); die("rename output"); }
    char shex[65] = ""; for (uint32_t i = 0; i < steal_n; i++) sprintf(shex + 2 * i, "%02x", stolen[i]);
    printf("{\"key\":\"%08x\",\"text_rva\":%u,\"text_len\":%u,\"oep_rva\":%u,\"stub_entry_rva\":%u,\"stub_tls_cb_rva\":%u,"
           "\"pk_rva\":%u,\"tls_hooked\":%s,\"tls_callbacks\":%u,\"beacon\":%s,\"antidebug\":%s,\"apihash\":%s,"
           "\"multilayer\":%s,\"key2\":\"%08x\",\"stolen_n\":%u,\"stolen_hex\":\"%s\",\"hollow\":%s,\"payload_len\":%u}\n",
           key, t->rva, enc, entry, pk_rva + STUB_ENTRY, pk_rva + STUB_TLS_CB, pk_rva, (tls_rva && !(beacon & 32)) ? "true" : "false", ncb,
           beacon & 1 ? "true" : "false", beacon & 2 ? "true" : "false", beacon & 4 ? "true" : "false",
           beacon & 8 ? "true" : "false", beacon & 8 ? key2 : 0u, steal_n, shex,
           beacon & 32 ? "true" : "false", beacon & 32 ? (uint32_t)flen : 0u);
    return 0;
}
