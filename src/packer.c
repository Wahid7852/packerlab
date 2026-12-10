/* packerlab L1 packer: XOR the .text of a 32-bit PE, add a stub section, hook entry and TLS callbacks.
 * Benign research tool. Usage: packer [-b] [-a] <in.exe> <out.exe> [hexkey32]   (-b: stub writes stage beacons to packerlab.bcn, -a: L2 anti-debug check)
 * Limits (documented, deliberate): x86 only, no ASLR (DYNAMICBASE cleared, preferred base must be free),
 * .text becomes writable instead of calling VirtualProtect. If the loader ever rebases the image, relocations hit the
 * encrypted .text and the stub's absolute VAs are not in the reloc table, so the output crashes (not detected here).
 * Prints a JSON info line on stdout. */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
    uint32_t beacon = 0;
    while (argc > 1 && (!strcmp(argv[1], "-b") || !strcmp(argv[1], "-a"))) { beacon |= argv[1][1] == 'b' ? 1 : 2; argc--; argv++; } /* flags word: bit0 beacons, bit1 L2 anti-debug */
    if (argc < 3 || argc > 4) { fprintf(stderr, "usage: packer [-b] [-a] in.exe out.exe [hexkey32]\n"); return 2; }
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
    buf = calloc(1, flen + 0x10000); if (!buf) die("oom");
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

    /* TLS directory (mingw always has one) */
    uint32_t tls_rva = r32(opt + 96 + 9 * 8), ncb = 0, cbs[32]; size_t tls_off = 0;
    if (tls_rva) {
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

    uint32_t pk_rva = end_rva;
    uint32_t tls_arr_off = (STUB_END + 3u) & ~3u;
    uint32_t content = tls_rva ? tls_arr_off + (ncb + 2) * 4 : STUB_END;
    uint32_t pk_raw = align_up((uint32_t)len, filealign), pk_rawsize = align_up(content, filealign);
    size_t newlen = (size_t)pk_raw + pk_rawsize;
    if (newlen > flen + 0x10000 || newlen > MAXFILE) die("output too large");
    memset(buf + len, 0, newlen - len); len = newlen;

    /* byte i is xored with key byte (i mod 4); the stub does xor dl, then ror edx,8 which yields the same sequence */
    for (uint32_t i = 0; i < enc; i++) buf[t->raw + i] ^= (uint8_t)(key >> (8 * (i & 3)));

    memcpy(buf + pk_raw, STUB_BLOB, STUB_END);
    w32(pk_raw + 4, base + t->rva); w32(pk_raw + 8, enc); w32(pk_raw + 12, key); w32(pk_raw + 16, base + entry); w32(pk_raw + 20, beacon);
    if (tls_rva) {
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
    printf("{\"key\":\"%08x\",\"text_rva\":%u,\"text_len\":%u,\"oep_rva\":%u,\"stub_entry_rva\":%u,\"stub_tls_cb_rva\":%u,"
           "\"pk_rva\":%u,\"tls_hooked\":%s,\"tls_callbacks\":%u,\"beacon\":%s,\"antidebug\":%s}\n",
           key, t->rva, enc, entry, pk_rva + STUB_ENTRY, pk_rva + STUB_TLS_CB, pk_rva, tls_rva ? "true" : "false", ncb, beacon & 1 ? "true" : "false", beacon & 2 ? "true" : "false");
    return 0;
}
