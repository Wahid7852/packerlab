/* benign: deterministic checksum loop, console */
#include <stdio.h>
#include <string.h>
static unsigned crc(const unsigned char *p, size_t n) {
    unsigned c = 0xFFFFFFFFu;
    while (n--) { c ^= *p++; for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320u & -(c & 1)); }
    return ~c;
}
int main(void) {
    unsigned char buf[256]; unsigned acc = 0;
    for (int i = 0; i < 4096; i++) { memset(buf, i & 0xFF, sizeof buf); acc ^= crc(buf, sizeof buf) + i; }
    printf("compute %08x\n", acc);
    return 0;
}
