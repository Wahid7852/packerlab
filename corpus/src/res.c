/* benign: reads its own RCDATA resource, so the PE has a resource directory */
#include <windows.h>
#include <stdio.h>
int main(void) {
    HRSRC r = FindResourceA(NULL, MAKEINTRESOURCEA(1), RT_RCDATA);
    if (!r) return 2;
    DWORD n = SizeofResource(NULL, r);
    const char *p = LockResource(LoadResource(NULL, r));
    printf("res %lu %.*s\n", (unsigned long)n, (int)n, p);
    return 0;
}
