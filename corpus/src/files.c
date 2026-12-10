/* benign: many kernel32 imports, writes and reads back a temp file */
#include <windows.h>
#include <stdio.h>
int main(void) {
    char dir[MAX_PATH], path[MAX_PATH], back[32] = {0};
    DWORD n = 0;
    GetTempPathA(sizeof dir, dir);
    lstrcpyA(path, dir); lstrcatA(path, "packerlab_files.tmp");
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 2;
    WriteFile(h, "packerlab-files", 15, &n, NULL); CloseHandle(h);
    h = CreateFileA(path, GENERIC_READ, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 3;
    ReadFile(h, back, 15, &n, NULL); CloseHandle(h); DeleteFileA(path);
    printf("files %lu %s\n", (unsigned long)n, back);
    return 0;
}
