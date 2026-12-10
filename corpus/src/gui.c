/* benign: GUI subsystem, no window, writes its result to out.txt in the cwd */
#include <windows.h>
int WINAPI WinMain(HINSTANCE a, HINSTANCE b, LPSTR c, int d) {
    (void)a; (void)b; (void)c; (void)d;
    DWORD n;
    HANDLE h = CreateFileA("out.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 2;
    WriteFile(h, "gui ok\n", 7, &n, NULL); CloseHandle(h);
    return 0;
}
