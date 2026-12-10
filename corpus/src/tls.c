/* benign: thread-local storage plus a TLS callback, so the PE has a TLS directory */
#include <windows.h>
#include <stdio.h>
static __thread int tl_counter = 41;
static int callbacks_seen;
static void NTAPI cb(PVOID h, DWORD reason, PVOID r) { (void)h; (void)r; if (reason == DLL_PROCESS_ATTACH) callbacks_seen++; }
__attribute__((section(".CRT$XLB"), used)) PIMAGE_TLS_CALLBACK tls_cb = cb;
int main(void) { tl_counter++; printf("tls %d cb %d\n", tl_counter, callbacks_seen); return 0; }
