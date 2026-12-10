/* force-included in the live corpus build. With PACKERLAB_HOLD set, the process sleeps at exit (after main ran from the unpacked OEP)
 * so a scanner like pe-sieve can look at a live process. Unset, it does nothing. */
#include <stdlib.h>
#include <windows.h>
static void hold_exit(void) { if (getenv("PACKERLAB_HOLD")) Sleep(INFINITE); }
__attribute__((constructor)) static void hold_init(void) { atexit(hold_exit); }
