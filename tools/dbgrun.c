/* test helper: run argv[1] as a debuggee and exit with its exit code, so a sample sees BeingDebugged. Benign. */
#include <windows.h>
int main(int argc, char **argv) {
    STARTUPINFOA si = {sizeof si}; PROCESS_INFORMATION pi; DEBUG_EVENT e;
    if (argc < 2 || !CreateProcessA(argv[1], 0, 0, 0, 0, DEBUG_ONLY_THIS_PROCESS, 0, 0, &si, &pi)) return 99;
    for (;;) {
        WaitForDebugEvent(&e, INFINITE);
        if (e.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) return (int)e.u.ExitProcess.dwExitCode;
        ContinueDebugEvent(e.dwProcessId, e.dwThreadId, e.dwDebugEventCode == EXCEPTION_DEBUG_EVENT ? DBG_EXCEPTION_NOT_HANDLED : DBG_CONTINUE);
    }
}
