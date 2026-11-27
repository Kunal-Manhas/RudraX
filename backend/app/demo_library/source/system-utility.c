/* SPDX-License-Identifier: MIT */
#include "console.h"

void mainCRTStartup(void) {
    SYSTEM_INFO info;
    GetSystemInfo(&info);
    const char message[] = "System information is available.\n";
    const char fallback[] = "Processor count is unavailable.\n";
    if (info.dwNumberOfProcessors) {
        print_line(message, sizeof message - 1);
    } else {
        print_line(fallback, sizeof fallback - 1);
    }
    ExitProcess(0);
}
