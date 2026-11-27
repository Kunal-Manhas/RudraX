/* SPDX-License-Identifier: MIT */
#include "console.h"

void mainCRTStartup(void) {
    const char greeting[] = "Hello from the harmless RudraX console fixture.\n";
    print_line(greeting, sizeof greeting - 1);
    ExitProcess(0);
}
