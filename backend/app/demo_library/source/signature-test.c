/* SPDX-License-Identifier: MIT */
#include "console.h"

static const char marker[] = "RUDRAX_DEMO_SIGNATURE_MARKER_2026";

void mainCRTStartup(void) {
    print_line(marker, sizeof marker - 1);
    ExitProcess(0);
}
