/* SPDX-License-Identifier: MIT */
#include "console.h"

/* Inert text for "theme=crimson;mode=demo", used as a printable label. */
static const char configuration[] = "dGhlbWU9Y3JpbXNvbjttb2RlPWRlbW8=";

void mainCRTStartup(void) {
    print_line(configuration, sizeof configuration - 1);
    ExitProcess(0);
}
