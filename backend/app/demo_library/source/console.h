/* SPDX-License-Identifier: MIT */
#include <windows.h>

static void print_line(const char *message, DWORD length) {
    DWORD written = 0;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), message, length, &written, NULL);
}
