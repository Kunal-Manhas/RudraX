/* SPDX-License-Identifier: MIT */
#include <windows.h>
#include <stdint.h>

__declspec(dllexport) uint32_t rudrax_add(uint32_t left, uint32_t right) {
    return left + right;
}

__declspec(dllexport) uint32_t rudrax_multiply(uint32_t left, uint32_t right) {
    return left * right;
}

BOOL WINAPI DllMain(HINSTANCE module, DWORD reason, LPVOID reserved) {
    (void) reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(module);
    }
    return TRUE;
}
