/* SPDX-License-Identifier: MIT */
#include <stdio.h>
#include <stdint.h>
#include <inttypes.h>

uint32_t rudrax_double(uint32_t value) {
    return value + value;
}

int main(int argc, char **argv) {
    (void) argv;
    printf("Harmless RudraX console fixture, arithmetic result: %" PRIu32 "\n",
           rudrax_double((uint32_t) argc));
    return 0;
}
