/* Inert fixture for static analysis. Verification compiles this without running it. */
static const volatile char marker[] = "RUDRAX_PHASE6B_HARMLESS_RULE_TEST";

#ifdef _WIN32
__declspec(dllexport)
#endif
int fixture_value(int value) {
    return value + marker[0];
}

int main(void) {
    return fixture_value(0) == 'R' ? 0 : 1;
}
