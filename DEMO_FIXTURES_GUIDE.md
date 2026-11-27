# RudraX academic demonstration guide

Open **New analysis → Harmless demo fixtures**. Expand a group, select a sample, upload it, and start static analysis. **Download** saves the same approved bytes. Neither workflow requires a compiler. The catalog contains teaching files and fictional incident notes. The analysis pipeline reads sample bytes without launching them or visiting extracted destinations.

## Inventory and observed results

These results came from the isolated Linux pipeline with advanced parsing enabled. Static scores use the existing weights. Behavioral risk is N/A for every fixture without verified runtime evidence.

| Fixture | Format and bytes | Observed findings | Static score |
| --- | --- | --- | --- |
| `hello-world.exe` | PE EXE, 6,690 | x64, entry RVA `0x1000`, five sections, three console and exit imports, 72 LIEF symbols, 200 Capstone instructions | 0 |
| `encoded-config.exe` | PE EXE, 6,758 | One printable Base64 candidate containing the theme and mode label, peak PE section entropy 2.0307 bits per byte, 235 instructions | 0 |
| `system-utility.exe` | PE EXE, 6,933 | x64, `GetSystemInfo` among four Windows imports, five sections, 75 LIEF symbols, 143 instructions | 0 |
| `math-library.dll` | PE DLL, 6,932 | DLL flag, exports `rudrax_add` and `rudrax_multiply`, import `DisableThreadLibraryCalls`, six sections, 70 LIEF symbols, 231 instructions | 0 |
| `linux-utility.elf` | ELF, 15,920 | x64, entry `0x1070`, 30 sections, 37 LIEF symbols, `printf` import, `rudrax_double` export, 65 instructions | 20 (low) |
| `signature-test.exe` | PE EXE, 6,744 | Five sections, 235 instructions, and one match for `Rudrax_Demo_Console_Marker` from `rudrax_demo_v1` | 0 |
| `network-indicators.txt` | Text, 212 | Three documentation IPs, three example domains, and two example URLs, all extracted from strings | 54 (medium) |
| `incident-alpha.txt` | Text, 258 | Two IPs, two domains, and one URL. Alpha-only indicators include `198.51.100.61` and `alpha.example.test`. | 36 (low) |
| `incident-beta.txt` | Text, 253 | Two IPs, two domains, and one URL. Beta-only indicators include `203.0.113.62` and `beta.example.test`. | 36 (low) |
| `workstation-notes.txt` | Text, 84 | One IP, one domain, and one URL. Original fixture with optional prepared synthetic activity. | 22 (low) |
| `gateway-notes.txt` | Text, 93 | Two IPs, one domain, and one URL. Original fixture with optional prepared synthetic activity. | 30 (low) |

Alpha and Beta share exactly three typed indicators. They both contain `192.0.2.61`, `relay.example.test`, and `https://relay.example.test/check-in`. Compare the related sample view with the individual IOC lists to show the shared and unique values. The incident scenarios are fictional. The IOC extraction and matching are reproducible.

The static scores show a limitation worth demonstrating. Reserved indicators raise the text-fixture score, and the lexical extractor counts seven ELF section names, including `gnu.hash` and `rela.plt`, as domain-like strings. Inspect those strings in LIEF's section table before drawing a network conclusion. The Base64 candidate, entropy, ordinary APIs, and classroom YARA match each describe a property of the file. None alone establishes malicious behavior.

## Exact files and rebuilding

The [approved manifest](backend/app/demo_library/manifest.json) records the SHA-256 and byte size of all nine new downloads. The original 84-byte workstation notes have SHA-256 `c6bf289e3416587b6c8a8e3ccd2b99fa32dc0e7ed98f1d1bf836b1101ed483fa`. The original 93-byte gateway notes have SHA-256 `2fafcb0dd6118e4272f8008386b22c1a6ef8e430af96a215c6b2b833a312f961`. All 11 fit the 2 MiB demo cap. The six executables reproduced byte for byte from a second source directory. The files and original demonstration rule are MIT-licensed. [Fixture source](backend/app/demo_library/source/) · [Build script](backend/app/demo_library/build.py) · [YARA rule](backend/app/services/signatures/rudrax_demo_v1.yar)

Run from the repository root with the exact toolchain on PATH. Use an empty output directory.

```text
python backend/app/demo_library/build.py windows <output-directory>
python backend/app/demo_library/build.py linux <output-directory>
```

- Windows used WinLibs x86-64 UCRT POSIX SEH GCC 15.2.0 (Brecht Sanders r1), GNU ld 2.45, and its bundled MinGW-w64 Windows headers and import library. The recipe fixes the PE timestamp and DLL image base.
- Linux used Debian x86-64 GCC 14.2.0-19, GNU ld 2.44, and glibc development files 2.41-12+deb13u5. The recipe disables the linker build ID and exposes the arithmetic symbol for the exercise.
- Check each output with `Get-FileHash -Algorithm SHA256 <file>` or `sha256sum <file>` and compare the byte sizes and hashes to the manifest. The three new text assets use UTF-8 and LF line endings. Source review confirmed simple output, arithmetic, one processor-count query, and ordinary DLL initialization. Verification used compilation, hash comparison, and static inspection.
- The advanced results were produced by Capstone 5.0.9, LIEF 1.0.0, YARA 4.5.4 and pefile 2024.8.26. Set up the isolated Linux provider using the [Phase 6B configuration](PHASE6B_IMPLEMENTATION_SUMMARY.md). Hosted advanced parsing remains behind its release gate.

## Five-minute demonstration

1. Reopen a completed `hello-world.exe` investigation. Show the SHA-256, x64 PE header, imports, and Capstone entry-window summary in Static analysis.
2. Open `math-library.dll` and explain the difference between imported APIs and its two arithmetic exports. Open `signature-test.exe` and show the exact demonstration rule in the YARA section.
3. Show the Linux utility's ELF entry and `rudrax_double` export. Then open Alpha's relationship results and compare the three shared values against Beta's unique values.
4. Under Reports, generate an evidence report. Show the sample, static findings, IOC counts and relationships, N/A behavior risk, and limitations. Download printable HTML and use the browser's **Print → Save as PDF**.

Precompute the investigations in the same browser workspace if the talk has a strict time limit. A free backend can cold-start and processes analysis requests serially.

## Ten-minute demonstration

1. Select and upload `hello-world.exe` from the catalog. While it analyzes, compare the catalog's file size and hash with a prepared download.
2. Show the genuine Windows instruction summary, then use `encoded-config.exe` to explain the difference between printable encoding and packing. Show `GetSystemInfo` in `system-utility.exe` as an example of an ordinary capability.
3. Walk through the DLL exports, the ELF structure, and the versioned YARA match. Explain that the instruction window is bounded and the same pipeline preserves a usable baseline result if the optional parser fails.
4. Use `network-indicators.txt` for IOC categories, then open Alpha and Beta and explain why a shared typed value can guide investigation without proving common attribution.
5. If Gemini is enabled in an authorized environment, approve sharing typed evidence and generate one assisted report. Check the references against the underlying findings. Otherwise use the deterministic report. Save JSON, printable HTML, and PDF.

Expected report sections include the executive summary, sample and hashes, static analysis, dynamic evidence limitations, IOCs and exact matches, threat-intelligence status, risk assessment, mitigation, and analysis limitations. Gemini can prioritize existing facts within the same template. The new fixtures verified successful Gemini-format responses and provider fallback with mocks. The five-request UTC daily cap remains. The live Phase 5 verification is documented separately. [Hosted Phase 5 results](FINAL_PROJECT_SUMMARY.md)

## Backup and troubleshooting

- If the demo backend is waking, retry workspace access once it is ready. Never send the workspace credential to a different origin.
- If a fixture download is unavailable, use the catalog's remaining options or a previously verified local copy whose SHA-256 matches the manifest. Keep arbitrary binaries out of the hosted demo.
- If advanced evidence is unavailable, show the baseline hash, PE metadata, strings and IOC results. Use the verified isolated Linux environment or a saved export to present optional evidence. A timeout can occur on constrained hosts.
- If external APIs are unavailable, use **Generate evidence report** and export locally. An unavailable or unknown VirusTotal result conveys no safety conclusion. Lookups are explicit and read-only.
- The optional local Ghidra worker is a separate parser and is outside the hosted demo. Dynamic Adapter submissions remain off. Only the original notes support the prepared synthetic behavior exercise, which shows N/A for behavioral risk.
