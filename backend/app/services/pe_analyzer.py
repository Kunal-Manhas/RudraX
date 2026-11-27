from __future__ import annotations

from pathlib import Path

import pefile

from backend.app.services.import_classifier import classify_imports


def analyze_pe(path: str) -> dict:
    sample_path = Path(path)

    if not sample_path.exists():
        raise FileNotFoundError(
            f"Sample file does not exist: {sample_path}"
        )

    if not sample_path.is_file():
        raise ValueError(
            f"Sample path is not a regular file: {sample_path}"
        )

    pe = pefile.PE(
        str(sample_path),
        fast_load=True,
    )

    try:
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
        ])
        sections = []

        for section in pe.sections:
            name = section.Name.rstrip(
                b"\x00"
            ).decode(
                "ascii",
                errors="replace",
            )

            characteristics = section.Characteristics

            sections.append(
                {
                    "name": name,
                    "virtual_address": hex(
                        section.VirtualAddress
                    ),
                    "virtual_size": section.Misc_VirtualSize,
                    "raw_size": section.SizeOfRawData,
                    "entropy": round(
                        section.get_entropy(),
                        4,
                    ),
                    "executable": bool(
                        characteristics & 0x20000000
                    ),
                    "writable": bool(
                        characteristics & 0x80000000
                    ),
                    "readable": bool(
                        characteristics & 0x40000000
                    ),
                }
            )

        imports = {}

        if hasattr(
            pe,
            "DIRECTORY_ENTRY_IMPORT",
        ):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:

                dll_name = entry.dll.decode(
                    "ascii",
                    errors="replace",
                )

                functions = []

                for imported in entry.imports:

                    if imported.name:
                        function_name = (
                            imported.name.decode(
                                "ascii",
                                errors="replace",
                            )
                        )
                    else:
                        function_name = (
                            f"ordinal:{imported.ordinal}"
                        )

                    functions.append(
                        function_name
                    )

                imports[dll_name] = functions

        # -------------------------------------------------
        # Classify imported APIs by capability.
        #
        # This is static analysis only. No imported API
        # is executed.
        # -------------------------------------------------

        import_classification = classify_imports(
            imports
        )

        exports = [
            {"name": symbol.name.decode("ascii", "replace") if symbol.name else None,
             "ordinal": symbol.ordinal}
            for symbol in getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", [])[:4096]
        ]
        directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        index = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
        security = directories[index] if len(directories) > index else None
        signature = None
        if security and security.VirtualAddress and security.Size:
            offset, size = security.VirtualAddress, security.Size
            signature = {
                "offset": offset, "size": size,
                "within_file": offset + size <= sample_path.stat().st_size,
                "verified": False,
            }
        return {
            "image_kind": "DLL" if pe.is_dll() else "EXE",
            "exports": exports,
            "certificate_table": signature,
            "packing_indicators": [
                {"section": section["name"], "reason": "high_entropy_executable_section"}
                for section in sections
                if section["executable"] and section["raw_size"] >= 512 and section["entropy"] >= 7.2
            ],
            "architecture": (
                "x64"
                if pe.FILE_HEADER.Machine == 0x8664
                else "x86"
                if pe.FILE_HEADER.Machine == 0x14C
                else {0xAA64: "arm64", 0x1C4: "arm"}.get(pe.FILE_HEADER.Machine, hex(pe.FILE_HEADER.Machine))
            ),

            "entry_point": hex(
                pe.OPTIONAL_HEADER.AddressOfEntryPoint
            ),

            "image_base": hex(
                pe.OPTIONAL_HEADER.ImageBase
            ),

            "subsystem": pe.OPTIONAL_HEADER.Subsystem,

            "timestamp": pe.FILE_HEADER.TimeDateStamp,

            "sections": sections,

            "imports": imports,

            "import_classification": (
                import_classification
            ),
        }

    finally:
        pe.close()
