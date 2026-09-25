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
        fast_load=False,
    )

    try:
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

        return {
            "architecture": (
                "x64"
                if pe.FILE_HEADER.Machine == 0x8664
                else "x86"
                if pe.FILE_HEADER.Machine == 0x14C
                else hex(
                    pe.FILE_HEADER.Machine
                )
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