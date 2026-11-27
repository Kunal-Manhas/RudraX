"""Optional native static evidence, loaded only in the restricted parser child."""

from collections import Counter
from importlib import import_module
from importlib.metadata import version
from itertools import islice
from math import isfinite
from pathlib import Path

from backend.app.services.executable_layout import ExecutableLayout, inspect_layout


COMPONENTS = {"capstone": ("capstone", "5.0.9"), "lief": ("lief", "1.0.0"), "yara": ("yara-python", "4.5.4")}
RULESET = "rudrax_v1"
DEMO_RULESET = "rudrax_demo_v1"
RULE_DIRECTORY = Path(__file__).resolve().with_name("signatures")
RULE_NAMES = {
    "Rudrax_Harmless_Validation_Marker", "Rudrax_PE_Process_API_Strings", "Rudrax_ELF_Process_Introspection_Strings",
    "Rudrax_Demo_Console_Marker",
}
ELF_APIS = {"ptrace": "process_introspection", "process_vm_writev": "process_manipulation",
            "mprotect": "memory_permissions", "dlopen": "dynamic_loading"}
BYTE_BUDGET = 4096
INSTRUCTION_BUDGET = 256


def _component(name: str):
    package, expected = COMPONENTS[name]
    if version(package) != expected:
        raise ImportError("Unreviewed parser version.")
    return import_module(name)


def _rules(yara):
    return yara.compile(filepaths={name: str(RULE_DIRECTORY / (name + ".yar")) for name in (RULESET, DEMO_RULESET)},
                        includes=False, error_on_warning=True)


def component_readiness(names: list[str]) -> dict:
    results = {}
    for name in names:
        try:
            module = _component(name)
            if name == "capstone":
                assert next(module.Cs(module.CS_ARCH_X86, module.CS_MODE_64).disasm_lite(b"\x90", 0))[2] == "nop"
            elif name == "yara":
                _rules(module)
            elif not callable(module.parse):
                raise ImportError("LIEF parser entry point unavailable.")
            results[name] = "available"
        except Exception:
            results[name] = "unavailable"
    return results


def _disassembly(capstone, data: bytes, layout: ExecutableLayout) -> dict:
    architectures = {
        "x86": (capstone.CS_ARCH_X86, capstone.CS_MODE_32),
        "x64": (capstone.CS_ARCH_X86, capstone.CS_MODE_64),
        "arm64": (capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN),
    }
    decoder = capstone.Cs(*architectures[layout.architecture])
    offset, length, start = layout.window(BYTE_BUDGET)
    mnemonics = Counter()
    decoded = 0
    for _, size, mnemonic, _ in decoder.disasm_lite(data[offset:offset + length], start, count=INSTRUCTION_BUDGET):
        mnemonics[mnemonic] += 1
        decoded += size
    return {"basis": "entry_window" if start == layout.entry else "first_executable_window",
            "bytes_sampled": length, "bytes_decoded": decoded, "instructions": sum(mnemonics.values()),
            "top_mnemonics": dict(mnemonics.most_common(16))}


def _label(value: str) -> str:
    return "".join(c for c in value[:120] if c.isprintable())


def _symbol_names(sequence) -> list[str]:
    return sorted({name for symbol in islice(sequence, 128) if (name := _label(symbol.name))})


def _structure(lief, path: str, layout: ExecutableLayout) -> dict:
    binary = lief.parse(path)
    expected = lief.PE.Binary if layout.format == "PE" else lief.ELF.Binary
    if not isinstance(binary, expected):
        raise ValueError("LIEF did not confirm the validated format.")
    if layout.format == "PE":
        # Existing pefile evidence supplies PE sections, imports, exports, and API categories.
        return {"source": "lief_and_existing_pefile", "symbols": _symbol_names(binary.symbols)}
    sections = []
    for section in islice(binary.sections, 96):
        entropy = section.entropy
        sections.append({"name": _label(section.name), "size": section.size,
                         "entropy": round(entropy, 4) if isfinite(entropy) and 0 <= entropy <= 8 else None})
    imports = _symbol_names(binary.imported_symbols)
    return {"source": "lief", "sections": sections, "imports": imports,
            "exports": _symbol_names(binary.exported_symbols), "symbols": _symbol_names(binary.symbols),
            "api_indicators": [{"name": name, "capability": ELF_APIS[name]} for name in imports if name in ELF_APIS]}


def _signatures(yara, data: bytes) -> dict:
    matches = [match for match in _rules(yara).match(data=data, timeout=1) if match.rule in RULE_NAMES]
    demo = {match.rule: match.meta["description"] for match in matches if match.namespace == DEMO_RULESET}
    return {"ruleset": RULESET, "demo_ruleset": DEMO_RULESET, "matches": sorted({match.rule for match in matches}),
            "demonstration": demo}


def inspect_executable(path: str, metadata: dict) -> dict:
    data = Path(path).read_bytes()
    layout = inspect_layout(data)
    result = {
        "schema_version": 1, "source": "lightweight_advanced_static", "execution": "passive",
        "format": layout.format, "architecture": layout.architecture, "bits": layout.bits, "entry_point": hex(layout.entry),
        "components": {}, "evidence": {},
        "limitations": ["bounded_file_windows", "available_symbols_only", "no_decompilation", "matches_require_review"],
    }
    for name in metadata["components"]:
        try:
            module = _component(name)
        except Exception:
            result["components"][name] = {"status": "unavailable"}
            continue
        try:
            if name == "capstone":
                value = _disassembly(module, data, layout)
            elif name == "lief":
                value = _structure(module, path, layout)
            else:
                value = _signatures(module, data)
        except Exception:
            result["components"][name] = {"status": "failed"}
            continue
        result["components"][name] = {"status": "completed", "version": COMPONENTS[name][1]}
        result["evidence"][name] = value
    result["status"] = "completed" if len(result["evidence"]) == len(metadata["components"]) else (
        "partial" if result["evidence"] else "unavailable"
    )
    return result
