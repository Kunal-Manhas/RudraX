from __future__ import annotations

from typing import Any


IOC_SCORES = {
    "urls": 8,
    "ips": 8,
    "domains": 6,
    "file_paths": 2,
    "registry_keys": 5,
    "commands": 7,
    "emails": 2,
}


SUSPICIOUS_IMPORT_SCORES = {
    "VirtualAlloc": 8,
    "VirtualProtect": 8,
    "VirtualQuery": 5,
    "WriteProcessMemory": 10,
    "CreateRemoteThread": 10,
    "OpenProcess": 6,
    "LoadLibraryA": 4,
    "LoadLibraryW": 4,
    "GetProcAddress": 4,
    "WinExec": 6,
    "ShellExecuteA": 6,
    "ShellExecuteW": 6,
    "URLDownloadToFileA": 8,
    "URLDownloadToFileW": 8,
}


def _count_iocs(iocs: dict[str, Any]) -> dict[str, int]:
    return {
        category: len(values)
        if isinstance(values, list)
        else 0
        for category, values in iocs.items()
    }


def _extract_imports(pe: dict[str, Any] | None) -> list[str]:
    if not pe:
        return []

    imports = pe.get("imports", {})

    if not isinstance(imports, dict):
        return []

    result: list[str] = []

    for functions in imports.values():
        if isinstance(functions, list):
            result.extend(str(function) for function in functions)

    return result


def _detect_correlations(
    imports: list[str],
    ioc_counts: dict[str, int],
    entropy: Any,
    pe_present: bool,
) -> list[dict[str, Any]]:
    """
    Detect combinations of static indicators that are more useful
    when interpreted together.

    Correlations are contextual findings. They do not determine
    whether a sample is malicious.
    """

    correlations: list[dict[str, Any]] = []

    import_set = set(imports)

    # ---------------------------------------------------------
    # Dynamic API resolution
    # ---------------------------------------------------------

    dynamic_resolution = {
        "LoadLibraryA",
        "LoadLibraryW",
        "GetProcAddress",
    }

    matched_dynamic = sorted(
        import_set.intersection(dynamic_resolution)
    )

    if len(matched_dynamic) >= 2:
        correlations.append(
            {
                "type": "api_correlation",
                "name": "dynamic_api_resolution",
                "severity": "medium",
                "indicators": matched_dynamic,
                "description": (
                    "Multiple APIs associated with dynamic library "
                    "loading and function resolution are imported "
                    "together. This combination can support runtime "
                    "resolution of Windows functionality."
                ),
            }
        )

    # ---------------------------------------------------------
    # Memory manipulation
    # ---------------------------------------------------------

    memory_apis = {
        "VirtualAlloc",
        "VirtualProtect",
        "VirtualQuery",
        "WriteProcessMemory",
    }

    matched_memory = sorted(
        import_set.intersection(memory_apis)
    )

    if len(matched_memory) >= 2:
        correlations.append(
            {
                "type": "api_correlation",
                "name": "memory_manipulation",
                "severity": "medium",
                "indicators": matched_memory,
                "description": (
                    "Multiple Windows memory-management APIs are "
                    "present together. This combination can be "
                    "relevant when investigating runtime memory "
                    "modification or protection changes."
                ),
            }
        )

    # ---------------------------------------------------------
    # Process manipulation
    # ---------------------------------------------------------

    process_apis = {
        "OpenProcess",
        "WriteProcessMemory",
        "CreateRemoteThread",
    }

    matched_process = sorted(
        import_set.intersection(process_apis)
    )

    if len(matched_process) >= 2:
        correlations.append(
            {
                "type": "api_correlation",
                "name": "process_manipulation",
                "severity": "high",
                "indicators": matched_process,
                "description": (
                    "Multiple process-access and process-memory "
                    "APIs are imported together. This combination "
                    "can be relevant when investigating cross-process "
                    "memory activity."
                ),
            }
        )

    # ---------------------------------------------------------
    # Network-related indicators
    # ---------------------------------------------------------

    network_iocs = (
        ioc_counts.get("urls", 0)
        + ioc_counts.get("ips", 0)
        + ioc_counts.get("domains", 0)
    )

    download_apis = {
        "URLDownloadToFileA",
        "URLDownloadToFileW",
    }

    matched_download = sorted(
        import_set.intersection(download_apis)
    )

    if network_iocs > 0 and matched_download:
        correlations.append(
            {
                "type": "network_correlation",
                "name": "network_download_activity",
                "severity": "medium",
                "indicators": (
                    matched_download
                    + ["network_ioc"]
                ),
                "description": (
                    "Network indicators were detected together with "
                    "a Windows API commonly associated with downloading "
                    "content. These observations should be reviewed "
                    "together during analysis."
                ),
            }
        )

    # ---------------------------------------------------------
    # High entropy + PE
    # ---------------------------------------------------------

    if (
        pe_present
        and isinstance(entropy, (int, float))
        and entropy >= 7.0
    ):
        correlations.append(
            {
                "type": "file_characteristic",
                "name": "high_entropy_pe",
                "severity": "medium",
                "indicators": ["high_file_entropy"],
                "description": (
                    "The file has high overall entropy. In a PE "
                    "executable, this can be consistent with packed "
                    "or compressed content and may warrant further "
                    "inspection."
                ),
            }
        )

    return correlations


def calculate_risk(
    static_result: dict[str, Any],
) -> dict[str, Any]:

    score = 0

    findings: list[dict[str, Any]] = []

    iocs = static_result.get("iocs", {})

    if not isinstance(iocs, dict):
        iocs = {}

    ioc_counts = _count_iocs(iocs)

    # =========================================================
    # IOC SCORING
    # =========================================================

    for category, count in ioc_counts.items():

        if count <= 0:
            continue

        points_per_item = IOC_SCORES.get(category, 0)

        if points_per_item <= 0:
            continue

        points = min(
            count * points_per_item,
            20,
        )

        score += points

        findings.append(
            {
                "category": "ioc",
                "indicator": category,
                "count": count,
                "points": points,
                "description": (
                    f"{count} "
                    f"{category.replace('_', ' ')} "
                    "indicator(s) detected."
                ),
            }
        )

    # =========================================================
    # PE
    # =========================================================

    pe = static_result.get("pe")

    if isinstance(pe, dict):

        findings.append(
            {
                "category": "pe",
                "indicator": "pe_executable",
                "count": 1,
                "points": 0,
                "description": (
                    "Portable Executable structure detected."
                ),
            }
        )

    # =========================================================
    # IMPORT SCORING
    # =========================================================

    imports = _extract_imports(pe)

    for suspicious_import, points_per_item in (
        SUSPICIOUS_IMPORT_SCORES.items()
    ):

        if suspicious_import not in imports:
            continue

        score += points_per_item

        findings.append(
            {
                "category": "import",
                "indicator": suspicious_import,
                "count": 1,
                "points": points_per_item,
                "description": (
                    f"{suspicious_import} is imported by the "
                    "executable. This API can be associated with "
                    "potentially sensitive Windows operations."
                ),
            }
        )

    # =========================================================
    # ENTROPY
    # =========================================================

    entropy = static_result.get("entropy")

    if isinstance(entropy, (int, float)) and entropy >= 7.0:

        score += 10

        findings.append(
            {
                "category": "entropy",
                "indicator": "high_file_entropy",
                "count": 1,
                "points": 10,
                "description": (
                    f"Overall file entropy is high "
                    f"({entropy:.2f}). High entropy can occur "
                    "in packed or compressed files."
                ),
            }
        )

    # =========================================================
    # CORRELATION ENGINE
    # =========================================================

    correlations = _detect_correlations(
        imports=imports,
        ioc_counts=ioc_counts,
        entropy=entropy,
        pe_present=isinstance(pe, dict),
    )

    # =========================================================
    # FINAL SCORE
    # =========================================================

    score = min(score, 100)

    if score >= 70:
        severity = "high"

    elif score >= 40:
        severity = "medium"

    elif score >= 20:
        severity = "low"

    else:
        severity = "minimal"

    # =========================================================
    # RESULT
    # =========================================================

    return {
        "score": score,
        "severity": severity,
        "findings": findings,
        "correlations": correlations,
        "ioc_counts": ioc_counts,
        "imports_analyzed": len(imports),
        "assessment": (
            "This score summarizes observable static indicators. "
            "It is not, by itself, a determination that the file "
            "is malicious."
        ),
    }