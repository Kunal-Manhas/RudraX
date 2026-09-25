from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse


# ---------------------------------------------------------
# Patterns
# ---------------------------------------------------------

URL_PATTERN = re.compile(
    r"https?://[^\s\"'<>]+",
    re.IGNORECASE,
)

IP_PATTERN = re.compile(
    r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
)

DOMAIN_PATTERN = re.compile(
    r"\b"
    r"[a-zA-Z0-9]"
    r"(?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    r"(?:\."
    r"[a-zA-Z0-9]"
    r"(?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    r")+"
    r"\b"
)

WINDOWS_PATH_PATTERN = re.compile(
    r"\b[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n]+\\)*"
    r"[^\\/:*?\"<>|\r\n]*"
)

UNC_PATH_PATTERN = re.compile(
    r"\\\\[A-Za-z0-9._$ -]+\\[^\r\n\"<>|]+"
)

REGISTRY_PATTERN = re.compile(
    r"\b(?:HKLM|HKCU|HKCR|HKU|HKCC)\\[^\r\n\"<>|]+",
    re.IGNORECASE,
)

COMMAND_PATTERN = re.compile(
    r"\b(?:"
    r"cmd(?:\.exe)?|"
    r"powershell(?:\.exe)?|"
    r"pwsh(?:\.exe)?|"
    r"wscript(?:\.exe)?|"
    r"cscript(?:\.exe)?|"
    r"mshta(?:\.exe)?|"
    r"rundll32(?:\.exe)?|"
    r"regsvr32(?:\.exe)?|"
    r"certutil(?:\.exe)?"
    r")\b[^\r\n\"<>]*",
    re.IGNORECASE,
)

EMAIL_PATTERN = re.compile(
    r"\b[A-Za-z0-9._%+-]+@"
    r"[A-Za-z0-9.-]+\.[A-Za-z]{2,63}\b"
)


# ---------------------------------------------------------
# Values that are commonly file extensions rather than
# meaningful domain TLDs.
#
# IMPORTANT:
# "com" is NOT included because .com is a legitimate
# domain TLD.
# ---------------------------------------------------------

NON_DOMAIN_TLDS = {
    "exe",
    "dll",
    "sys",
    "scr",
    "bat",
    "cmd",
    "msi",
    "bin",
    "dat",
    "log",
    "tmp",
    "ini",
    "cfg",
    "json",
    "xml",
    "txt",
    "startup",
    "c",
    "cpp",
    "h",
    "hpp",
    "s",
    "asm",
    "o",
    "obj",
    "lib",
    "a",
}


# ---------------------------------------------------------
# Helpers
# ---------------------------------------------------------

def _clean(value: str) -> str:
    return value.strip().rstrip(".,;:)]}")


def _is_valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _is_valid_domain(domain: str) -> bool:
    domain = domain.lower().rstrip(".")

    if not domain:
        return False

    # IP addresses are handled separately.
    if _is_valid_ip(domain):
        return False

    parts = domain.split(".")

    # A domain must contain at least one dot.
    if len(parts) < 2:
        return False

    # Reject obvious file extensions.
    tld = parts[-1]

    if tld in NON_DOMAIN_TLDS:
        return False

    # Validate each domain label.
    for part in parts:
        if not part:
            return False

        if len(part) > 63:
            return False

        if part.startswith("-") or part.endswith("-"):
            return False

    # A domain TLD should be alphabetic.
    #
    # This prevents values such as:
    # gcc-15.2.0
    # 15.2.0
    # ctors.65535
    if not re.fullmatch(r"[a-zA-Z]{2,63}", tld):
        return False

    return True


# ---------------------------------------------------------
# URL extraction
# ---------------------------------------------------------

def _extract_urls(strings: list[str]) -> list[str]:
    results: set[str] = set()

    for value in strings:
        for match in URL_PATTERN.findall(value):
            url = _clean(match)

            try:
                parsed = urlparse(url)

                if (
                    parsed.scheme in {"http", "https"}
                    and parsed.hostname
                ):
                    results.add(url)

            except ValueError:
                continue

    return sorted(results)


# ---------------------------------------------------------
# IP extraction
# ---------------------------------------------------------

def _extract_ips(strings: list[str]) -> list[str]:
    results: set[str] = set()

    for value in strings:
        for match in IP_PATTERN.findall(value):

            if _is_valid_ip(match):
                results.add(match)

    return sorted(results)


# ---------------------------------------------------------
# Domain extraction
# ---------------------------------------------------------

def _extract_domains(strings: list[str]) -> list[str]:
    results: set[str] = set()

    for value in strings:

        # ---------------------------------------------
        # Domains contained inside URLs
        # ---------------------------------------------

        for url in URL_PATTERN.findall(value):
            url = _clean(url)

            try:
                parsed = urlparse(url)
                hostname = parsed.hostname

                if hostname and _is_valid_domain(hostname):
                    results.add(hostname.lower())

            except ValueError:
                continue

        # ---------------------------------------------
        # Standalone domains
        # ---------------------------------------------

        text = URL_PATTERN.sub(" ", value)

        text = EMAIL_PATTERN.sub(" ", text)

        for match in DOMAIN_PATTERN.findall(text):

            domain = match.lower().rstrip(".")

            if _is_valid_domain(domain):
                results.add(domain)

    return sorted(results)


# ---------------------------------------------------------
# Windows file paths
# ---------------------------------------------------------

def _extract_file_paths(strings: list[str]) -> list[str]:
    results: set[str] = set()

    for value in strings:

        for match in WINDOWS_PATH_PATTERN.findall(value):
            results.add(_clean(match))

        for match in UNC_PATH_PATTERN.findall(value):
            results.add(_clean(match))

    return sorted(results)


# ---------------------------------------------------------
# Registry keys
# ---------------------------------------------------------

def _extract_registry_keys(strings: list[str]) -> list[str]:
    results: set[str] = set()

    for value in strings:

        for match in REGISTRY_PATTERN.findall(value):
            results.add(_clean(match))

    return sorted(results)


# ---------------------------------------------------------
# Commands
# ---------------------------------------------------------

def _extract_commands(strings: list[str]) -> list[str]:
    results: set[str] = set()

    for value in strings:

        for match in COMMAND_PATTERN.findall(value):

            command = _clean(match)

            if command:
                results.add(command)

    return sorted(results)


# ---------------------------------------------------------
# Email addresses
# ---------------------------------------------------------

def _extract_emails(strings: list[str]) -> list[str]:
    results: set[str] = set()

    for value in strings:

        for match in EMAIL_PATTERN.findall(value):
            results.add(match.lower())

    return sorted(results)


# ---------------------------------------------------------
# Main IOC extraction function
# ---------------------------------------------------------

def extract_iocs(strings: list[str]) -> dict[str, list[str]]:
    """
    Extract security-relevant indicators from static strings.

    This function only parses data.

    It does NOT:
    - execute commands
    - contact URLs
    - connect to IP addresses
    - resolve domains
    - query external services
    """

    return {
        "urls": _extract_urls(strings),
        "ips": _extract_ips(strings),
        "domains": _extract_domains(strings),
        "file_paths": _extract_file_paths(strings),
        "registry_keys": _extract_registry_keys(strings),
        "commands": _extract_commands(strings),
        "emails": _extract_emails(strings),
    }