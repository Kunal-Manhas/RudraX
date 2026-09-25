from __future__ import annotations


# API categories are based on the capability suggested by
# the imported Windows API. An import is evidence of a
# capability, not proof of malicious behavior.


IMPORT_CATEGORIES: dict[str, dict[str, list[str] | str]] = {
    "process_injection": {
        "description": "APIs commonly associated with manipulating another process.",
        "apis": [
            "OpenProcess",
            "VirtualAllocEx",
            "VirtualProtectEx",
            "WriteProcessMemory",
            "ReadProcessMemory",
            "CreateRemoteThread",
            "CreateRemoteThreadEx",
            "QueueUserAPC",
            "NtCreateThreadEx",
            "NtWriteVirtualMemory",
            "NtAllocateVirtualMemory",
        ],
    },

    "memory_manipulation": {
        "description": "APIs used to allocate, modify, or change protection of memory.",
        "apis": [
            "VirtualAlloc",
            "VirtualAllocEx",
            "VirtualProtect",
            "VirtualProtectEx",
            "VirtualQuery",
            "VirtualQueryEx",
            "HeapAlloc",
            "HeapCreate",
            "HeapFree",
            "WriteProcessMemory",
            "ReadProcessMemory",
        ],
    },

    "dynamic_api_resolution": {
        "description": "APIs used to dynamically load libraries or resolve API addresses.",
        "apis": [
            "LoadLibraryA",
            "LoadLibraryW",
            "LoadLibraryExA",
            "LoadLibraryExW",
            "GetProcAddress",
            "FreeLibrary",
        ],
    },

    "persistence": {
        "description": "APIs commonly used to establish or modify persistence mechanisms.",
        "apis": [
            "RegCreateKeyA",
            "RegCreateKeyW",
            "RegCreateKeyExA",
            "RegCreateKeyExW",
            "RegSetValueA",
            "RegSetValueW",
            "RegSetValueExA",
            "RegSetValueExW",
            "CreateServiceA",
            "CreateServiceW",
            "OpenSCManagerA",
            "OpenSCManagerW",
        ],
    },

    "process_execution": {
        "description": "APIs commonly used to create or launch processes.",
        "apis": [
            "CreateProcessA",
            "CreateProcessW",
            "WinExec",
            "ShellExecuteA",
            "ShellExecuteW",
            "ShellExecuteExA",
            "ShellExecuteExW",
        ],
    },

    "networking": {
        "description": "APIs associated with network communication.",
        "apis": [
            "InternetOpenA",
            "InternetOpenW",
            "InternetConnectA",
            "InternetConnectW",
            "InternetOpenUrlA",
            "InternetOpenUrlW",
            "HttpOpenRequestA",
            "HttpOpenRequestW",
            "HttpSendRequestA",
            "HttpSendRequestW",
            "WinHttpOpen",
            "WinHttpConnect",
            "WinHttpOpenRequest",
            "WinHttpSendRequest",
            "WSAStartup",
            "socket",
            "connect",
            "send",
            "recv",
        ],
    },

    "file_manipulation": {
        "description": "APIs associated with creating, modifying, deleting, or accessing files.",
        "apis": [
            "CreateFileA",
            "CreateFileW",
            "WriteFile",
            "ReadFile",
            "DeleteFileA",
            "DeleteFileW",
            "CopyFileA",
            "CopyFileW",
            "MoveFileA",
            "MoveFileW",
            "GetTempPathA",
            "GetTempPathW",
            "GetTempFileNameA",
            "GetTempFileNameW",
        ],
    },

    "registry": {
        "description": "APIs used to access or modify the Windows Registry.",
        "apis": [
            "RegOpenKeyA",
            "RegOpenKeyW",
            "RegOpenKeyExA",
            "RegOpenKeyExW",
            "RegQueryValueA",
            "RegQueryValueW",
            "RegQueryValueExA",
            "RegQueryValueExW",
            "RegEnumKeyA",
            "RegEnumKeyW",
            "RegEnumValueA",
            "RegEnumValueW",
            "RegCloseKey",
        ],
    },

    "anti_analysis": {
        "description": "APIs that may be used for debugging or analysis detection.",
        "apis": [
            "IsDebuggerPresent",
            "CheckRemoteDebuggerPresent",
            "OutputDebugStringA",
            "OutputDebugStringW",
            "SetUnhandledExceptionFilter",
            "UnhandledExceptionFilter",
        ],
    },

    "system_information": {
        "description": "APIs used to gather information about the host environment.",
        "apis": [
            "GetComputerNameA",
            "GetComputerNameW",
            "GetUserNameA",
            "GetUserNameW",
            "GetVersionExA",
            "GetVersionExW",
            "GetSystemInfo",
            "GlobalMemoryStatusEx",
            "GetNativeSystemInfo",
            "GetSystemDirectoryA",
            "GetSystemDirectoryW",
            "GetWindowsDirectoryA",
            "GetWindowsDirectoryW",
        ],
    },

    "service_control": {
        "description": "APIs associated with Windows service management.",
        "apis": [
            "OpenSCManagerA",
            "OpenSCManagerW",
            "CreateServiceA",
            "CreateServiceW",
            "OpenServiceA",
            "OpenServiceW",
            "StartServiceA",
            "StartServiceW",
            "ControlService",
            "DeleteService",
        ],
    },
}


def _build_api_lookup() -> dict[str, str]:
    """
    Build a lookup table from API name to category.

    If an API belongs to multiple capability categories,
    the first category encountered is used for the primary
    classification.
    """

    lookup: dict[str, str] = {}

    for category, details in IMPORT_CATEGORIES.items():
        apis = details["apis"]

        if not isinstance(apis, list):
            continue

        for api in apis:
            lookup.setdefault(api.lower(), category)

    return lookup


API_LOOKUP = _build_api_lookup()


def classify_imports(
    imports: dict[str, list[str]],
) -> dict:
    """
    Classify PE imports into behavior-oriented categories.

    Input:
        {
            "KERNEL32.dll": ["VirtualProtect", "Sleep"],
            "ADVAPI32.dll": ["RegSetValueExA"]
        }

    Output:
        Structured categories containing matching APIs.

    This is static classification only. It does not execute
    or invoke any imported API.
    """

    categories: dict[str, dict] = {}

    for dll_name, api_names in imports.items():

        if not isinstance(api_names, list):
            continue

        for api_name in api_names:

            if not isinstance(api_name, str):
                continue

            normalized_api = api_name.lower()

            category = API_LOOKUP.get(normalized_api)

            if category is None:
                continue

            if category not in categories:
                categories[category] = {
                    "description": IMPORT_CATEGORIES[category]["description"],
                    "imports": [],
                    "dlls": [],
                }

            if api_name not in categories[category]["imports"]:
                categories[category]["imports"].append(api_name)

            if dll_name not in categories[category]["dlls"]:
                categories[category]["dlls"].append(dll_name)

    for category in categories.values():
        category["imports"].sort()
        category["dlls"].sort()

    return {
        "categories": categories,
        "category_count": len(categories),
        "classified_import_count": sum(
            len(category["imports"])
            for category in categories.values()
        ),
    }