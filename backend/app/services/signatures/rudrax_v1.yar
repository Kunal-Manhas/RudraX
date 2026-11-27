// SPDX-License-Identifier: MIT
// Original RudraX rules. These matches are review indicators.

rule Rudrax_Harmless_Validation_Marker {
    strings:
        $marker = "RUDRAX_PHASE6B_HARMLESS_RULE_TEST" ascii
    condition:
        $marker and (uint16(0) == 0x5a4d or uint32(0) == 0x464c457f)
}

rule Rudrax_PE_Process_API_Strings {
    strings:
        $remote = "CreateRemoteThread" ascii fullword
        $write = "WriteProcessMemory" ascii fullword
    condition:
        uint16(0) == 0x5a4d and all of them
}

rule Rudrax_ELF_Process_Introspection_Strings {
    strings:
        $trace = "ptrace" ascii fullword
        $mem = "/proc/self/mem" ascii
    condition:
        uint32(0) == 0x464c457f and all of them
}
