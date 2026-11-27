// SPDX-License-Identifier: MIT

rule Rudrax_Demo_Console_Marker {
    meta:
        description = "Harmless console fixture marker for demonstrating YARA matching."
        purpose = "demonstration"
    strings:
        $marker = "RUDRAX_DEMO_SIGNATURE_MARKER_2026" ascii fullword
    condition:
        uint16(0) == 0x5a4d and $marker
}
