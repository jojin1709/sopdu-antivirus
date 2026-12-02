rule EICAR_Test_File {
    meta:
        description = "Standard EICAR antivirus test file signature"
        severity = "high"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule Sopdu_Synthetic_Test_Marker {
    meta:
        description = "Harmless synthetic test marker for Sopdu YARA-X verification"
        severity = "medium"
    strings:
        $marker = "SOPDU-YARA-TEST-MARKER-V1"
    condition:
        $marker
}

rule Suspicious_PowerShell_Encoded_Command {
    meta:
        description = "Detects obfuscated PowerShell encoded command patterns"
        severity = "medium"
    strings:
        $ps = "powershell" nocase
        $enc1 = "-EncodedCommand" nocase
        $enc2 = "-enc " nocase
        $bypass = "-ExecutionPolicy Bypass" nocase
    condition:
        $ps and ($enc1 or $enc2 or $bypass)
}
