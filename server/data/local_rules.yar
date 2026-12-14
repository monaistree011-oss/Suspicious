rule EICAR_Test_File : test eicar {
  meta:
    description = "YARA matched the harmless EICAR antivirus test signature."
    severity = "medium"
    verdict = "suspicious"
    confidence = 75
  strings:
    $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*" ascii
  condition:
    $eicar
}

rule VBA_Macro_AutoExec : macro office dropper {
  meta:
    description = "Detected auto-executing Office macro combined with script or shell execution primitives."
    severity = "high"
    verdict = "malicious"
    confidence = 92
  strings:
    $auto1 = "AutoOpen" nocase ascii wide
    $auto2 = "Document_Open" nocase ascii wide
    $auto3 = "Workbook_Open" nocase ascii wide
    $auto4 = "Auto_Open" nocase ascii wide
    $exec1 = "WScript.Shell" nocase ascii wide
    $exec2 = "CreateObject" nocase ascii wide
    $exec3 = "Shell(" nocase ascii wide
    $exec4 = "powershell" nocase ascii wide
    $exec5 = "cmd.exe" nocase ascii wide
  condition:
    any of ($auto*) and any of ($exec*)
}

rule Encoded_PowerShell_Payload : powershell script obfuscation {
  meta:
    description = "Detected obfuscated or encoded PowerShell execution command."
    severity = "high"
    verdict = "malicious"
    confidence = 90
  strings:
    $ps = "powershell" nocase ascii wide
    $enc1 = /\s-(?:e|en|enc|encodedcommand)\s+[A-Za-z0-9+\/=]{16,}/i
    $enc2 = "FromBase64String" nocase ascii wide
    $enc3 = "Invoke-Expression" nocase ascii wide
    $enc4 = "DownloadString" nocase ascii wide
    $enc5 = "-WindowStyle Hidden" nocase ascii wide
  condition:
    ($ps and any of ($enc*)) or ($enc2 and $enc3)
}

rule LOLBin_Downloader_Execution : lolbin dropper {
  meta:
    description = "Detected living-off-the-land binary downloader or remote script execution command."
    severity = "high"
    verdict = "malicious"
    confidence = 88
  strings:
    $l1 = /certutil(?:\.exe)?\s+[^\r\n]*-urlcache/i
    $l2 = /bitsadmin(?:\.exe)?\s+[^\r\n]*\/transfer/i
    $l3 = /mshta(?:\.exe)?\s+[^\r\n]*https?:\/\//i
    $l4 = /regsvr32(?:\.exe)?\s+[^\r\n]*\/i:https?:\/\//i
    $l5 = /(?:curl|wget)\s+[^\r\n|]+\|\s*(?:ba)?sh/i
  condition:
    any of them
}

rule Suspicious_HTML_Phishing_Form : phishing html credential {
  meta:
    description = "Detected HTML credential form with external submission target or phishing obfuscation."
    severity = "high"
    verdict = "suspicious"
    confidence = 82
  strings:
    $form = "<form" nocase ascii
    $pw1 = "type=\"password\"" nocase ascii
    $pw2 = "type='password'" nocase ascii
    $ext = /action\s*=\s*["']https?:\/\//i
    $obf1 = "atob(" nocase ascii
    $obf2 = "<iframe" nocase ascii
  condition:
    $form and ($pw1 or $pw2) and ($ext or $obf1 or $obf2)
}

rule Credential_Lure_Urgency : phishing social_engineering {
  meta:
    description = "Matched multiple phishing urgency and account-verification lure indicators."
    severity = "medium"
    verdict = "suspicious"
    confidence = 68
  strings:
    $u1 = "action required" nocase ascii wide
    $u2 = "payroll update" nocase ascii wide
    $u3 = "verify your account" nocase ascii wide
    $u4 = /password\s+expir/i
    $u5 = "account suspended" nocase ascii wide
    $u6 = "enable macros" nocase ascii wide
  condition:
    2 of them
}

rule PE_Executable_Header : binary pe executable {
  meta:
    description = "Windows Portable Executable (PE) binary header detected."
    severity = "medium"
    verdict = "suspicious"
    confidence = 65
  strings:
    $pe = { 50 45 00 00 }
  condition:
    uint16(0) == 0x5A4D and $pe
}
