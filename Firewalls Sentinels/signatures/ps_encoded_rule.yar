rule Suspicious_Base64_PowerShell
{
    meta:
        description = "Detecta uso sospechoso de PowerShell con comandos codificados en base64"
        author = "Firewalls Sentinels"
        threat_level = 3
        malware_family = "Generic PowerShell Malware"
        created = "2025-08-25"

    strings:
        $ps_encoded = "powershell.exe -enc" nocase
        $ps_encoded2 = "powershell -encodedCommand" nocase
        $base64 = /[A-Za-z0-9+\/=]{80,}/

    condition:
        (1 of ($ps_encoded, $ps_encoded2)) and $base64
}
