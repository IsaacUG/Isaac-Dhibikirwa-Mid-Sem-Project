/*
   YARA Rules for Mid-Semester Project
   Author: Isaac (PGD Computer Science)
   Date: April 2026
   Description: Custom rules for Trojan-Downloader and Ransomware
   Tested on Malware Bazaar samples
*/

rule Trojan_Downloader_Uganda_MoMo {
    meta:
        description = "Detects Trojan-Downloader targeting Ugandan mobile-money users"
        author = "Isaac"
        date = "2026-04-26"
        reference = "Malware Bazaar"
        severity = "High"
    strings:
        $c2_url     = /http:\/\/[a-z0-9]+\.ug\/download/ ascii
        $mutex      = "Global\\UgandaTrojanMutex" ascii
        $payload    = "WinExec" ascii
        $reg_key    = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii
        $mo_mo_ref  = /MTN MoMo|Airtel Money/i ascii
    condition:
        uint16(0) == 0x5A4D and          // PE executable
        filesize < 500KB and
        (any of ($c2_url, $mutex)) and
        2 of ($payload, $reg_key, $mo_mo_ref)
}

rule Ransomware_AES_Locked_Uganda {
    meta:
        description = "Detects AES-based ransomware appending .locked extension"
        author = "Isaac"
        date = "2026-04-26"
        severity = "Critical"
    strings:
        $ransom_note = "README.txt" ascii
        $btc_wallet  = /bc1[a-z0-9]{38}/ ascii
        $aes_call    = "CryptEncrypt" ascii
        $extension   = ".locked" ascii
        $delete_file = "DeleteFile" ascii
    condition:
        uint16(0) == 0x5A4D and
        filesize < 1MB and
        any of ($ransom_note, $btc_wallet) and
        2 of ($aes_call, $extension, $delete_file)
}

rule Generic_Windows_Malware_Persistence {
    meta:
        description = "Generic rule for Windows malware with persistence"
        author = "Isaac"
    strings:
        $run_key = "CurrentVersion\\Run" ascii
        $startup = "Startup" ascii
        $sched   = "schtasks" ascii
    condition:
        uint16(0) == 0x5A4D and
        any of them
}