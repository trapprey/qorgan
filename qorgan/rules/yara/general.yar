/*
  Qorgan YARA rules — loaders, packers, ransomware, test files.
*/

rule QORGAN_EICAR_Test
{
    meta:
        description = "EICAR antivirus test file"
        description_ru = "Тестовый файл EICAR: безвреден, но все антивирусы обязаны его ловить"
        tags = "test:eicar"
    strings:
        $e = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $e
}

rule QORGAN_Packer_UPX
{
    meta:
        description = "UPX packed executable"
        description_ru = "Исполняемый файл упакован UPX"
        tags = "packer:upx"
    strings:
        $u1 = "UPX0" ascii
        $u2 = "UPX1" ascii
        $u3 = "UPX!" ascii
    condition:
        uint16(0) == 0x5A4D and 2 of them
}

rule QORGAN_AutoIt_Compiled
{
    meta:
        description = "Compiled AutoIt script"
        description_ru = "Скомпилированный AutoIt-скрипт — частая обёртка для стиллеров"
        tags = "packer:autoit"
    strings:
        $a1 = "AU3!EA06" ascii
        $a2 = ">>>AUTOIT SCRIPT<<<" ascii wide
    condition:
        uint16(0) == 0x5A4D and any of them
}

rule QORGAN_PowerShell_Download_Execute
{
    meta:
        description = "PowerShell download-and-execute cradle"
        description_ru = "PowerShell скачивает код из интернета и сразу его выполняет"
        tags = "download:execute"
        attack = "T1059.001,T1105"
    strings:
        $d1 = "DownloadString" ascii wide nocase
        $d2 = "DownloadData" ascii wide nocase
        $d3 = "Invoke-WebRequest" ascii wide nocase
        $d4 = "Net.WebClient" ascii wide nocase
        $x1 = "IEX" ascii wide
        $x2 = "Invoke-Expression" ascii wide nocase
        $x3 = "[Reflection.Assembly]::Load" ascii wide nocase
    condition:
        1 of ($d*) and 1 of ($x*)
}

rule QORGAN_Ransomware_Recovery_Inhibit
{
    meta:
        description = "Deletes shadow copies or disables recovery"
        description_ru = "Удаляет теневые копии или отключает восстановление системы"
        tags = "impact:inhibit_recovery"
        attack = "T1490"
    strings:
        $v1 = "vssadmin delete shadows" ascii wide nocase
        $v2 = "vssadmin.exe delete shadows" ascii wide nocase
        $v3 = "shadowcopy delete" ascii wide nocase
        $v4 = "recoveryenabled no" ascii wide nocase
        $v5 = "wbadmin delete catalog" ascii wide nocase
    condition:
        any of them
}

rule QORGAN_KZ_Bank_Phishing_Kit
{
    meta:
        description = "Phishing page or app imitating Kazakhstan banks"
        description_ru = "Фишинговая страница или приложение под банки Казахстана"
        tags = "phishing:kz_bank"
        attack = "T1566"
    strings:
        $k1 = "kaspi" ascii wide nocase
        $k2 = "halyk" ascii wide nocase
        $k3 = "homebank" ascii wide nocase
        $f1 = "type=\"password\"" ascii wide nocase
        $f2 = "card_number" ascii wide nocase
        $f3 = "cvv" ascii wide nocase
        $s1 = "api.telegram.org/bot" ascii wide nocase
        $s2 = "sendMessage" ascii wide
    condition:
        1 of ($k*) and 1 of ($f*) and 1 of ($s*)
}
