/*
  Qorgan YARA rules — credential stealers.
  Rules describe *combinations* of artefacts; a single path or API alone is
  not enough, because browsers, password managers and backup tools legitimately
  reference the same paths.
*/

rule QORGAN_Stealer_Browser_And_Exfil
{
    meta:
        description = "Targets several browser credential stores and has an exfiltration channel"
        description_ru = "Обращается к паролям нескольких браузеров и содержит канал отправки данных"
        tags = "yara:stealer"
        attack = "T1555.003,T1041"
    strings:
        $b1 = "\\Google\\Chrome\\User Data" ascii wide nocase
        $b2 = "\\Microsoft\\Edge\\User Data" ascii wide nocase
        $b3 = "\\Yandex\\YandexBrowser" ascii wide nocase
        $b4 = "\\BraveSoftware\\" ascii wide nocase
        $b5 = "\\Opera Software\\" ascii wide nocase
        $b6 = "Mozilla\\Firefox\\Profiles" ascii wide nocase
        $l1 = "Login Data" ascii wide
        $l2 = "Local State" ascii wide
        $x1 = "api.telegram.org/bot" ascii wide nocase
        $x2 = "discord.com/api/webhooks" ascii wide nocase
        $x3 = "discordapp.com/api/webhooks" ascii wide nocase
        $x4 = "multipart/form-data" ascii wide nocase
    condition:
        2 of ($b*) and 1 of ($l*) and 1 of ($x*)
}

rule QORGAN_Stealer_Wallets
{
    meta:
        description = "References three or more cryptocurrency wallets"
        description_ru = "Ищет три и более криптокошелька"
        tags = "yara:wallet_harvest"
        attack = "T1005"
    strings:
        $w1 = "wallet.dat" ascii wide nocase
        $w2 = "Exodus" ascii wide
        $w3 = "Electrum" ascii wide
        $w4 = "nkbihfbeogaeaoehlefnkodbefgpgknn" ascii wide
        $w5 = "Atomic" ascii wide
        $w6 = "Coinomi" ascii wide
        $w7 = "Guarda" ascii wide
        $w8 = "bfnaelmomeimhlpmgjnjophhpkkoljpa" ascii wide
    condition:
        3 of them
}

rule QORGAN_Stealer_Telegram_Session
{
    meta:
        description = "Copies Telegram Desktop session folder"
        description_ru = "Копирует папку сессии Telegram Desktop"
        tags = "yara:session_theft"
        attack = "T1539"
    strings:
        $t1 = "Telegram Desktop\\tdata" ascii wide nocase
        $t2 = "key_datas" ascii wide
        $t3 = "D877F783D5D3EF8C" ascii wide
    condition:
        $t1 and 1 of ($t2, $t3)
}
