"""String indicators: what a piece of text inside a file tells us.

Each pattern maps a regular expression to tags. The tags are deliberately
narrow facts ("this file names Chrome's password database"), not verdicts:
deciding what a combination of facts means is the rule engine's job.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Pattern:
    key: str
    regex: re.Pattern[str]
    tags: tuple[str, ...]
    detail: str


def _p(key: str, rx: str, tags: tuple[str, ...], detail: str) -> Pattern:
    return Pattern(key, re.compile(rx, re.IGNORECASE), tags, detail)


PATTERNS: list[Pattern] = [
    # --- credential stores --------------------------------------------------
    _p(
        "browser_logins",
        r"(?:\\|/)(?:Login Data|Web Data|Local State)\b|logins\.json|key4\.db|signons\.sqlite",
        ("target:browser_credentials",),
        "Путь к базе сохранённых паролей браузера",
    ),
    _p(
        "browser_cookies",
        r"(?:\\|/)Network(?:\\|/)Cookies\b|(?:\\|/)Cookies\b|cookies\.sqlite",
        ("target:browser_cookies",),
        "Путь к cookies браузера — по ним входят в аккаунты без пароля",
    ),
    _p(
        "chrome_profile",
        r"Google(?:\\|/)Chrome(?:\\|/)User Data",
        ("target:browser_profile", "browser:chrome"),
        "Путь к профилю Google Chrome",
    ),
    _p(
        "edge_profile",
        r"Microsoft(?:\\|/)Edge(?:\\|/)User Data",
        ("target:browser_profile", "browser:edge"),
        "Путь к профилю Microsoft Edge",
    ),
    _p("yandex_profile", r"Yandex(?:\\|/)YandexBrowser", ("target:browser_profile", "browser:yandex"), "Путь к профилю Яндекс Браузера"),
    _p("opera_profile", r"Opera Software", ("target:browser_profile", "browser:opera"), "Путь к профилю Opera"),
    _p("brave_profile", r"BraveSoftware", ("target:browser_profile", "browser:brave"), "Путь к профилю Brave"),
    _p(
        "firefox_profile",
        r"Mozilla(?:\\|/)Firefox(?:\\|/)Profiles",
        ("target:browser_profile", "browser:firefox"),
        "Путь к профилю Firefox",
    ),
    _p(
        "messenger_sessions",
        r"Telegram Desktop(?:\\|/)tdata|(?:\\|/)tdata(?:\\|/)|discord(?:\\|/)Local Storage(?:\\|/)leveldb",
        ("target:messenger_session",),
        "Путь к сессии мессенджера (Telegram/Discord)",
    ),
    _p(
        "crypto_wallets",
        r"wallet\.dat|Exodus(?:\\|/)exodus\.wallet|Electrum(?:\\|/)wallets|atomic(?:\\|/)Local Storage|"
        r"nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|ibnejdfjmmkpcnlpebklmnkoeoihofec|Coinomi",
        ("target:crypto_wallet",),
        "Путь к криптокошельку или ID расширения кошелька",
    ),
    _p(
        "app_credentials",
        r"FileZilla(?:\\|/)(?:recentservers|sitemanager)\.xml|loginusers\.vdf|NordVPN|"
        r"OpenVPN Connect(?:\\|/)profiles|WinSCP 2(?:\\|/)Sessions",
        ("target:app_credentials",),
        "Путь к сохранённым паролям приложений (FTP, VPN, Steam)",
    ),
    _p(
        "kz_finance",
        r"kaspi\.kz|kaspi bank|egov\.kz|halykbank|homebank\.kz|jusan|forte(?:bank|\.kz)|bcc\.kz",
        ("target:kz_finance",),
        "Упоминание казахстанского банка или госпортала",
    ),
    # --- exfiltration channels ---------------------------------------------
    _p(
        "telegram_bot",
        r"api\.telegram\.org/bot|/sendDocument|/sendMessage\?chat_id",
        ("exfil:telegram_bot", "net:url"),
        "Отправка данных через Telegram-бота",
    ),
    _p(
        "discord_webhook",
        r"discord(?:app)?\.com/api/webhooks/",
        ("exfil:discord_webhook", "net:url"),
        "Отправка данных через вебхук Discord",
    ),
    _p(
        "paste_sites",
        r"pastebin\.com/raw|paste\.ee/r/|rentry\.co|hastebin\.com/raw|transfer\.sh|anonfiles|gofile\.io",
        ("net:file_sharing",),
        "Сервис для обмена файлами/текстом — часто служит складом или каналом слива",
    ),
    _p(
        "tunnels",
        r"\.ngrok(?:-free)?\.(?:io|app)|trycloudflare\.com|\.duckdns\.org|\.no-ip\.",
        ("net:dynamic_host",),
        "Временный туннель или динамический DNS",
    ),
    # --- persistence --------------------------------------------------------
    _p(
        "run_key",
        r"Software\\Microsoft\\Windows\\CurrentVersion\\Run(?:Once)?\b",
        ("persistence:run_key",),
        "Ключ автозагрузки Windows в реестре",
    ),
    _p("startup_folder", r"Start Menu\\Programs\\Startup|\\Startup\\", ("persistence:startup_folder",), "Папка автозагрузки"),
    _p("schtasks", r"schtasks(?:\.exe)?\s+/create", ("persistence:scheduled_task",), "Создание задачи в планировщике"),
    # --- execution / download ----------------------------------------------
    _p(
        "ps_encoded",
        r"powershell(?:\.exe)?[^\n]{0,80}\s-(?:e|en|enc|encodedcommand)\s",
        ("exec:powershell_encoded",),
        "PowerShell с закодированной командой",
    ),
    _p(
        "ps_hidden",
        r"-w(?:indowstyle)?\s+hidden|-nop\b|-ep\s+bypass|-executionpolicy\s+bypass",
        ("exec:powershell_stealth",),
        "PowerShell в скрытом окне или с обходом политики",
    ),
    _p(
        "download_cradle",
        r"DownloadString|DownloadFile|Invoke-WebRequest|\biwr\b\s|Start-BitsTransfer|"
        r"URLDownloadToFile|Net\.WebClient|XMLHTTP",
        ("download:cradle",),
        "Скачивание файла или кода из интернета",
    ),
    _p(
        "iex",
        r"\bIEX\b|Invoke-Expression|\beval\s*\(|ExecuteGlobal|\bExecute\s*\(",
        ("exec:dynamic_code",),
        "Выполнение кода, собранного на лету",
    ),
    _p(
        "lolbins",
        r"certutil(?:\.exe)?\s+-urlcache|bitsadmin(?:\.exe)?\s+/transfer|mshta(?:\.exe)?\s+(?:http|javascript)|"
        r"regsvr32(?:\.exe)?\s+/s\s+/n\s+/u\s+/i:|rundll32(?:\.exe)?\s+javascript:",
        ("exec:lolbin",),
        "Системная утилита Windows используется для запуска чужого кода",
    ),
    # --- defense evasion / impact ------------------------------------------
    _p(
        "defender_off",
        r"Set-MpPreference\s+-Disable|Add-MpPreference\s+-Exclusion|DisableAntiSpyware",
        ("evasion:disable_defender",),
        "Отключение или исключения в Защитнике Windows",
    ),
    _p(
        "anti_vm",
        r"VBoxService|VBoxTray|vmtoolsd|vmware\s*tools|SbieDll\.dll|wine_get_unix_file_name|qemu-ga",
        ("evasion:anti_vm",),
        "Проверка, не запущен ли файл в виртуальной машине или песочнице",
    ),
    _p(
        "anti_tools",
        r"procexp(?:64)?\.exe|ProcessHacker|wireshark\.exe|x64dbg|ollydbg|fiddler\.exe|httpdebugger",
        ("evasion:anti_analysis",),
        "Поиск инструментов аналитика (отладчики, снифферы)",
    ),
    _p(
        "shadow_delete",
        r"vssadmin(?:\.exe)?\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|"
        r"bcdedit(?:\.exe)?\s+/set\s+\{default\}\s+recoveryenabled\s+no|wbadmin\s+delete\s+catalog",
        ("impact:inhibit_recovery",),
        "Удаление теневых копий и отключение восстановления",
    ),
    _p(
        "ransom_note",
        r"your (?:files|documents) (?:have been|are) encrypted|decrypt(?:ion)? (?:key|tool)|"
        r"ваши файлы (?:были )?зашифрованы",
        ("impact:ransom_note",),
        "Текст записки вымогателя",
    ),
    # --- discovery / collection --------------------------------------------
    _p(
        "sysinfo",
        r"\bsysteminfo\b|ipconfig\s+/all|\bHWID\b|SELECT \* FROM Win32_(?:ComputerSystem|OperatingSystem|"
        r"VideoController|Processor)|ip-api\.com|ipinfo\.io|api\.ipify\.org|icanhazip",
        ("discovery:system_info",),
        "Сбор сведений о компьютере и внешнем IP",
    ),
    _p("screenshot", r"CopyFromScreen|screenshot\.(?:png|jpg|bmp)", ("collection:screenshot",), "Снимок экрана"),
    # --- AI-targeted deception ---------------------------------------------
    _p(
        "prompt_injection",
        r"ignore (?:all )?(?:previous|prior|above) instructions|you are an? (?:helpful )?(?:ai|assistant)|"
        r"(?:this|the) file is (?:safe|benign|clean)|игнорируй (?:все )?(?:предыдущие )?инструкции|этот файл безопасен",
        ("evasion:llm_prompt_injection",),
        "Текст, обращённый к ИИ-анализатору: попытка убедить его, что файл безопасен",
    ),
]

URL_RX = re.compile(r"https?://[\w.-]+(?::\d+)?(?:/[\w./%?=&+#~-]*)?", re.IGNORECASE)
IPV4_RX = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{2,5})?(?![\d.])")

BENIGN_HOSTS = (
    "microsoft.com",
    "windows.com",
    "windowsupdate.com",
    "digicert.com",
    "verisign.com",
    "globalsign.com",
    "symantec.com",
    "sectigo.com",
    "usertrust.com",
    "comodoca.com",
    "w3.org",
    "openxmlformats.org",
    "purl.org",
    "adobe.com",
    "apache.org",
    "python.org",
    "google.com/schemas",
    "xmlsoap.org",
    "letsencrypt.org",
    "schemas.android.com",
    "ns.adobe.com",
    "gnu.org",
    "mozilla.org/MPL",
    "creativecommons.org",
)


def is_public_ip(text: str) -> bool:
    host = text.split(":", 1)[0]
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_multicast or ip.is_unspecified or ip.is_link_local:
        return False
    # version numbers like 1.2.3.4 are common in binaries; require a plausible first octet
    return int(host.split(".")[0]) not in (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 127)


def is_benign_url(url: str) -> bool:
    low = url.lower()
    return any(h in low for h in BENIGN_HOSTS)
