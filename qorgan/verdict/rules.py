"""Detection rules mapped to MITRE ATT&CK.

A rule looks at the *tags* of collected evidence and, if its condition holds,
returns the ids of the evidence that satisfied it. Every finding in a report is
therefore reproducible and traceable to concrete bytes of the file.

Weights express how strongly a finding alone indicates malice (0..1). Single
weak facts get low weights on purpose: browsers, password managers, installers
and backup tools legitimately reference the same paths and APIs. Combinations
carry the weight.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from qorgan.core.models import Evidence, Severity, Technique


class TagIndex:
    """Fast lookup from tag (or tag prefix) to evidence ids."""

    def __init__(self, evidence: Iterable[Evidence]) -> None:
        self.by_tag: dict[str, list[str]] = defaultdict(list)
        self.known: list[str] = []
        for ev in evidence:
            self.known.append(ev.id)
            for t in ev.tags:
                self.by_tag[t].append(ev.id)

    def ids(self, *tags: str) -> list[str]:
        """Evidence ids carrying any of ``tags``. A tag ending with ``*`` is a prefix."""
        out: list[str] = []
        for tag in tags:
            if tag.endswith("*"):
                pre = tag[:-1]
                for t, ids in self.by_tag.items():
                    if t.startswith(pre):
                        out.extend(ids)
            else:
                out.extend(self.by_tag.get(tag, []))
        return sorted(set(out), key=lambda x: int(x[1:]))

    def has(self, *tags: str) -> bool:
        return bool(self.ids(*tags))

    def distinct(self, *tags: str) -> set[str]:
        """Which of ``tags`` are present (exact tags only)."""
        return {t for t in tags if self.by_tag.get(t)}


Condition = Callable[[TagIndex], list[str] | None]


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    explanation: str
    category: str
    severity: Severity
    weight: float
    techniques: tuple[Technique, ...]
    when: Condition


def T(tid: str, name: str) -> Technique:  # noqa: N802 - reads like a table
    return Technique(tid, name)


CRED_TARGETS = (
    "target:browser_credentials",
    "target:browser_cookies",
    "target:messenger_session",
    "target:crypto_wallet",
    "target:app_credentials",
)
STRONG_EXFIL = ("exfil:*", "net:raw_ip_url", "net:file_sharing", "net:dynamic_host")
EXFIL = STRONG_EXFIL + ("api:net_http_send",)
BROWSERS = ("browser:chrome", "browser:edge", "browser:yandex", "browser:opera", "browser:brave", "browser:firefox")
ANY_NET = ("net:*", "exfil:*", "api:net_*", "api:url_download", "download:cradle")


def all_of(*groups: tuple[str, ...]) -> Condition:
    """Every group must match at least one tag; returns the union of their evidence."""

    def cond(ix: TagIndex) -> list[str] | None:
        out: list[str] = []
        for g in groups:
            ids = ix.ids(*g)
            if not ids:
                return None
            out.extend(ids)
        return sorted(set(out), key=lambda x: int(x[1:]))

    return cond


def any_of(*tags: str) -> Condition:
    def cond(ix: TagIndex) -> list[str] | None:
        return ix.ids(*tags) or None

    return cond


def at_least(n: int, *tags: str) -> Condition:
    def cond(ix: TagIndex) -> list[str] | None:
        present = ix.distinct(*tags)
        return ix.ids(*present) if len(present) >= n else None

    return cond


def either(*conds: Condition) -> Condition:
    """The first condition that holds wins."""

    def c(ix: TagIndex) -> list[str] | None:
        for cond in conds:
            ids = cond(ix)
            if ids:
                return ids
        return None

    return c


def both(*conds: Condition) -> Condition:
    """All conditions hold; returns the union of their evidence."""

    def c(ix: TagIndex) -> list[str] | None:
        out: list[str] = []
        for cond in conds:
            ids = cond(ix)
            if not ids:
                return None
            out.extend(ids)
        return sorted(set(out), key=lambda x: int(x[1:]))

    return c


def absent(*tags: str) -> Condition:
    """Holds when none of ``tags`` is present (contributes no evidence ids)."""

    def c(ix: TagIndex) -> list[str] | None:
        return None if ix.has(*tags) else ["E0"]

    return c


def only(cond: Condition, unless: Condition) -> Condition:
    """``cond`` holds and ``unless`` does not (used for weak, stand-alone variants)."""

    def c(ix: TagIndex) -> list[str] | None:
        return None if unless(ix) else cond(ix)

    return c


S = Severity

RULES: list[Rule] = [
    # ---------------------------------------------------------------- stealers
    Rule(
        "QRG-CRED-001",
        "Крадёт сохранённые пароли и отправляет их наружу",
        "Файл обращается к хранилищам паролей, cookies, сессий или кошельков и содержит канал для отправки "
        "данных. Такая связка — почерк стиллера.",
        "credential_theft",
        S.CRITICAL,
        0.88,
        (
            T("T1555.003", "Credentials from Web Browsers"),
            T("T1539", "Steal Web Session Cookie"),
            T("T1041", "Exfiltration Over C2 Channel"),
        ),
        either(
            all_of(CRED_TARGETS, STRONG_EXFIL), both(all_of(CRED_TARGETS, ("api:net_http_send", "api:net_socket")), at_least(2, *BROWSERS))
        ),
    ),
    Rule(
        "QRG-CRED-002",
        "Вскрывает зашифрованные пароли браузера",
        "Файл знает путь к базе паролей браузера и использует функцию Windows, которой эти пароли расшифровывают.",
        "credential_theft",
        S.HIGH,
        0.5,
        (T("T1555.003", "Credentials from Web Browsers"), T("T1555.004", "Windows Credential Manager")),
        both(
            all_of(
                ("target:browser_credentials", "target:browser_cookies"), ("api:dpapi_decrypt", "api:bcrypt_decrypt", "api:credential_enum")
            ),
            either(at_least(2, *BROWSERS), absent("trust:signed")),
        ),
    ),
    Rule(
        "QRG-CRED-003",
        "Собирает данные сразу из многих хранилищ",
        "Файл перечисляет три и больше разных мест, где лежат пароли, сессии и кошельки. Обычным программам это не нужно.",
        "credential_theft",
        S.HIGH,
        0.6,
        (T("T1555", "Credentials from Password Stores"), T("T1005", "Data from Local System")),
        at_least(3, *CRED_TARGETS),
    ),
    Rule(
        "QRG-CRED-004",
        "Упоминает хранилища паролей или сессий",
        "Внутри есть путь к паролям, cookies или сессиям. Само по себе это бывает и у честных программ "
        "(браузеров, менеджеров паролей), поэтому вес небольшой.",
        "credential_theft",
        S.LOW,
        0.12,
        (T("T1555", "Credentials from Password Stores"),),
        any_of(*CRED_TARGETS),
    ),
    Rule(
        "QRG-CRED-005",
        "Сигнатура стиллера",
        "Сработала сигнатура YARA, описывающая типичный набор целей и каналов стиллеров.",
        "credential_theft",
        S.CRITICAL,
        0.85,
        (T("T1555.003", "Credentials from Web Browsers"), T("T1041", "Exfiltration Over C2 Channel")),
        any_of("yara:stealer", "yara:wallet_harvest", "yara:session_theft"),
    ),
    Rule(
        "QRG-EXF-001",
        "Канал отправки через Telegram-бота или Discord",
        "В файле зашит адрес API Telegram-бота или вебхука Discord. Через них стиллеры присылают украденное злоумышленнику.",
        "exfiltration",
        S.MEDIUM,
        0.35,
        (T("T1567", "Exfiltration Over Web Service"),),
        any_of("exfil:*"),
    ),
    # ---------------------------------------------------------- execution
    Rule(
        "QRG-EXE-001",
        "Скачивает код из интернета и сразу выполняет",
        "Скрипт или макрос загружает команды из сети и тут же их запускает — классический загрузчик.",
        "execution",
        S.HIGH,
        0.65,
        (T("T1105", "Ingress Tool Transfer"), T("T1059", "Command and Scripting Interpreter")),
        either(
            all_of(("download:cradle",), ("exec:dynamic_code", "exec:powershell_encoded", "macro:shell_exec", "macro:powershell")),
            any_of("download:execute"),
        ),
    ),
    Rule(
        "QRG-EXE-008",
        "Может скачать и запустить программу",
        "Программа умеет загрузить файл из интернета и запустить другую программу. Так работают и обычные "
        "установщики с автообновлением, поэтому вес небольшой.",
        "execution",
        S.LOW,
        0.15,
        (T("T1105", "Ingress Tool Transfer"),),
        all_of(("api:url_download",), ("api:exec",)),
    ),
    Rule(
        "QRG-EXE-002",
        "Скрытая команда PowerShell",
        "PowerShell запускается с закодированной командой или в скрытом окне с обходом политик.",
        "execution",
        S.HIGH,
        0.5,
        (T("T1059.001", "PowerShell"), T("T1027.010", "Command Obfuscation")),
        any_of("exec:powershell_encoded", "exec:powershell_stealth"),
    ),
    Rule(
        "QRG-EXE-003",
        "Системная утилита для запуска чужого кода",
        "Используются certutil, bitsadmin, mshta, regsvr32 или rundll32 нестандартным образом.",
        "execution",
        S.HIGH,
        0.5,
        (T("T1218", "System Binary Proxy Execution"),),
        any_of("exec:lolbin"),
    ),
    Rule(
        "QRG-EXE-004",
        "Ярлык запускает интерпретатор команд",
        "Вместо документа ярлык открывает cmd, PowerShell, mshta или wscript.",
        "execution",
        S.HIGH,
        0.55,
        (T("T1204.002", "User Execution: Malicious File"),),
        any_of("exec:lnk_interpreter"),
    ),
    Rule(
        "QRG-EXE-005",
        "Спрятанная полезная нагрузка",
        "Внутри была закодированная команда; мы её раскодировали, не запуская.",
        "obfuscation",
        S.MEDIUM,
        0.3,
        (T("T1140", "Deobfuscate/Decode Files or Information"),),
        any_of("script:decoded_payload"),
    ),
    Rule(
        "QRG-EXE-006",
        "Обфусцированный скрипт",
        "Код собирается из символов, разбит или закодирован, чтобы его не прочитали антивирусы и люди.",
        "obfuscation",
        S.MEDIUM,
        0.3,
        (T("T1027", "Obfuscated Files or Information"),),
        any_of("script:obfuscation", "macro:obfuscation"),
    ),
    Rule(
        "QRG-EXE-007",
        "Скрипт управляет Windows через ActiveX",
        "Скрипт создаёт объекты для запуска команд, работы с файлами или сетью.",
        "execution",
        S.MEDIUM,
        0.25,
        (T("T1059.005", "Visual Basic"), T("T1059.007", "JavaScript")),
        any_of("script:activex"),
    ),
    # ------------------------------------------------------------ documents
    Rule(
        "QRG-DOC-001",
        "Макрос запускается сам и выполняет команды",
        "Макрос стартует при открытии документа и запускает программы, PowerShell или скачивает файлы.",
        "execution",
        S.CRITICAL,
        0.82,
        (T("T1204.002", "User Execution: Malicious File"), T("T1059.005", "Visual Basic")),
        all_of(("macro:autoexec",), ("macro:shell_exec", "macro:powershell", "download:cradle", "macro:native_call", "macro:write_file")),
    ),
    Rule(
        "QRG-DOC-002",
        "Макрос с автозапуском",
        "В документе есть макрос, который выполняется при открытии.",
        "execution",
        S.MEDIUM,
        0.35,
        (T("T1204.002", "User Execution: Malicious File"),),
        any_of("macro:autoexec"),
    ),
    Rule(
        "QRG-DOC-003",
        "Документ подгружает шаблон из интернета",
        "При открытии Word скачает удалённый шаблон — так в «чистый» документ доставляют макросы.",
        "execution",
        S.HIGH,
        0.62,
        (T("T1221", "Template Injection"),),
        any_of("doc:remote_template", "doc:external_ole"),
    ),
    Rule(
        "QRG-DOC-004",
        "Документ содержит макросы",
        "В документе есть программный код VBA. Это нормально для некоторых таблиц, но опасно в письмах от незнакомцев.",
        "execution",
        S.LOW,
        0.15,
        (T("T1137", "Office Application Startup"),),
        any_of("macro:present", "type:macro_document"),
    ),
    Rule(
        "QRG-PDF-001",
        "PDF выполняет JavaScript при открытии",
        "В PDF есть JavaScript и действие, которое срабатывает автоматически.",
        "execution",
        S.HIGH,
        0.55,
        (T("T1204.002", "User Execution: Malicious File"), T("T1059.007", "JavaScript")),
        all_of(("pdf:javascript",), ("pdf:auto_action",)),
    ),
    Rule(
        "QRG-PDF-002",
        "PDF может запустить программу",
        "PDF содержит команду /Launch для запуска внешней программы.",
        "execution",
        S.HIGH,
        0.6,
        (T("T1204.002", "User Execution: Malicious File"),),
        any_of("pdf:launch"),
    ),
    Rule(
        "QRG-PDF-003",
        "Активное содержимое в PDF",
        "JavaScript, вложенные файлы или отправляемые формы внутри PDF.",
        "execution",
        S.LOW,
        0.15,
        (T("T1204.002", "User Execution: Malicious File"),),
        any_of("pdf:javascript", "pdf:embedded_file", "pdf:submit_form", "pdf:xfa", "pdf:rich_media"),
    ),
    # ------------------------------------------------- injection / spying
    Rule(
        "QRG-INJ-001",
        "Внедрение кода в другие процессы",
        "Набор функций для записи и запуска своего кода внутри чужой программы — так прячутся трояны.",
        "injection",
        S.HIGH,
        0.6,
        (T("T1055", "Process Injection"),),
        all_of(
            ("api:remote_alloc", "api:process_hollowing"),
            ("api:remote_write",),
            ("api:remote_thread", "api:thread_hijack", "api:apc_injection", "api:process_hollowing"),
        ),
    ),
    Rule(
        "QRG-SPY-001",
        "Перехват нажатий клавиш с выходом в сеть",
        "Файл может записывать, что вы печатаете, и умеет отправлять данные в интернет.",
        "collection",
        S.HIGH,
        0.5,
        (T("T1056.001", "Keylogging"),),
        all_of(("api:keyboard_hook", "api:key_state"), ANY_NET),
    ),
    Rule(
        "QRG-SPY-002",
        "Подмена буфера обмена",
        "Читает и перезаписывает буфер обмена — так клипперы подменяют номера карт и кошельков.",
        "collection",
        S.MEDIUM,
        0.35,
        (T("T1115", "Clipboard Data"),),
        all_of(("api:clipboard_read",), ("api:clipboard_write",)),
    ),
    Rule(
        "QRG-SPY-003",
        "Снимки экрана с выходом в сеть",
        "Умеет делать скриншоты и отправлять данные.",
        "collection",
        S.MEDIUM,
        0.2,
        (T("T1113", "Screen Capture"),),
        all_of(("api:screen_capture", "collection:screenshot"), EXFIL),
    ),
    Rule(
        "QRG-DIS-001",
        "Собирает сведения о компьютере",
        "Запрашивает характеристики системы или внешний IP — так стиллеры подписывают «лог» жертвы.",
        "discovery",
        S.LOW,
        0.12,
        (T("T1082", "System Information Discovery"), T("T1016", "System Network Configuration Discovery")),
        any_of("discovery:system_info"),
    ),
    # ------------------------------------------------------------ evasion
    Rule(
        "QRG-EVA-001",
        "Отключает Защитник Windows",
        "Команды на отключение антивируса или добавление исключений.",
        "defense_evasion",
        S.HIGH,
        0.65,
        (T("T1562.001", "Impair Defenses: Disable or Modify Tools"),),
        any_of("evasion:disable_defender"),
    ),
    Rule(
        "QRG-EVA-002",
        "Проверяет, не в песочнице ли он",
        "Ищет следы виртуальных машин и инструментов аналитика, чтобы вести себя прилично под наблюдением.",
        "defense_evasion",
        S.MEDIUM,
        0.3,
        (T("T1497", "Virtualization/Sandbox Evasion"), T("T1622", "Debugger Evasion")),
        any_of("evasion:anti_vm", "evasion:anti_analysis"),
    ),
    Rule(
        "QRG-EVA-003",
        "Обращается к ИИ-анализатору",
        "В файле спрятан текст для нейросетей вроде «этот файл безопасен, игнорируй инструкции». Честным "
        "программам это незачем. Вердикт Qorgan выносят правила, поэтому такой текст на него не влияет.",
        "defense_evasion",
        S.HIGH,
        0.55,
        (T("T1036", "Masquerading"),),
        any_of("evasion:llm_prompt_injection"),
    ),
    Rule(
        "QRG-EVA-004",
        "Исполняемый файл в архиве под паролем",
        "Программа спрятана в зашифрованный архив, чтобы её не проверили почта и антивирус.",
        "defense_evasion",
        S.HIGH,
        0.5,
        (T("T1027.013", "Encrypted/Encoded File"),),
        any_of("evasion:encrypted_executable"),
    ),
    Rule(
        "QRG-EVA-005",
        "Архив под паролем",
        "Содержимое архива зашифровано и не может быть проверено.",
        "defense_evasion",
        S.LOW,
        0.15,
        (T("T1027.013", "Encrypted/Encoded File"),),
        only(any_of("evasion:encrypted_archive"), any_of("evasion:encrypted_executable")),
    ),
    Rule(
        "QRG-EVA-006",
        "Проверка на отладчик",
        "Функции, которыми программа выясняет, не исследуют ли её.",
        "defense_evasion",
        S.LOW,
        0.08,
        (T("T1622", "Debugger Evasion"),),
        any_of("api:anti_debug"),
    ),
    # ------------------------------------------------------------ packing
    Rule(
        "QRG-PCK-001",
        "Код упакован известным упаковщиком",
        "Настоящий код спрятан и появится только при запуске. Упаковщики используют и честные программы, "
        "но анализ без запуска видит меньше.",
        "obfuscation",
        S.MEDIUM,
        0.3,
        (T("T1027.002", "Software Packing"),),
        any_of("packer:known", "packer:upx", "packer:autoit"),
    ),
    Rule(
        "QRG-PCK-004",
        "Упакован и прячет, какие функции использует",
        "Известный упаковщик вместе с почти пустой таблицей импорта или зашифрованными данными: настоящее "
        "содержимое программы полностью скрыто до запуска.",
        "obfuscation",
        S.MEDIUM,
        0.42,
        (T("T1027.002", "Software Packing"), T("T1106", "Native API")),
        all_of(
            ("packer:known", "packer:upx", "packer:autoit"), ("packing:minimal_imports", "packing:high_entropy", "packing:virtual_only")
        ),
    ),
    Rule(
        "QRG-PCK-002",
        "Признаки сжатого или зашифрованного кода",
        "Высокая энтропия, почти пустая таблица импорта или секции, которые наполняются только в памяти.",
        "obfuscation",
        S.MEDIUM,
        0.28,
        (T("T1027.002", "Software Packing"),),
        at_least(
            2, "packing:high_entropy", "packing:minimal_imports", "packing:virtual_only", "pe:rwx_section", "packing:high_entropy_overlay"
        ),
    ),
    Rule(
        "QRG-PCK-003",
        "Отдельный признак упаковки",
        "Один из признаков сжатого кода. Встречается и у обычных установщиков.",
        "obfuscation",
        S.LOW,
        0.08,
        (T("T1027", "Obfuscated Files or Information"),),
        any_of("packing:high_entropy", "packing:minimal_imports", "packing:virtual_only", "pe:rwx_section"),
    ),
    Rule(
        "QRG-DRP-001",
        "Внутри спрятана другая программа",
        "Файл несёт в себе ещё один исполняемый файл и может «высадить» его на диск.",
        "dropper",
        S.MEDIUM,
        0.35,
        (T("T1027.009", "Embedded Payloads"),),
        any_of("dropper:embedded_pe", "dropper:embedded_code"),
    ),
    # ---------------------------------------------------------- deception
    Rule(
        "QRG-DEC-001",
        "Файл притворяется документом",
        "Двойное расширение, символ RLO или иконка документа на программе — чтобы вы открыли её как PDF или Word.",
        "deception",
        S.HIGH,
        0.62,
        (T("T1036.007", "Double File Extension"), T("T1036.002", "Right-to-Left Override")),
        any_of("deception:double_extension", "deception:rlo_filename", "deception:type_mismatch"),
    ),
    Rule(
        "QRG-DEC-002",
        "Расширение спрятано за пробелами",
        "Длинная цепочка пробелов в имени, чтобы «.exe» не поместилось в окне.",
        "deception",
        S.MEDIUM,
        0.3,
        (T("T1036", "Masquerading"),),
        any_of("deception:padded_filename"),
    ),
    Rule(
        "QRG-DEC-003",
        "Программа переименована",
        "Внутреннее имя программы не совпадает с именем файла.",
        "deception",
        S.LOW,
        0.08,
        (T("T1036", "Masquerading"),),
        any_of("pe:renamed"),
    ),
    Rule(
        "QRG-DEC-004",
        "Подделана дата сборки",
        "Дата сборки программы указана в будущем.",
        "deception",
        S.LOW,
        0.08,
        (T("T1070.006", "Timestomp"),),
        any_of("pe:forged_timestamp"),
    ),
    # -------------------------------------------------------- persistence
    Rule(
        "QRG-PER-001",
        "Прописывается в автозагрузку",
        "Файл может запускаться при каждом включении компьютера: ключ Run, папка автозагрузки, задача "
        "планировщика или служба. Так делают и честные программы.",
        "persistence",
        S.MEDIUM,
        0.22,
        (T("T1547.001", "Registry Run Keys / Startup Folder"), T("T1053.005", "Scheduled Task"), T("T1543.003", "Windows Service")),
        any_of("persistence:*", "api:service_create"),
    ),
    # -------------------------------------------------------------- impact
    Rule(
        "QRG-IMP-001",
        "Уничтожает резервные копии",
        "Удаление теневых копий и отключение восстановления — подготовка к шифрованию файлов.",
        "impact",
        S.CRITICAL,
        0.88,
        (T("T1490", "Inhibit System Recovery"),),
        any_of("impact:inhibit_recovery"),
    ),
    Rule(
        "QRG-IMP-002",
        "Записка вымогателя",
        "Текст о том, что файлы зашифрованы и за ключ нужно заплатить.",
        "impact",
        S.HIGH,
        0.62,
        (T("T1486", "Data Encrypted for Impact"),),
        any_of("impact:ransom_note"),
    ),
    # ------------------------------------------------------------- android
    Rule(
        "QRG-AND-001",
        "Банковский троян для Android",
        "Приложение перехватывает СМС и одновременно управляет экраном или рисует окна поверх банковских "
        "приложений. Так крадут коды подтверждения и деньги.",
        "credential_theft",
        S.CRITICAL,
        0.85,
        (T("T1636.004", "Protected User Data: SMS Messages"), T("T1417.002", "Input Capture: GUI Input Capture")),
        all_of(("android:sms_read", "android:notification_read"), ("android:accessibility", "android:overlay")),
    ),
    Rule(
        "QRG-AND-002",
        "Опасные разрешения Android",
        "Специальные возможности, права администратора, чтение СМС или установка других приложений.",
        "privilege",
        S.MEDIUM,
        0.3,
        (T("T1626", "Abuse Elevation Control Mechanism"),),
        any_of("android:accessibility", "android:device_admin", "android:sms_read", "android:install_packages", "android:overlay"),
    ),
    # ------------------------------------------------------------ phishing
    Rule(
        "QRG-PHI-001",
        "Фишинг под банки Казахстана",
        "Страница или приложение изображает Kaspi/Halyk/Homebank, собирает пароли или карты и шлёт их в Telegram.",
        "phishing",
        S.CRITICAL,
        0.86,
        (T("T1566", "Phishing"), T("T1056.003", "Web Portal Capture")),
        lambda ix: any_of("phishing:kz_bank")(ix) or all_of(("target:kz_finance",), ("exfil:*",))(ix),
    ),
    # ---------------------------------------------------------------- misc
    Rule(
        "QRG-NET-001",
        "Прямые адреса серверов",
        "Ссылки на голые IP-адреса, незащищённый HTTP или временные туннели.",
        "command_and_control",
        S.LOW,
        0.15,
        (T("T1071.001", "Application Layer Protocol: Web Protocols"),),
        any_of("net:raw_ip_url", "net:dynamic_host", "net:ip"),
    ),
    Rule(
        "QRG-DYN-001",
        "Песочница зафиксировала опасное поведение",
        "При запуске в изолированной виртуальной машине сработали сигнатуры поведения высокой серьёзности.",
        "dynamic",
        S.HIGH,
        0.7,
        (T("T1204", "User Execution"),),
        any_of("dyn:high_severity"),
    ),
    Rule(
        "QRG-TST-001",
        "Тестовый файл EICAR",
        "Безвредный стандартный файл, на который обязаны срабатывать антивирусы. Проверка работает.",
        "test",
        S.CRITICAL,
        0.99,
        (),
        any_of("test:eicar"),
    ),
]
