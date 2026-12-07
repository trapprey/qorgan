"""Windows executables (PE): headers, sections, imports, resources, overlay."""

from __future__ import annotations

import datetime as dt
import math
from collections import Counter

import pefile

from qorgan.analyzers.base import Analyzer
from qorgan.core.context import Context

# API name → (tag, what it means in plain words). Names are matched without the A/W suffix.
API_TAGS: dict[str, tuple[str, str]] = {
    "CryptUnprotectData": ("api:dpapi_decrypt", "Расшифровка данных, защищённых Windows (так вскрывают пароли браузеров)"),
    "CredEnumerate": ("api:credential_enum", "Перебор сохранённых учётных данных Windows"),
    "LsaRetrievePrivateData": ("api:credential_enum", "Чтение секретов LSA"),
    "BCryptDecrypt": ("api:bcrypt_decrypt", "Расшифровка AES (используется для паролей Chromium)"),
    "VirtualAllocEx": ("api:remote_alloc", "Выделение памяти в чужом процессе"),
    "WriteProcessMemory": ("api:remote_write", "Запись в память чужого процесса"),
    "CreateRemoteThread": ("api:remote_thread", "Запуск потока в чужом процессе"),
    "NtUnmapViewOfSection": ("api:process_hollowing", "Подмена кода процесса (process hollowing)"),
    "ZwUnmapViewOfSection": ("api:process_hollowing", "Подмена кода процесса (process hollowing)"),
    "SetThreadContext": ("api:thread_hijack", "Перехват потока"),
    "QueueUserAPC": ("api:apc_injection", "Внедрение кода через APC"),
    "SetWindowsHookEx": ("api:keyboard_hook", "Глобальный перехват ввода"),
    "GetAsyncKeyState": ("api:key_state", "Опрос нажатых клавиш"),
    "GetKeyboardState": ("api:key_state", "Опрос состояния клавиатуры"),
    "BitBlt": ("api:screen_capture", "Копирование изображения экрана"),
    "GetClipboardData": ("api:clipboard_read", "Чтение буфера обмена"),
    "SetClipboardData": ("api:clipboard_write", "Подмена буфера обмена"),
    "InternetOpen": ("api:net_wininet", "Выход в интернет (WinINet)"),
    "InternetOpenUrl": ("api:net_wininet", "Открытие адреса в интернете"),
    "HttpSendRequest": ("api:net_http_send", "Отправка HTTP-запроса"),
    "InternetWriteFile": ("api:net_http_send", "Отправка данных по HTTP"),
    "WinHttpOpen": ("api:net_winhttp", "Выход в интернет (WinHTTP)"),
    "WinHttpSendRequest": ("api:net_http_send", "Отправка HTTP-запроса"),
    "URLDownloadToFile": ("api:url_download", "Скачивание файла из интернета"),
    "WSAStartup": ("api:net_socket", "Сетевые сокеты"),
    "connect": ("api:net_socket", "Сетевое соединение"),
    "IsDebuggerPresent": ("api:anti_debug", "Проверка на отладчик"),
    "CheckRemoteDebuggerPresent": ("api:anti_debug", "Проверка на отладчик"),
    "NtQueryInformationProcess": ("api:anti_debug", "Скрытая проверка на отладчик"),
    "RegSetValueEx": ("api:registry_write", "Запись в реестр"),
    "RegCreateKeyEx": ("api:registry_write", "Создание ключа реестра"),
    "CreateService": ("api:service_create", "Создание службы Windows"),
    "CryptEncrypt": ("api:crypto_encrypt", "Шифрование данных"),
    "BCryptEncrypt": ("api:crypto_encrypt", "Шифрование данных"),
    "CryptGenKey": ("api:crypto_keygen", "Генерация ключа шифрования"),
    "CreateToolhelp32Snapshot": ("api:process_enum", "Перебор запущенных процессов"),
    "Process32First": ("api:process_enum", "Перебор запущенных процессов"),
    "ShellExecute": ("api:exec", "Запуск другой программы"),
    "WinExec": ("api:exec", "Запуск другой программы"),
    "CreateProcess": ("api:exec", "Запуск другой программы"),
    "FindFirstFile": ("api:file_enum", "Перебор файлов на диске"),
    "GetProcAddress": ("api:dynamic_resolve", "Поиск функций во время работы"),
    "LoadLibrary": ("api:dynamic_load", "Загрузка библиотек во время работы"),
}

PACKER_SECTIONS = {
    "upx0": "UPX",
    "upx1": "UPX",
    ".upx": "UPX",
    ".aspack": "ASPack",
    ".adata": "ASPack",
    ".themida": "Themida",
    ".winlice": "WinLicense",
    ".vmp0": "VMProtect",
    ".vmp1": "VMProtect",
    ".enigma1": "Enigma",
    ".mpress1": "MPRESS",
    ".mpress2": "MPRESS",
    ".petite": "Petite",
    "pec2": "PECompact",
}

STANDARD_SECTIONS = {
    ".text",
    ".rdata",
    ".data",
    ".rsrc",
    ".reloc",
    ".pdata",
    ".idata",
    ".edata",
    ".tls",
    ".bss",
    ".crt",
    ".didat",
    ".gfids",
    ".00cfg",
    ".xdata",
    ".CRT",
    "CODE",
    "DATA",
    "BSS",
    ".sdata",
    ".giats",
    ".retplne",
    ".voltbl",
    ".fptable",
}


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def _strip_suffix(api: str) -> str:
    if api.endswith(("ExA", "ExW")):
        return api[:-1]
    if len(api) > 3 and api[-1] in "AW" and api[-2].islower():
        return api[:-1]
    return api


class PeAnalyzer(Analyzer):
    name = "pe"
    title = "Разбор программы Windows"

    def applies(self, ctx: Context) -> bool:
        return ctx.filetype in {"pe", "dotnet"}

    def run(self, ctx: Context) -> None:
        try:
            pe = pefile.PE(data=ctx.data, fast_load=False)
        except pefile.PEFormatError as exc:
            ctx.log("warn", self.name, f"PE-заголовок повреждён: {exc}")
            ctx.evidence(
                self.name,
                "header",
                "повреждённый PE",
                location="заголовок",
                detail="Заголовок не разбирается стандартно — так бывает у упакованных и испорченных файлов",
                tags=["pe:malformed"],
            )
            return
        try:
            self._header(ctx, pe)
            self._sections(ctx, pe)
            self._imports(ctx, pe)
            self._signature_and_version(ctx, pe)
            self._resources_and_overlay(ctx, pe)
        finally:
            pe.close()

    # -- header ------------------------------------------------------------
    def _header(self, ctx: Context, pe: pefile.PE) -> None:
        fh, oh = pe.FILE_HEADER, pe.OPTIONAL_HEADER
        is64 = oh.Magic == 0x20B
        is_dll = bool(fh.Characteristics & 0x2000)
        subsystem = {2: "GUI", 3: "консоль"}.get(oh.Subsystem, str(oh.Subsystem))
        ts = fh.TimeDateStamp
        ctx.facts["pe"] = {
            "arch": "x64" if is64 else "x86",
            "dll": is_dll,
            "subsystem": subsystem,
            "timestamp": ts,
            "sections": fh.NumberOfSections,
            "dotnet": ctx.filetype == "dotnet",
            "imphash": pe.get_imphash() or "",
        }
        ctx.log(
            "info",
            self.name,
            f"PE {'x64' if is64 else 'x86'}, {'DLL' if is_dll else 'EXE'}, интерфейс: {subsystem}, секций: {fh.NumberOfSections}",
        )
        if ctx.filetype == "dotnet":
            ctx.evidence(
                self.name,
                "header",
                ".NET",
                location="заголовок CLR",
                detail="Программа на .NET — на этой платформе написано большинство массовых стиллеров",
                tags=["pe:dotnet"],
            )
        now = dt.datetime.now(dt.UTC).timestamp()
        if ts > now + 86400:
            when = dt.datetime.fromtimestamp(ts, dt.UTC).strftime("%Y-%m-%d")
            ctx.evidence(
                self.name,
                "header",
                f"дата сборки {when}",
                location="TimeDateStamp",
                detail="Дата сборки в будущем — заголовок подделан",
                tags=["pe:forged_timestamp"],
            )

    # -- sections ----------------------------------------------------------
    def _sections(self, ctx: Context, pe: pefile.PE) -> None:
        ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        packed_hint = False
        for s in pe.sections:
            name = s.Name.rstrip(b"\x00").decode("latin-1", "replace")
            data = s.get_data()
            ent = entropy(data)
            flags = s.Characteristics
            rwx = bool(flags & 0x20000000) and bool(flags & 0x80000000)
            loc = f"секция {name or '(без имени)'}"
            low = name.lower()
            if low in PACKER_SECTIONS:
                packer = PACKER_SECTIONS[low]
                ctx.evidence(
                    self.name,
                    "section",
                    name,
                    location=loc,
                    detail=f"Секция упаковщика {packer}: настоящий код спрятан и распакуется при запуске",
                    tags=["packer:known", f"packer:{packer.lower()}"],
                )
                packed_hint = True
            elif name and name not in STANDARD_SECTIONS and not name.startswith((".text", ".data", ".rdata", "/")):
                ctx.evidence(
                    self.name,
                    "section",
                    name,
                    location=loc,
                    detail="Нестандартное имя секции",
                    tags=["pe:odd_section"],
                    cap_key="pe:odd_section",
                )
            if ent > 7.2 and len(data) > 4096:
                ctx.evidence(
                    self.name,
                    "section",
                    f"{name}: энтропия {ent:.2f}",
                    location=loc,
                    detail="Почти случайные данные — сжатый или зашифрованный код",
                    tags=["packing:high_entropy"],
                )
                packed_hint = True
            if rwx:
                ctx.evidence(
                    self.name,
                    "section",
                    f"{name}: RWX",
                    location=loc,
                    detail="Секция одновременно исполняемая и записываемая — признак самораспаковки",
                    tags=["pe:rwx_section"],
                )
            if s.SizeOfRawData == 0 and s.Misc_VirtualSize > 65536 and flags & 0x20000000:
                ctx.evidence(
                    self.name,
                    "section",
                    f"{name}: пустая на диске, {s.Misc_VirtualSize} байт в памяти",
                    location=loc,
                    detail="Код появится в памяти только после распаковки",
                    tags=["packing:virtual_only"],
                )
                packed_hint = True
            if s.contains_rva(ep) and name and name not in (".text", "CODE", ".code") and low not in PACKER_SECTIONS:
                ctx.evidence(
                    self.name,
                    "section",
                    f"точка входа в {name}",
                    location=loc,
                    detail="Выполнение начинается не из обычной секции кода",
                    tags=["pe:odd_entrypoint"],
                )
        ctx.facts.setdefault("pe", {})["packed_hint"] = packed_hint

    # -- imports -----------------------------------------------------------
    def _imports(self, ctx: Context, pe: pefile.PE) -> None:
        entries = getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []
        total = 0
        dlls: list[str] = []
        seen: set[str] = set()
        for entry in entries:
            dll = entry.dll.decode("latin-1", "replace").lower() if entry.dll else "?"
            dlls.append(dll)
            for imp in entry.imports:
                total += 1
                if not imp.name:
                    continue
                api = imp.name.decode("latin-1", "replace")
                base = _strip_suffix(api)
                hit = API_TAGS.get(base) or API_TAGS.get(api)
                if hit and base not in seen:
                    seen.add(base)
                    tag, meaning = hit
                    ctx.evidence(self.name, "import", f"{dll}!{api}", location=f"импорты: {dll}", detail=meaning, tags=[tag])
        ctx.facts.setdefault("pe", {}).update({"imports": total, "dlls": dlls})
        ctx.log("info", self.name, f"импортов: {total} из {len(dlls)} библиотек")
        if (
            ctx.filetype == "pe"
            and 0 < total <= 6
            and {"loadlibrarya", "loadlibraryw", "getprocaddress"}
            & {_imp.name.decode("latin-1").lower() for e in entries for _imp in e.imports if _imp.name}
        ):
            ctx.evidence(
                self.name,
                "import",
                f"всего {total} импортов",
                location="таблица импорта",
                detail="Почти пустая таблица импорта: функции ищутся вручную во время работы — типично для упакованного кода",
                tags=["packing:minimal_imports"],
            )
        if ctx.filetype == "pe" and total == 0:
            ctx.evidence(
                self.name,
                "import",
                "нет импортов",
                location="таблица импорта",
                detail="Программа не объявляет ни одной функции Windows",
                tags=["packing:minimal_imports"],
            )

    # -- signature / version info -----------------------------------------
    def _signature_and_version(self, ctx: Context, pe: pefile.PE) -> None:
        sec = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
        signed = sec.VirtualAddress != 0 and sec.Size > 0
        ctx.facts.setdefault("pe", {})["signed"] = signed
        if signed:
            ctx.evidence(
                self.name,
                "signature",
                "есть цифровая подпись Authenticode",
                location="каталог SECURITY",
                detail="Подпись присутствует; её цепочка доверия здесь не проверяется",
                tags=["trust:signed"],
            )
        else:
            ctx.log("info", self.name, "цифровой подписи нет")
        info: dict[str, str] = {}
        for fi in getattr(pe, "FileInfo", []) or []:
            for item in fi:
                for st in getattr(item, "StringTable", []) or []:
                    for k, v in st.entries.items():
                        info[k.decode("latin-1", "replace")] = v.decode("latin-1", "replace")
        if info:
            ctx.facts.setdefault("pe", {})["version_info"] = {
                k: info[k] for k in ("CompanyName", "ProductName", "OriginalFilename", "FileDescription") if k in info
            }
            orig = info.get("OriginalFilename", "")
            if orig and ctx.prefix == "" and orig.lower().rsplit(".", 1)[0] not in ctx.name.lower():
                ctx.evidence(
                    self.name,
                    "version",
                    f"OriginalFilename = {orig}",
                    location="ресурс VERSIONINFO",
                    detail=f"Внутреннее имя программы не совпадает с именем файла «{ctx.name}»",
                    tags=["pe:renamed"],
                )

    # -- resources / overlay ----------------------------------------------
    def _resources_and_overlay(self, ctx: Context, pe: pefile.PE) -> None:
        overlay_off = pe.get_overlay_data_start_offset()
        if overlay_off:
            overlay = ctx.data[overlay_off:]
            sec = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
            is_sig = sec.VirtualAddress == overlay_off
            if len(overlay) > 1024 and not is_sig:
                ent = entropy(overlay[:1_000_000])
                ctx.facts.setdefault("pe", {})["overlay"] = len(overlay)
                ctx.evidence(
                    self.name,
                    "overlay",
                    f"{len(overlay)} байт после конца программы, энтропия {ent:.2f}",
                    location=f"overlay @0x{overlay_off:x}",
                    detail="К программе приклеены данные: так устроены установщики, но и дропперы",
                    tags=["pe:overlay"] + (["packing:high_entropy_overlay"] if ent > 7.5 else []),
                    offset=overlay_off,
                )
        # another full executable embedded somewhere past the header
        marker = b"This program cannot be run in DOS mode"
        first = ctx.data.find(marker)
        nxt = ctx.data.find(marker, first + 1) if first != -1 else -1
        if nxt != -1:
            ctx.evidence(
                self.name,
                "embedded",
                f"вторая программа Windows внутри @0x{nxt:x}",
                location="тело файла",
                detail="Внутри файла спрятан ещё один исполняемый файл — признак дроппера",
                tags=["dropper:embedded_pe"],
                offset=nxt,
            )
        if hasattr(pe, "DIRECTORY_ENTRY_TLS") and pe.DIRECTORY_ENTRY_TLS:
            cb = pe.DIRECTORY_ENTRY_TLS.struct.AddressOfCallBacks
            if cb:
                ctx.evidence(
                    self.name,
                    "tls",
                    "TLS-callback",
                    location="каталог TLS",
                    detail="Код, который выполняется раньше точки входа — иногда используют против отладчиков",
                    tags=["pe:tls_callback"],
                )
