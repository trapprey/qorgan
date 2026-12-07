"""Android packages (APK): permissions from the binary manifest and strings from DEX code."""

from __future__ import annotations

import io
import re
import zipfile

from qorgan.analyzers.base import Analyzer
from qorgan.analyzers.strings import extract_strings, scan_text
from qorgan.core.context import Context

PERMISSIONS = {
    "RECEIVE_SMS": ("android:sms_read", "Получение входящих СМС — так перехватывают коды подтверждения банков"),
    "READ_SMS": ("android:sms_read", "Чтение СМС"),
    "SEND_SMS": ("android:sms_send", "Отправка СМС"),
    "BIND_ACCESSIBILITY_SERVICE": (
        "android:accessibility",
        "Служба специальных возможностей: видит экран и нажимает кнопки за пользователя",
    ),
    "SYSTEM_ALERT_WINDOW": ("android:overlay", "Окна поверх других приложений — фальшивые формы входа в банк"),
    "BIND_DEVICE_ADMIN": ("android:device_admin", "Права администратора устройства — мешают удалить приложение"),
    "REQUEST_INSTALL_PACKAGES": ("android:install_packages", "Установка других приложений"),
    "READ_CONTACTS": ("android:contacts", "Чтение контактов"),
    "READ_CALL_LOG": ("android:call_log", "Чтение журнала звонков"),
    "QUERY_ALL_PACKAGES": ("android:package_query", "Список всех установленных приложений (поиск банковских)"),
    "BIND_NOTIFICATION_LISTENER_SERVICE": ("android:notification_read", "Чтение всех уведомлений, включая коды"),
    "RECORD_AUDIO": ("android:record_audio", "Запись звука"),
    "CAMERA": ("android:camera", "Доступ к камере"),
    "ACCESS_FINE_LOCATION": ("android:location", "Точное местоположение"),
    "RECEIVE_BOOT_COMPLETED": ("android:boot_start", "Автозапуск после включения телефона"),
    "FOREGROUND_SERVICE": ("android:foreground_service", "Постоянная фоновая служба"),
}

PERM_RX = re.compile(r"android\.permission\.([A-Z_]+)")


class AndroidAnalyzer(Analyzer):
    name = "android"
    title = "Разрешения и код Android-приложения"

    def applies(self, ctx: Context) -> bool:
        return ctx.filetype == "apk"

    def run(self, ctx: Context) -> None:
        try:
            zf = zipfile.ZipFile(io.BytesIO(ctx.data))
        except zipfile.BadZipFile:
            ctx.log("warn", self.name, "APK не открывается как ZIP")
            return
        with zf:
            names = zf.namelist()
            manifest = zf.read("AndroidManifest.xml") if "AndroidManifest.xml" in names else b""
            strings = [s for _, s in extract_strings(manifest, 20000)]
            perms = sorted({m.group(1) for s in strings for m in PERM_RX.finditer(s)})
            ctx.facts["android"] = {"permissions": perms, "dex_files": [n for n in names if n.endswith(".dex")]}
            ctx.log("info", self.name, f"разрешений в манифесте: {len(perms)}")
            for p in perms:
                if p in PERMISSIONS:
                    tag, meaning = PERMISSIONS[p]
                    ctx.evidence(
                        self.name, "permission", f"android.permission.{p}", location="AndroidManifest.xml", detail=meaning, tags=[tag]
                    )
            if not any(n.startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC")) for n in names):
                ctx.evidence(
                    self.name,
                    "signature",
                    "нет подписи v1 (META-INF)",
                    location="архив APK",
                    detail="Подпись схемы v1 не найдена (у современных APK может быть только v2/v3)",
                    tags=["android:no_v1_signature"],
                )
            budget = ctx.settings.max_strings
            for dex in [n for n in names if n.endswith(".dex")][:4]:
                info = zf.getinfo(dex)
                if info.file_size > ctx.settings.max_archive_member_bytes:
                    continue
                items = extract_strings(zf.read(dex), budget)
                scan_text(ctx, self.name, [(o, s) for o, s in items], dex)
            if any(n.startswith("assets/") and n.endswith((".dex", ".jar", ".apk")) for n in names):
                ctx.evidence(
                    self.name,
                    "embedded",
                    "исполняемый код в assets/",
                    location="архив APK",
                    detail="Приложение везёт с собой ещё один пакет кода и может подгрузить его позже",
                    tags=["dropper:embedded_code"],
                )
