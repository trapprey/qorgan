"""Built-in training examples for the "try an example" button.

The files are generated on the server and analysed there; their bytes are
never sent to the browser. The "dangerous" example is a harmless imitation:
it contains the imports and strings of a stealer but no working code.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from qorgan.testing.pebuild import build_pe
from qorgan.testing.samples import TG, _docx, _encrypt_flag, _zip


@dataclass(frozen=True)
class Example:
    id: str
    name: str
    build: Callable[[], bytes]


def _fake_stealer() -> bytes:
    return build_pe(
        {
            "kernel32.dll": ["ExitProcess", "CreateToolhelp32Snapshot", "FindFirstFileW"],
            "crypt32.dll": ["CryptUnprotectData"],
            "wininet.dll": ["InternetOpenW", "HttpSendRequestW"],
        },
        [
            "\\Google\\Chrome\\User Data\\Default\\Login Data",
            "\\Microsoft\\Edge\\User Data\\Default\\Network\\Cookies",
            "\\Telegram Desktop\\tdata\\",
            TG,
        ],
    )


def _locked_archive() -> bytes:
    return _encrypt_flag(_zip({"Расписание.docx": _docx(), "Список класса.xlsx": b"PK\x03\x04" + b"\x00" * 64}))


EXAMPLES: dict[str, Example] = {
    e.id: e
    for e in (
        Example("exe", "Расписание.pdf.exe", _fake_stealer),
        Example("locked", "Документы.zip", _locked_archive),
        Example("doc", "Расписание.docx", _docx),
    )
}
