"""Static analyzers. None of them executes the analysed file."""

from qorgan.analyzers.android import AndroidAnalyzer
from qorgan.analyzers.archive import ArchiveAnalyzer
from qorgan.analyzers.base import Analyzer
from qorgan.analyzers.filetype import FileTypeAnalyzer
from qorgan.analyzers.office import OfficeAnalyzer
from qorgan.analyzers.pdf import PdfAnalyzer
from qorgan.analyzers.pe import PeAnalyzer
from qorgan.analyzers.script import ScriptAnalyzer
from qorgan.analyzers.strings import StringsAnalyzer
from qorgan.analyzers.yara_scan import YaraAnalyzer


def default_analyzers() -> list[Analyzer]:
    """Analyzers in execution order. Order matters only for the live log."""
    return [
        FileTypeAnalyzer(),
        PeAnalyzer(),
        OfficeAnalyzer(),
        PdfAnalyzer(),
        AndroidAnalyzer(),
        ScriptAnalyzer(),
        StringsAnalyzer(),
        YaraAnalyzer(),
        ArchiveAnalyzer(),
    ]


__all__ = ["Analyzer", "default_analyzers"]
