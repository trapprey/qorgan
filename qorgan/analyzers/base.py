"""Analyzer interface."""

from __future__ import annotations

from abc import ABC, abstractmethod

from qorgan.core.context import Context


class Analyzer(ABC):
    """An analyzer inspects bytes and records evidence. It must never execute,
    load or open the sample with an application that could run its code."""

    name: str = "analyzer"
    title: str = ""

    @abstractmethod
    def applies(self, ctx: Context) -> bool:
        """Whether this analyzer understands the object in ``ctx``."""

    @abstractmethod
    def run(self, ctx: Context) -> None:
        """Inspect ``ctx.data`` and record evidence through ``ctx.evidence``."""
