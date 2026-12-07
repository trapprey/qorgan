from __future__ import annotations

import pytest

from qorgan.core.pipeline import analyze_bytes
from qorgan.testing.samples import corpus, decoy_samples, threat_samples


@pytest.fixture(autouse=True)
def _offline_ai(monkeypatch: pytest.MonkeyPatch) -> None:
    """Tests never call the real API."""
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("QORGAN_CAPE_URL", raising=False)


@pytest.fixture(scope="session")
def threats():
    return {s.name: s for s in threat_samples()}


@pytest.fixture(scope="session")
def decoys():
    return {s.name: s for s in decoy_samples()}


@pytest.fixture(scope="session")
def all_samples():
    return corpus(include_system=False)


@pytest.fixture
def scan():
    def _scan(data: bytes, name: str = "sample.bin"):
        return analyze_bytes(data, name)

    return _scan
