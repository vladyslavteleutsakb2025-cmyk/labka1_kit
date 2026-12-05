"""Спільні фікстури тестів ЛР №4."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

SAMPLE_PATH = Path(__file__).resolve().parents[1] / "data" / "nvd_sample.json"


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch):
    """Прибирає успадкований ключ і забороняє справжні запити Requests."""
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.delattr("requests.sessions.Session.request")


@pytest.fixture
def sample_payload() -> dict[str, Any]:
    """Нова копія синтетичної відповіді NVD для кожного тесту."""
    with SAMPLE_PATH.open(encoding="utf-8") as file:
        return json.load(file)
