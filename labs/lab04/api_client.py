"""Клієнт NVD CVE API 2.0: заголовки та один GET-запит."""

from __future__ import annotations

import os
from typing import Any

import requests

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
REQUEST_TIMEOUT = (3.05, 10)  # (з'єднання, очікування читання) у секундах
EXPECTED_STATUS = 200


class UnexpectedStatusError(Exception):
    """Сервер повернув HTTP-статус, відмінний від очікуваного 200."""

    def __init__(self, status_code: int) -> None:
        super().__init__(f"Unexpected HTTP status: {status_code}")
        self.status_code = status_code


def build_headers() -> dict[str, str]:
    """Повертає заголовки запиту.

    Accept є завжди. Заголовок apiKey додається лише тоді, коли змінна
    середовища NVD_API_KEY містить непорожнє значення (крайні пробіли
    відкидаються). Змінна читається під час виклику, а не під час імпорту.
    """
    headers = {"Accept": "application/json"}
    api_key = os.getenv("NVD_API_KEY")
    if api_key is not None and api_key.strip():
        headers["apiKey"] = api_key.strip()
    return headers


def fetch_response(cve_id: str) -> Any:
    """Виконує один GET-запит до NVD CVE API 2.0 і повертає декодований JSON.

    Без автоматичних повторів і без перенаправлень; TLS-перевірка лишається
    ввімкненою (типова поведінка Requests). Мережеві винятки Requests,
    HTTPError і JSONDecodeError не перехоплюються: їх обробляє main().
    Статус, відмінний від 200 (наприклад, 3xx чи 204), дає
    UnexpectedStatusError. Семантичну перевірку даних виконує analysis.py.
    """
    response = requests.get(
        NVD_API_URL,
        params={"cveId": cve_id},
        headers=build_headers(),
        timeout=REQUEST_TIMEOUT,
        allow_redirects=False,
    )
    response.raise_for_status()
    if response.status_code != EXPECTED_STATUS:
        raise UnexpectedStatusError(response.status_code)
    return response.json()
