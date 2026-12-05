"""Розбір HTML-сторінок із вимірюваннями у первинні записи.

Модуль не читає файлів і не аналізує числа: parse_page() отримує текст HTML
та назву джерела й повертає список словників (по одному на картку).
"""

from __future__ import annotations

from typing import Any

from bs4 import BeautifulSoup, Tag

CONTAINER_SELECTOR = "main#measurements"
CARD_SELECTOR = "main#measurements article.measurement"

RAW_COLUMNS = [
    "source_file",
    "card_index",
    "record_id",
    "observed_at",
    "group",
    "x",
    "y",
]


class PageStructureError(Exception):
    """Сторінка не має очікуваної структури: немає контейнера чи карток."""


def _attribute(element: Tag | None, name: str) -> str:
    """Значення атрибута; порожній рядок, якщо елемента чи атрибута немає."""
    if element is None:
        return ""
    value = element.get(name)
    return value if isinstance(value, str) else ""


def _field_text(card: Tag, selector: str) -> str:
    """Текст поля всередині картки без крайніх пробілів; "" якщо поля немає."""
    element = card.select_one(selector)
    if element is None:
        return ""
    return element.get_text(" ", strip=True)


def parse_page(html: str, source_file: str) -> list[dict[str, Any]]:
    """Повертає первинні записи всіх карток контейнера main#measurements.

    Поля збираються в межах однієї картки. Відсутнє поле дає порожній рядок.
    x та y лишаються рядками (десяткова кома й позначення пропуску зберігаються).
    Заголовок картки не використовується: ідентифікатором є атрибут data-id.
    Якщо контейнера чи карток немає, піднімається PageStructureError.
    """
    soup = BeautifulSoup(html, "html.parser")
    if soup.select_one(CONTAINER_SELECTOR) is None:
        raise PageStructureError(
            f"{source_file}: немає контейнера {CONTAINER_SELECTOR}"
        )
    cards = soup.select(CARD_SELECTOR)
    if not cards:
        raise PageStructureError(
            f"{source_file}: у контейнері немає карток measurement"
        )
    records: list[dict[str, Any]] = []
    for index, card in enumerate(cards, start=1):
        records.append(
            {
                "source_file": source_file,
                "card_index": index,
                "record_id": _attribute(card, "data-id"),
                "observed_at": _attribute(card.select_one("time"), "datetime"),
                "group": _field_text(card, ".group"),
                "x": _field_text(card, ".x"),
                "y": _field_text(card, ".y"),
            }
        )
    return records
