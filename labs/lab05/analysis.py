"""Очищення даних, групові зведення, числові характеристики та кореляція.

Модуль не читає файлів, не друкує і не звертається до мережі. Порушення
контракту обчислень піднімає CalculationError.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from datetime import date
from typing import Any

import numpy as np
import pandas as pd
from scipy import stats

VALID_GROUPS = ("group-1", "group-2", "group-3", "group-4")
MISSING_Y_MARK = "—"  # довге тире: дозволений пропуск у полі y
MIN_PAIRS = 3  # навчальне правило достатності для кореляції

CLEAN_COLUMNS = [
    "record_id",
    "observed_at",
    "group",
    "x",
    "y",
    "source_file",
    "card_index",
]
REJECTED_COLUMNS = [
    "source_file",
    "card_index",
    "record_id",
    "observed_at",
    "group",
    "x",
    "y",
    "reason",
]
SUMMARY_COLUMNS = [
    "group",
    "rows",
    "known_y",
    "missing_y",
    "mean_y",
    "median_y",
    "above_count",
]

_NUMBER_PATTERN = re.compile(r"-?[0-9]+(?:[.,][0-9]+)?")
_DATE_PATTERN = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_NOT_FINITE_TEXT = {
    "nan",
    "inf",
    "+inf",
    "-inf",
    "infinity",
    "+infinity",
    "-infinity",
}


@dataclass(frozen=True)
class VariantSettings:
    """Налаштування варіанта: предметна сфера, одиниці та поріг T для y."""

    domain: str
    x_label: str
    y_label: str
    threshold: int | float


# Реалізовано лише власний варіант (ЛР №5, варіант 5).
VARIANT_SETTINGS: dict[int, VariantSettings] = {
    5: VariantSettings(
        domain="Ринок праці: вакансія",
        x_label="Потрібний досвід, міс",
        y_label="Пропонована зарплата, тис. грн",
        threshold=50,
    ),
}


class CalculationError(Exception):
    """Помилка обчислення: невизначений чи нескінченний результат."""


@dataclass(frozen=True)
class CleanResult:
    """Результат очищення: чиста таблиця, відхилені рядки та кількість дублікатів."""

    clean: pd.DataFrame
    rejected: pd.DataFrame
    duplicate_count: int


def parse_number(text: str) -> float:
    """Перетворює текст на скінченне невід'ємне число.

    Дозволено десяткову кому або крапку; крайні пробіли відкидаються. Інший
    текст, NaN, нескінченність і від'ємні числа дають ValueError із причиною.
    """
    value = text.strip()
    if value.lower() in _NOT_FINITE_TEXT:
        raise ValueError("NaN або нескінченність")
    if _NUMBER_PATTERN.fullmatch(value) is None:
        raise ValueError("неправильний числовий текст")
    number = float(value.replace(",", "."))
    if not math.isfinite(number):
        raise ValueError("NaN або нескінченність")
    if number < 0:
        raise ValueError("від’ємне число")
    return number + 0.0  # -0 стає 0


def parse_date(text: str) -> date:
    """Реальна календарна дата точно у форматі YYYY-MM-DD, інакше ValueError."""
    if _DATE_PATTERN.fullmatch(text) is None:
        raise ValueError("дата має бути у форматі YYYY-MM-DD")
    try:
        return date.fromisoformat(text)
    except ValueError as exc:
        raise ValueError("неіснуюча календарна дата") from exc


def _text(record: dict[str, Any], key: str) -> str:
    value = record.get(key)
    return value if isinstance(value, str) else ""


def _validate_record(record: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    """Перевіряє один первинний рядок за правилами розділу 3.3.

    Повертає (значення, "") для придатного рядка або (None, причина).
    """
    record_id = _text(record, "record_id").strip()
    if not record_id:
        return None, "порожній record_id"
    try:
        observed_at = parse_date(_text(record, "observed_at"))
    except ValueError as exc:
        return None, f"observed_at: {exc}"
    group = _text(record, "group").strip()
    if group not in VALID_GROUPS:
        return None, "group: очікується одне зі значень group-1 – group-4"
    try:
        x = parse_number(_text(record, "x"))
    except ValueError as exc:
        return None, f"x: {exc}"
    y: float | None = None
    y_text = _text(record, "y").strip()
    if y_text not in ("", MISSING_Y_MARK):
        try:
            y = parse_number(y_text)
        except ValueError as exc:
            return None, f"y: {exc}"
    values = {
        "record_id": record_id,
        "observed_at": observed_at,
        "group": group,
        "x": x,
        "y": y,
    }
    return values, ""


def clean_records(raw: pd.DataFrame) -> CleanResult:
    """Застосовує правила очищення до первинної таблиці.

    Порядок: перевірка полів і чисел, відхилення непридатних рядків, потім
    видалення дублікатів за record_id серед придатних (лишається перша поява).
    У чистій таблиці x та y числові (пропущений y це NaN), observed_at це дата.
    """
    valid_rows: list[dict[str, Any]] = []
    rejected_rows: list[dict[str, Any]] = []
    for record in raw.to_dict("records"):
        values, reason = _validate_record(record)
        if values is None:
            rejected = {name: record.get(name, "") for name in REJECTED_COLUMNS[:-1]}
            rejected["reason"] = reason
            rejected_rows.append(rejected)
            continue
        values["source_file"] = record.get("source_file", "")
        values["card_index"] = record.get("card_index", 0)
        valid_rows.append(values)

    valid = pd.DataFrame(valid_rows, columns=CLEAN_COLUMNS)
    unique = valid.drop_duplicates(subset="record_id", keep="first")
    clean = unique.reset_index(drop=True).astype(
        {"x": "float64", "y": "float64", "card_index": "int64"}
    )
    clean["observed_at"] = pd.to_datetime(clean["observed_at"])
    rejected_table = pd.DataFrame(rejected_rows, columns=REJECTED_COLUMNS)
    return CleanResult(
        clean=clean,
        rejected=rejected_table,
        duplicate_count=len(valid) - len(unique),
    )


def build_quality(raw_count: int, result: CleanResult) -> dict[str, int]:
    """Показники якості та перевірка raw = rejected + duplicate + clean."""
    quality = {
        "raw_count": raw_count,
        "rejected_count": len(result.rejected),
        "duplicate_count": result.duplicate_count,
        "clean_count": len(result.clean),
        "missing_y_count": int(result.clean["y"].isna().sum()),
    }
    accounted = (
        quality["rejected_count"] + quality["duplicate_count"] + quality["clean_count"]
    )
    if accounted != raw_count:
        raise CalculationError(
            "raw_count не дорівнює rejected_count + duplicate_count + clean_count"
        )
    return quality


def group_summary(clean: pd.DataFrame, threshold: int | float) -> pd.DataFrame:
    """Зведення за групами; невідомі y пропускаються при підрахунку порога.

    rows рахує всі рядки групи, known_y лише відомі y. Для групи без відомих y
    середнє й медіана порожні (NaN), above_count дорівнює 0.
    """
    if clean.empty:
        return pd.DataFrame(columns=SUMMARY_COLUMNS)
    frame = clean.assign(reached=clean["y"] >= threshold)
    grouped = frame.groupby("group", sort=True)
    table = pd.DataFrame(
        {
            "rows": grouped["y"].size(),
            "known_y": grouped["y"].count(),
            "mean_y": grouped["y"].mean(),
            "median_y": grouped["y"].median(),
            "above_count": grouped["reached"].sum(),
        }
    )
    table["missing_y"] = table["rows"] - table["known_y"]
    table = table.reset_index()[SUMMARY_COLUMNS]
    counts = ["rows", "known_y", "missing_y", "above_count"]
    return table.astype({name: "int64" for name in counts})


def numpy_summary(clean: pd.DataFrame) -> dict[str, float | None]:
    """Середнє та стандартне відхилення (ddof=0) усіх відомих y.

    Без відомих y обидва значення None. NaN чи нескінченність дають
    CalculationError.
    """
    known = clean["y"].dropna().to_numpy(dtype=float)
    if known.size == 0:
        return {"mean_y": None, "std_y": None}
    with np.errstate(over="ignore", invalid="ignore"):
        mean = float(np.mean(known))
        std = float(np.std(known, ddof=0))
    if not (math.isfinite(mean) and math.isfinite(std)):
        raise CalculationError("середнє або стандартне відхилення не є скінченним")
    return {"mean_y": mean, "std_y": std}


def _is_constant(values: np.ndarray) -> bool:
    return bool(np.all(values == values[0]))


def pearson_summary(x: pd.Series, y: pd.Series) -> dict[str, Any]:
    """Кореляція Пірсона за повними парами (x, y) із тих самих рядків.

    Статуси: insufficient_data (менше трьох пар), constant_input (один зі
    стовпців сталий), ok. Кількість пар перевіряється раніше за сталість.
    """
    complete = x.notna() & y.notna()
    x_values = x[complete].to_numpy(dtype=float)
    y_values = y[complete].to_numpy(dtype=float)
    pairs = int(complete.sum())
    if pairs < MIN_PAIRS:
        return {"pairs": pairs, "r": None, "status": "insufficient_data"}
    if _is_constant(x_values) or _is_constant(y_values):
        return {"pairs": pairs, "r": None, "status": "constant_input"}
    r = float(stats.pearsonr(x_values, y_values).statistic)
    if not math.isfinite(r):
        raise CalculationError("коефіцієнт Пірсона не є скінченним числом")
    return {"pairs": pairs, "r": r, "status": "ok"}


def correlation_report(clean: pd.DataFrame) -> dict[str, Any]:
    """Кореляція для всього чистого набору та окремо для кожної групи."""
    by_group = {
        str(group): pearson_summary(part["x"], part["y"])
        for group, part in clean.groupby("group", sort=True)
    }
    return {"overall": pearson_summary(clean["x"], clean["y"]), "by_group": by_group}


def build_summary(
    variant: int,
    threshold: int | float,
    quality: dict[str, int],
    numpy_stats: dict[str, float | None],
    correlation: dict[str, Any],
) -> dict[str, Any]:
    """Збирає вміст summary.json (усі значення вже є числами Python чи None)."""
    return {
        "variant": variant,
        "threshold": threshold,
        "quality": quality,
        "numpy_summary": numpy_stats,
        "correlation": correlation,
    }
