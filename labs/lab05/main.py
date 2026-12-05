"""Консольна програма ЛР №5: HTML-сторінки -> очищення -> зведення -> звіт.

Запуск:
    python -m labs.lab05.main --input-dir labs/lab05/data/variant_05 \
        --output-dir labs/lab05/results/run_01

Коди завершення: 0 — успіх, 1 — помилка даних, обчислення чи запису,
2 — неправильні аргументи або непідтримуваний номер варіанта.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pandas as pd

from labs.lab05.analysis import (
    VARIANT_SETTINGS,
    CalculationError,
    build_quality,
    build_summary,
    clean_records,
    correlation_report,
    group_summary,
    numpy_summary,
)
from labs.lab05.parsing import RAW_COLUMNS, PageStructureError, parse_page
from shared.student import VARIANT_NUMBER

PAGE_FILES = ("page_1.html", "page_2.html")
EXIT_OK = 0
EXIT_RUN_ERROR = 1
EXIT_USAGE_ERROR = 2


class RunError(Exception):
    """Помилка запуску; текст призначений для виведення користувачу."""


def build_parser() -> argparse.ArgumentParser:
    """Створює парсер аргументів командного рядка."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab05.main",
        description="Аналіз двох HTML-сторінок вимірювань свого варіанта.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--input-dir",
        required=True,
        type=Path,
        help="каталог із page_1.html та page_2.html",
    )
    parser.add_argument(
        "--output-dir",
        required=True,
        type=Path,
        help="новий або порожній каталог для результатів",
    )
    return parser


def _report_error(message: str) -> None:
    print(f"Помилка: {message}", file=sys.stderr)


def check_output_dir(output_dir: Path) -> None:
    """Каталог результатів має бути відсутнім або порожнім (без перезапису)."""
    if not output_dir.exists():
        return
    if not output_dir.is_dir():
        raise RunError(f"{output_dir} існує, але не є каталогом.")
    if any(output_dir.iterdir()):
        raise RunError(
            f"каталог результатів {output_dir} не порожній; оберіть новий або "
            "порожній каталог (попередні результати не перезаписуються)."
        )


def read_page(path: Path) -> str:
    """Читає UTF-8 файл сторінки; помилки читання стають RunError."""
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise RunError(f"файл не знайдено: {path}") from exc
    except UnicodeDecodeError as exc:
        raise RunError(f"файл {path} не є коректним UTF-8.") from exc
    except OSError as exc:
        raise RunError(f"не вдалося прочитати файл {path}.") from exc


def load_raw_table(input_dir: Path) -> pd.DataFrame:
    """Читає page_1.html та page_2.html у визначеному порядку й об'єднує записи."""
    records: list[dict[str, Any]] = []
    for name in PAGE_FILES:
        html = read_page(input_dir / name)
        try:
            records.extend(parse_page(html, name))
        except PageStructureError as exc:
            raise RunError(f"помилка структури сторінки: {exc}.") from exc
    return pd.DataFrame(records, columns=RAW_COLUMNS)


def dump_summary(summary: dict[str, Any]) -> str:
    """Серіалізує summary.json; NaN та нескінченності заборонені."""
    try:
        return json.dumps(summary, ensure_ascii=False, indent=2, allow_nan=False)
    except ValueError as exc:
        raise CalculationError("у підсумку є NaN або нескінченність") from exc


def write_outputs(
    output_dir: Path,
    tables: dict[str, pd.DataFrame],
    summary_text: str,
) -> None:
    """Записує чотири файли результатів (UTF-8, CSV без індексу pandas)."""
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        tables["clean"].to_csv(
            output_dir / "clean.csv",
            index=False,
            encoding="utf-8",
            date_format="%Y-%m-%d",
        )
        tables["rejected"].to_csv(
            output_dir / "rejected.csv", index=False, encoding="utf-8"
        )
        tables["group_summary"].to_csv(
            output_dir / "group_summary.csv", index=False, encoding="utf-8"
        )
        (output_dir / "summary.json").write_text(summary_text + "\n", encoding="utf-8")
    except OSError as exc:
        reason = exc.strerror or exc.__class__.__name__
        raise RunError(
            f"запис у {output_dir} не вдався ({reason}): результат неповний."
        ) from exc


def run(input_dir: Path, output_dir: Path, variant: int) -> None:
    """Повний цикл: читання й аналіз усіх даних, і лише потім запис файлів."""
    settings = VARIANT_SETTINGS[variant]
    check_output_dir(output_dir)
    raw = load_raw_table(input_dir)
    result = clean_records(raw)
    if result.clean.empty:
        raise RunError("після очищення не лишилося придатних рядків.")
    quality = build_quality(len(raw), result)
    table = group_summary(result.clean, settings.threshold)
    summary = build_summary(
        variant,
        settings.threshold,
        quality,
        numpy_summary(result.clean),
        correlation_report(result.clean),
    )
    summary_text = dump_summary(summary)
    tables = {
        "clean": result.clean,
        "rejected": result.rejected,
        "group_summary": table,
    }
    write_outputs(output_dir, tables, summary_text)


def main(argv: Sequence[str] | None = None) -> int:
    """Точка входу: повертає код завершення (0, 1 або 2)."""
    if VARIANT_NUMBER not in VARIANT_SETTINGS:
        _report_error(
            f"для варіанта {VARIANT_NUMBER} немає налаштувань; "
            f"підтримується: {', '.join(str(key) for key in VARIANT_SETTINGS)}."
        )
        return EXIT_USAGE_ERROR
    args = build_parser().parse_args(argv)
    try:
        run(args.input_dir, args.output_dir, VARIANT_NUMBER)
    except RunError as exc:
        _report_error(str(exc))
        return EXIT_RUN_ERROR
    except CalculationError as exc:
        _report_error(f"помилка обчислення: {exc}.")
        return EXIT_RUN_ERROR
    print(f"Готово: чотири файли результатів збережено у {args.output_dir}")
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
