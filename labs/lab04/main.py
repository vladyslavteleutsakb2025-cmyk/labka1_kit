"""Консольна утиліта: перегляд запису CVE в NVD за правилом варіанта.

Запуск: python -m labs.lab04.main --cve CVE-2099-10001 --input <файл.json>
Без --input виконується один GET-запит до NVD CVE API 2.0.
Коди завершення: 0 — звіт сформовано, 1 — помилка отримання, читання чи
перевірки даних, 2 — неправильні аргументи або номер варіанта.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import requests

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
MIN_VARIANT = 1
MAX_VARIANT = 15

EXIT_OK = 0
EXIT_DATA_ERROR = 1
EXIT_USAGE_ERROR = 2


class DataSourceError(Exception):
    """Помилка отримання чи читання даних; текст безпечний для виведення."""


def _cve_argument(value: str) -> str:
    """Перевіряє повний збіг ідентифікатора з CVE-[0-9]{4}-[0-9]{4,}."""
    if CVE_PATTERN.fullmatch(value) is None:
        raise argparse.ArgumentTypeError(
            "очікується ідентифікатор у форматі CVE-РРРР-NNNN "
            "(лише цифри 0-9, регістр має значення)"
        )
    return value


def build_parser() -> argparse.ArgumentParser:
    """Створює парсер аргументів командного рядка."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab04.main",
        description="Перегляд запису CVE в NVD та застосування правила варіанта.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--cve",
        required=True,
        type=_cve_argument,
        help="ідентифікатор CVE, наприклад CVE-2021-44228",
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="локальний JSON-файл у форматі відповіді NVD (без мережевих запитів)",
    )
    return parser


def load_response(path: str | Path) -> Any:
    """Читає UTF-8 JSON-файл із відповіддю NVD.

    OSError, UnicodeDecodeError і json.JSONDecodeError не перехоплюються:
    їх обробляє main().
    """
    text = Path(path).read_text(encoding="utf-8")
    return json.loads(text)


def _report_error(message: str) -> None:
    print(f"Помилка: {message}", file=sys.stderr)


def _is_valid_variant(variant: Any) -> bool:
    return (
        isinstance(variant, int)
        and not isinstance(variant, bool)
        and MIN_VARIANT <= variant <= MAX_VARIANT
    )


def _read_local(path: Path) -> Any:
    try:
        return load_response(path)
    except FileNotFoundError as exc:
        raise DataSourceError(f"файл не знайдено: {path}") from exc
    except OSError as exc:
        raise DataSourceError(f"не вдалося прочитати файл: {path}") from exc
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise DataSourceError(f"файл не є коректним UTF-8 JSON: {path}") from exc


def _fetch_remote(cve_id: str) -> Any:
    # Повідомлення навмисно не містять тексту винятків, заголовків і ключа.
    try:
        return api_client.fetch_response(cve_id)
    except requests.exceptions.JSONDecodeError as exc:
        raise DataSourceError("відповідь NVD API не є коректним JSON.") from exc
    except requests.exceptions.Timeout as exc:
        raise DataSourceError("перевищено таймаут очікування NVD API.") from exc
    except requests.exceptions.ConnectionError as exc:
        raise DataSourceError("не вдалося встановити з'єднання з NVD API.") from exc
    except api_client.UnexpectedStatusError as exc:
        raise DataSourceError(
            f"NVD API повернув неочікуваний HTTP-статус {exc.status_code}."
        ) from exc
    except requests.exceptions.HTTPError as exc:
        status = getattr(exc.response, "status_code", None)
        suffix = f" {status}" if isinstance(status, int) else ""
        message = f"NVD API повернув HTTP-помилку, статус{suffix}."
        raise DataSourceError(message) from exc
    except requests.exceptions.RequestException as exc:
        raise DataSourceError("помилка під час виконання запиту до NVD API.") from exc


def main(argv: Sequence[str] | None = None) -> int:
    """Точка входу: повертає код завершення (0, 1 або 2)."""
    if not _is_valid_variant(VARIANT_NUMBER):
        _report_error(
            "некоректний VARIANT_NUMBER у shared/student.py: "
            f"очікується ціле число від {MIN_VARIANT} до {MAX_VARIANT}."
        )
        return EXIT_USAGE_ERROR
    args = build_parser().parse_args(argv)

    try:
        if args.input is not None:
            payload = _read_local(args.input)
        else:
            payload = _fetch_remote(args.cve)
    except DataSourceError as exc:
        _report_error(str(exc))
        return EXIT_DATA_ERROR

    try:
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, VARIANT_NUMBER)
    except ValueError as exc:
        _report_error(f"відповідь не пройшла перевірку: {exc}.")
        return EXIT_DATA_ERROR

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
