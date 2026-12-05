"""Тести ЛР №5 (варіант 5, ринок праці): парсинг, очищення, аналіз і CLI."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import pytest

from labs.lab05 import analysis
from labs.lab05 import main as cli
from labs.lab05.parsing import RAW_COLUMNS, PageStructureError, parse_page

ROOT = Path(__file__).resolve().parents[3]
THRESHOLD = 50
MISSING = "—"
GROUP_RULE_TEXT = "group: очікується одне зі значень group-1 – group-4"


@pytest.fixture(autouse=True)
def variant_five(monkeypatch):
    """Фіксує варіант 5 у модулі main незалежно від shared/student.py."""
    monkeypatch.setattr(cli, "VARIANT_NUMBER", 5)


# ---------------------------------------------------------------------------
# Допоміжні функції: HTML, первинні рядки, набір файлів
# ---------------------------------------------------------------------------


def card_html(
    record_id: str | None = "V05-001",
    observed_at: str | None = "2026-10-19",
    group: str | None = "group-1",
    x: str | None = "12",
    y: str | None = "50,00",
    css_class: str = "measurement featured",
) -> str:
    """Картка за структурою завдання; None означає, що елемента немає."""
    id_attr = "" if record_id is None else f' data-id="{record_id}"'
    parts = [f'<article class="{css_class}"{id_attr}>']
    parts.append("<h2>Observation <span>1</span></h2>")
    if observed_at is not None:
        parts.append(f'<time datetime="{observed_at}">Date: {observed_at}</time>')
    if group is not None:
        parts.append(f'<span class="group"> {group} </span>')
    if x is not None:
        parts.append(f'<span class="x"> {x} </span>')
    if y is not None:
        parts.append(f'<span class="y"> {y} </span>')
    parts.append("</article>")
    return "".join(parts)


def page_html(cards: list[str], with_container: bool = True) -> str:
    """Сторінка зі службовим текстом, числом поза контейнером і карткою поза ним."""
    outside = card_html("OUTSIDE-1", css_class="measurement")
    inner = "".join(cards)
    body = f'<main id="measurements">{inner}</main>' if with_container else inner
    return (
        "<!DOCTYPE html><html><head><meta charset='utf-8'></head><body>"
        "<header><p>Службовий текст і число 999</p></header>"
        f"{body}<footer>{outside}</footer></body></html>"
    )


def raw_row(
    record_id: str = "R1",
    observed_at: str = "2026-10-19",
    group: str = "group-1",
    x: str = "1",
    y: str = "10",
    source_file: str = "page_1.html",
    card_index: int = 1,
) -> dict[str, Any]:
    return {
        "source_file": source_file,
        "card_index": card_index,
        "record_id": record_id,
        "observed_at": observed_at,
        "group": group,
        "x": x,
        "y": y,
    }


def raw_table(*rows: dict[str, Any]) -> pd.DataFrame:
    return pd.DataFrame(list(rows), columns=RAW_COLUMNS)


def write_input(tmp_path: Path, page_1: str, page_2: str) -> Path:
    input_dir = tmp_path / "input"
    input_dir.mkdir()
    (input_dir / "page_1.html").write_text(page_1, encoding="utf-8")
    (input_dir / "page_2.html").write_text(page_2, encoding="utf-8")
    return input_dir


def stand_in_cards() -> tuple[list[str], list[str]]:
    """Синтетичний набір за контрольними кількостями розділу 6.1: 40/4/2/34.

    Це власний тестовий набір, а не дані архіву варіанта.
    """
    groups = {
        "group-1": (
            ["0", "3", "6", "12", "18", "24", "30", "36", "48"],
            ["38,5", "41", "44,5", "47", MISSING, "53,5", "58", "62", "70"],
        ),
        "group-2": (
            ["1", "2", "4", "8", "12", "16", "20", "24", "36"],
            ["36", "39,5", "42", "45", "", "52", "57,5", "61", "66"],
        ),
        "group-3": (
            ["6", "12", "18", "24", "30", "36", "42", "48"],
            ["40", "44", "49,5", "50", "51", "55", "63", "72"],
        ),
        "group-4": (
            ["12"] * 8,
            ["34", "37", "43,5", "46", "50", "54", "59", "68"],
        ),
    }
    cards: dict[str, list[str]] = {}
    number = 0
    for group, (xs, ys) in groups.items():
        cards[group] = []
        for x, y in zip(xs, ys, strict=True):
            number += 1
            day = number % 28 + 1
            cards[group].append(
                card_html(f"V05-{number:03d}", f"2026-10-{day:02d}", group, x, y)
            )
    page_1 = cards["group-1"] + cards["group-2"]
    page_1.append(card_html("V05-R01", "2026-10-02", "group-1", "5", "abc"))
    page_1.append(card_html("V05-R02", "2026-10-03", "group-2", "-5", "40"))
    page_2 = cards["group-3"] + cards["group-4"]
    page_2.append(card_html("V05-003", "2026-10-04", "group-1", "6", "99"))
    page_2.append(card_html("V05-020", "2026-10-05", "group-3", "12", "98"))
    page_2.append(card_html("V05-R03", "2026-02-30", "group-3", "5", "40"))
    page_2.append(card_html("V05-R04", "2026-10-06", "group-9", "5", "40"))
    return page_1, page_2


@pytest.fixture
def stand_in_input(tmp_path) -> Path:
    page_1, page_2 = stand_in_cards()
    return write_input(tmp_path, page_html(page_1), page_html(page_2))


# ---------------------------------------------------------------------------
# Розбір HTML (завдання 1)
# ---------------------------------------------------------------------------


def test_parse_page_extracts_fields_of_a_card():
    html = page_html([card_html("V05-007", "2026-10-21", "group-3", "3,5", MISSING)])

    records = parse_page(html, "page_1.html")

    assert records == [
        {
            "source_file": "page_1.html",
            "card_index": 1,
            "record_id": "V05-007",
            "observed_at": "2026-10-21",
            "group": "group-3",
            "x": "3,5",
            "y": MISSING,
        }
    ]


def test_parse_page_skips_elements_outside_the_container():
    inside = card_html("IN-1")
    note = '<article class="note" data-id="NOTE-1"><span class="x">1</span></article>'

    records = parse_page(page_html([inside, note]), "page_2.html")

    assert [record["record_id"] for record in records] == ["IN-1"]


def test_parse_page_numbers_cards_from_one_in_document_order():
    cards = [card_html("A"), card_html("B"), card_html("C")]

    records = parse_page(page_html(cards), "page_1.html")

    assert [(r["card_index"], r["record_id"]) for r in records] == [
        (1, "A"),
        (2, "B"),
        (3, "C"),
    ]


def test_parse_page_takes_id_from_attribute_not_from_title():
    records = parse_page(page_html([card_html("V05-042")]), "page_1.html")

    assert records[0]["record_id"] == "V05-042"
    assert "Observation" not in records[0]["record_id"]


def test_parse_page_strips_spaces_of_text_fields_and_keeps_decimal_comma():
    html = page_html([card_html("A", group="group-2", x=" 7,25 ", y="  52,50  ")])

    record = parse_page(html, "page_1.html")[0]

    assert (record["group"], record["x"], record["y"]) == ("group-2", "7,25", "52,50")


def test_parse_page_gives_empty_strings_for_missing_elements():
    html = page_html([card_html(None, None, None, None, None)])

    record = parse_page(html, "page_1.html")[0]

    assert record == {
        "source_file": "page_1.html",
        "card_index": 1,
        "record_id": "",
        "observed_at": "",
        "group": "",
        "x": "",
        "y": "",
    }


def test_parse_page_keeps_fields_of_neighbour_cards_apart():
    first = card_html("A", y=None)
    second = card_html("B", y="61")

    records = parse_page(page_html([first, second]), "page_1.html")

    assert [record["y"] for record in records] == ["", "61"]


@pytest.mark.parametrize(
    "html",
    [
        pytest.param("<html><body><div></div></body></html>", id="no-container"),
        pytest.param(page_html([], with_container=True), id="empty-container"),
        pytest.param(
            "<main id='other'>" + card_html("A") + "</main>", id="wrong-container"
        ),
        pytest.param(card_html("A"), id="cards-without-container"),
    ],
)
def test_parse_page_reports_structure_errors(html):
    with pytest.raises(PageStructureError):
        parse_page(html, "page_1.html")


# ---------------------------------------------------------------------------
# Числа та дати
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text, expected",
    [
        ("12,5", 12.5),
        ("12.5", 12.5),
        (" 7 ", 7.0),
        ("0", 0.0),
        ("0,0", 0.0),
        ("1000", 1000.0),
        ("52,50", 52.5),
        ("123456789,125", 123456789.125),
    ],
)
def test_parse_number_accepts_decimal_comma_or_dot_and_zero(text, expected):
    assert analysis.parse_number(text) == pytest.approx(expected)


@pytest.mark.parametrize(
    "text, reason",
    [
        ("abc", "неправильний числовий текст"),
        ("", "неправильний числовий текст"),
        (MISSING, "неправильний числовий текст"),
        ("1,2,3", "неправильний числовий текст"),
        ("1e3", "неправильний числовий текст"),
        ("1_000", "неправильний числовий текст"),
        ("12 5", "неправильний числовий текст"),
        ("+5", "неправильний числовий текст"),
        (".5", "неправильний числовий текст"),
        ("5.", "неправильний числовий текст"),
        ("٣", "неправильний числовий текст"),
        ("-1", "від’ємне число"),
        ("-0,5", "від’ємне число"),
        ("nan", "NaN або нескінченність"),
        ("NaN", "NaN або нескінченність"),
        ("inf", "NaN або нескінченність"),
        ("-inf", "NaN або нескінченність"),
        ("Infinity", "NaN або нескінченність"),
        ("9" * 400, "NaN або нескінченність"),
    ],
)
def test_parse_number_rejects_bad_negative_and_non_finite_text(text, reason):
    with pytest.raises(ValueError) as exc_info:
        analysis.parse_number(text)

    assert str(exc_info.value) == reason


@pytest.mark.parametrize("text", ["2026-10-19", "2024-02-29", "2026-12-31"])
def test_parse_date_accepts_real_dates(text):
    assert analysis.parse_date(text).isoformat() == text


@pytest.mark.parametrize(
    "text, reason",
    [
        ("2026-02-30", "неіснуюча календарна дата"),
        ("2025-02-29", "неіснуюча календарна дата"),
        ("2026-13-01", "неіснуюча календарна дата"),
        ("0000-01-01", "неіснуюча календарна дата"),
        ("19.10.2026", "дата має бути у форматі YYYY-MM-DD"),
        ("2026-1-5", "дата має бути у форматі YYYY-MM-DD"),
        ("20261019", "дата має бути у форматі YYYY-MM-DD"),
        ("2026-10-19 ", "дата має бути у форматі YYYY-MM-DD"),
        ("2026-10-19T10:00", "дата має бути у форматі YYYY-MM-DD"),
        ("", "дата має бути у форматі YYYY-MM-DD"),
    ],
)
def test_parse_date_rejects_wrong_format_and_impossible_dates(text, reason):
    with pytest.raises(ValueError) as exc_info:
        analysis.parse_date(text)

    assert str(exc_info.value) == reason


# ---------------------------------------------------------------------------
# Очищення (завдання 2)
# ---------------------------------------------------------------------------


def test_clean_converts_decimal_comma_and_types():
    raw = raw_table(raw_row("A", x="3,5", y="52,25"))

    clean = analysis.clean_records(raw).clean

    assert clean.loc[0, "x"] == pytest.approx(3.5)
    assert clean.loc[0, "y"] == pytest.approx(52.25)
    assert clean["x"].dtype == "float64"
    assert clean["y"].dtype == "float64"
    assert clean.loc[0, "observed_at"] == pd.Timestamp("2026-10-19")


@pytest.mark.parametrize("y_text", ["", MISSING, "  " + MISSING + " "])
def test_missing_y_is_allowed_and_row_is_kept(y_text):
    result = analysis.clean_records(raw_table(raw_row("A", y=y_text)))

    assert len(result.clean) == 1
    assert len(result.rejected) == 0
    assert bool(np.isnan(result.clean.loc[0, "y"]))


def test_zero_is_a_known_value_not_a_missing_one():
    result = analysis.clean_records(raw_table(raw_row("A", x="0", y="0")))

    assert result.clean.loc[0, "x"] == 0.0
    assert result.clean.loc[0, "y"] == 0.0
    assert int(result.clean["y"].isna().sum()) == 0


@pytest.mark.parametrize(
    "changes, reason",
    [
        pytest.param({"record_id": ""}, "порожній record_id", id="empty-id"),
        pytest.param({"record_id": "   "}, "порожній record_id", id="blank-id"),
        pytest.param(
            {"observed_at": "2026-02-30"},
            "observed_at: неіснуюча календарна дата",
            id="impossible-date",
        ),
        pytest.param(
            {"observed_at": ""},
            "observed_at: дата має бути у форматі YYYY-MM-DD",
            id="missing-date",
        ),
        pytest.param({"group": "group-5"}, GROUP_RULE_TEXT, id="unknown-group"),
        pytest.param({"group": "Group-1"}, GROUP_RULE_TEXT, id="group-case"),
        pytest.param({"group": ""}, GROUP_RULE_TEXT, id="missing-group"),
        pytest.param({"x": ""}, "x: неправильний числовий текст", id="missing-x"),
        pytest.param({"x": MISSING}, "x: неправильний числовий текст", id="dash-x"),
        pytest.param({"x": "abc"}, "x: неправильний числовий текст", id="bad-x"),
        pytest.param({"x": "-3"}, "x: від’ємне число", id="negative-x"),
        pytest.param({"x": "nan"}, "x: NaN або нескінченність", id="nan-x"),
        pytest.param({"y": "abc"}, "y: неправильний числовий текст", id="bad-y"),
        pytest.param({"y": "-1"}, "y: від’ємне число", id="negative-y"),
        pytest.param({"y": "inf"}, "y: NaN або нескінченність", id="infinite-y"),
    ],
)
def test_invalid_rows_are_rejected_with_a_concrete_reason(changes, reason):
    first = raw_row(**{"record_id": "A", **changes})
    raw = raw_table(first, raw_row("B", card_index=2))

    result = analysis.clean_records(raw)

    assert result.rejected["reason"].tolist() == [reason]
    assert result.rejected["card_index"].tolist() == [1]
    assert result.clean["record_id"].tolist() == ["B"]


def test_rejected_row_keeps_primary_fields_as_they_were():
    raw = raw_table(
        raw_row("A", x="7,5", y="abc", source_file="page_2.html", card_index=4)
    )

    rejected = analysis.clean_records(raw).rejected

    assert rejected.to_dict("records") == [
        {
            "source_file": "page_2.html",
            "card_index": 4,
            "record_id": "A",
            "observed_at": "2026-10-19",
            "group": "group-1",
            "x": "7,5",
            "y": "abc",
            "reason": "y: неправильний числовий текст",
        }
    ]


def test_duplicates_keep_first_valid_row_and_are_counted_separately():
    raw = raw_table(
        raw_row("A", y="10", source_file="page_1.html", card_index=1),
        raw_row("B", y="20", source_file="page_1.html", card_index=2),
        raw_row("A", y="99", source_file="page_2.html", card_index=1),
        raw_row("A", y="98", source_file="page_2.html", card_index=2),
    )

    result = analysis.clean_records(raw)

    assert result.duplicate_count == 2
    assert result.clean["record_id"].tolist() == ["A", "B"]
    assert result.clean["y"].tolist() == [10.0, 20.0]
    assert result.clean.loc[0, "source_file"] == "page_1.html"
    assert result.clean.loc[0, "card_index"] == 1
    assert len(result.rejected) == 0


def test_duplicate_of_an_invalid_row_is_not_a_duplicate():
    raw = raw_table(
        raw_row("A", y="abc", card_index=1),
        raw_row("A", y="40", source_file="page_2.html", card_index=2),
    )

    result = analysis.clean_records(raw)

    assert result.duplicate_count == 0
    assert result.rejected["card_index"].tolist() == [1]
    assert result.clean["y"].tolist() == [40.0]
    assert result.clean.loc[0, "source_file"] == "page_2.html"


def test_duplicate_key_ignores_source_file_and_surrounding_spaces():
    raw = raw_table(
        raw_row(" A ", source_file="page_1.html"),
        raw_row("A", source_file="page_2.html"),
    )

    result = analysis.clean_records(raw)

    assert result.duplicate_count == 1
    assert result.clean["record_id"].tolist() == ["A"]


def test_clean_with_no_rows_keeps_columns_and_types():
    result = analysis.clean_records(raw_table(raw_row("A", y="abc")))

    assert result.clean.empty
    assert list(result.clean.columns) == analysis.CLEAN_COLUMNS
    assert result.clean["x"].dtype == "float64"
    assert list(result.rejected.columns) == analysis.REJECTED_COLUMNS


def test_quality_counts_add_up():
    raw = raw_table(
        raw_row("A", y=""),
        raw_row("B", y="abc"),
        raw_row("A", y="40"),
        raw_row("C", y="41"),
    )

    result = analysis.clean_records(raw)
    quality = analysis.build_quality(len(raw), result)

    assert quality == {
        "raw_count": 4,
        "rejected_count": 1,
        "duplicate_count": 1,
        "clean_count": 2,
        "missing_y_count": 1,
    }


def test_quality_check_detects_inconsistent_counts():
    result = analysis.clean_records(raw_table(raw_row("A")))

    with pytest.raises(analysis.CalculationError):
        analysis.build_quality(5, result)


# ---------------------------------------------------------------------------
# Контрольний приклад розділу 6.2 та групові зведення (завдання 3)
# ---------------------------------------------------------------------------


@pytest.fixture
def control_example() -> pd.DataFrame:
    """Три рядки однієї групи: x = [1, 2, 3], y = [10, None, 30]."""
    raw = raw_table(
        raw_row("C1", x="1", y="10", card_index=1),
        raw_row("C2", x="2", y="", card_index=2),
        raw_row("C3", x="3", y="30", card_index=3),
    )
    return analysis.clean_records(raw).clean


def test_control_example_group_summary(control_example):
    table = analysis.group_summary(control_example, 30)

    assert table.to_dict("records") == [
        {
            "group": "group-1",
            "rows": 3,
            "known_y": 2,
            "missing_y": 1,
            "mean_y": 20.0,
            "median_y": 20.0,
            "above_count": 1,
        }
    ]


def test_control_example_numpy_summary(control_example):
    assert analysis.numpy_summary(control_example) == {"mean_y": 20.0, "std_y": 10.0}


def test_control_example_correlation_is_insufficient_data(control_example):
    report = analysis.correlation_report(control_example)

    expected = {"pairs": 2, "r": None, "status": "insufficient_data"}
    assert report == {"overall": expected, "by_group": {"group-1": expected}}


def test_control_example_summary_json_structure(control_example):
    summary = analysis.build_summary(
        1,
        30,
        {
            "raw_count": 3,
            "rejected_count": 0,
            "duplicate_count": 0,
            "clean_count": 3,
            "missing_y_count": 1,
        },
        analysis.numpy_summary(control_example),
        analysis.correlation_report(control_example),
    )

    assert json.loads(cli.dump_summary(summary)) == {
        "variant": 1,
        "threshold": 30,
        "quality": {
            "raw_count": 3,
            "rejected_count": 0,
            "duplicate_count": 0,
            "clean_count": 3,
            "missing_y_count": 1,
        },
        "numpy_summary": {"mean_y": 20.0, "std_y": 10.0},
        "correlation": {
            "overall": {"pairs": 2, "r": None, "status": "insufficient_data"},
            "by_group": {
                "group-1": {"pairs": 2, "r": None, "status": "insufficient_data"}
            },
        },
    }


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), float("-inf")])
def test_dump_summary_refuses_nan_and_infinity(bad):
    summary = analysis.build_summary(5, 50, {}, {"mean_y": bad, "std_y": 1.0}, {})

    with pytest.raises(analysis.CalculationError):
        cli.dump_summary(summary)


def test_missing_y_is_not_replaced_by_zero(control_example):
    # Якби пропуск став нулем, середнє було б 13.33..., а не 20.
    mean = analysis.numpy_summary(control_example)["mean_y"]

    assert mean == pytest.approx(20.0)
    assert mean != pytest.approx(40 / 3)


@pytest.mark.parametrize(
    "threshold, expected_above",
    [(29.9, 1), (30, 1), (30.1, 0)],
)
def test_threshold_is_inclusive(control_example, threshold, expected_above):
    table = analysis.group_summary(control_example, threshold)

    assert table.loc[0, "above_count"] == expected_above


def test_group_without_known_y_has_empty_mean_and_median_and_zero_above():
    raw = raw_table(
        raw_row("A", group="group-2", x="1", y=""),
        raw_row("B", group="group-2", x="2", y=MISSING),
        raw_row("C", group="group-1", x="3", y="60"),
    )

    table = analysis.group_summary(analysis.clean_records(raw).clean, THRESHOLD)

    empty = table[table["group"] == "group-2"].iloc[0]
    assert (empty["rows"], empty["known_y"], empty["missing_y"]) == (2, 0, 2)
    assert bool(np.isnan(empty["mean_y"]))
    assert bool(np.isnan(empty["median_y"]))
    assert empty["above_count"] == 0


def test_group_summary_is_sorted_by_group_ascending():
    raw = raw_table(
        raw_row("A", group="group-3"),
        raw_row("B", group="group-1"),
        raw_row("C", group="group-2"),
    )

    table = analysis.group_summary(analysis.clean_records(raw).clean, THRESHOLD)

    assert table["group"].tolist() == ["group-1", "group-2", "group-3"]
    assert list(table.columns) == analysis.SUMMARY_COLUMNS


def test_numpy_summary_uses_ddof_zero():
    clean = analysis.clean_records(
        raw_table(*[raw_row(f"R{i}", y=str(i * 2)) for i in (1, 2, 3, 4)])
    ).clean

    result = analysis.numpy_summary(clean)

    assert result["mean_y"] == pytest.approx(5.0)
    assert result["std_y"] == pytest.approx(2.23606797749979)
    assert result["std_y"] != pytest.approx(2.581988897471611)  # це ddof=1


def test_numpy_summary_without_known_y_gives_none():
    clean = analysis.clean_records(raw_table(raw_row("A", y=""))).clean

    assert analysis.numpy_summary(clean) == {"mean_y": None, "std_y": None}


def test_numpy_summary_overflow_is_a_calculation_error():
    clean = analysis.clean_records(
        raw_table(raw_row("A", y="9" * 308), raw_row("B", y="9" * 308))
    ).clean

    with pytest.raises(analysis.CalculationError):
        analysis.numpy_summary(clean)


# ---------------------------------------------------------------------------
# Кореляція (завдання 4)
# ---------------------------------------------------------------------------


def series(values: list[float | None]) -> pd.Series:
    return pd.Series(values, dtype="float64")


def test_pearson_for_opposite_pairs_is_minus_one():
    result = analysis.pearson_summary(series([1, 2, 3]), series([3, 2, 1]))

    assert result["status"] == "ok"
    assert result["pairs"] == 3
    assert result["r"] == pytest.approx(-1.0)


def test_pearson_for_straight_line_is_one():
    result = analysis.pearson_summary(series([1, 2, 3, 4]), series([10, 20, 30, 40]))

    assert result["r"] == pytest.approx(1.0)


def test_pearson_uses_complete_pairs_from_the_same_rows():
    # Повні пари: (1, 2), (3, 6), (4, 8): точна пряма y = 2x, тож r = 1.
    # Окреме видалення пропуску зсунуло б пари й дало б інше значення.
    result = analysis.pearson_summary(series([1, 2, 3, 4]), series([2, None, 6, 8]))

    assert result["pairs"] == 3
    assert result["r"] == pytest.approx(1.0)


@pytest.mark.parametrize("pairs", [0, 1, 2])
def test_pearson_with_fewer_than_three_pairs_is_insufficient_data(pairs):
    values = [float(i) for i in range(pairs)]

    result = analysis.pearson_summary(series(values), series(values))

    assert result == {"pairs": pairs, "r": None, "status": "insufficient_data"}


def test_pair_count_is_checked_before_constancy():
    result = analysis.pearson_summary(series([5, 5]), series([1, 2]))

    assert result["status"] == "insufficient_data"


@pytest.mark.parametrize(
    "x, y",
    [
        pytest.param([4, 4, 4], [1, 2, 3], id="constant-x"),
        pytest.param([1, 2, 3], [7, 7, 7], id="constant-y"),
        pytest.param([4, 4, 4, 4], [1, None, 3, 5], id="constant-x-with-gap"),
    ],
)
def test_constant_column_gives_constant_input(x, y):
    result = analysis.pearson_summary(series(x), series(y))

    assert result["status"] == "constant_input"
    assert result["r"] is None


def test_non_finite_pearson_result_is_a_calculation_error(monkeypatch):
    class Broken:
        statistic = float("nan")

    monkeypatch.setattr(analysis.stats, "pearsonr", lambda x, y: Broken())

    with pytest.raises(analysis.CalculationError):
        analysis.pearson_summary(series([1, 2, 3]), series([1, 3, 2]))


def test_correlation_report_has_overall_and_each_group():
    raw = raw_table(
        raw_row("A1", group="group-1", x="1", y="3"),
        raw_row("A2", group="group-1", x="2", y="2"),
        raw_row("A3", group="group-1", x="3", y="1"),
        raw_row("B1", group="group-2", x="5", y="1"),
        raw_row("B2", group="group-2", x="5", y="2"),
        raw_row("B3", group="group-2", x="5", y="3"),
    )

    report = analysis.correlation_report(analysis.clean_records(raw).clean)

    assert report["overall"]["pairs"] == 6
    assert report["by_group"]["group-1"] == {
        "pairs": 3,
        "r": pytest.approx(-1.0),
        "status": "ok",
    }
    assert report["by_group"]["group-2"] == {
        "pairs": 3,
        "r": None,
        "status": "constant_input",
    }


# ---------------------------------------------------------------------------
# Командний рядок і запуск (завдання 5)
# ---------------------------------------------------------------------------


def run_cli(input_dir: Path, output_dir: Path) -> int:
    return cli.main(["--input-dir", str(input_dir), "--output-dir", str(output_dir)])


def test_full_run_on_stand_in_data_gives_control_counts(
    stand_in_input, tmp_path, capsys
):
    output_dir = tmp_path / "results" / "run_01"

    code = run_cli(stand_in_input, output_dir)

    captured = capsys.readouterr()
    assert code == 0
    assert captured.err == ""
    assert "Готово" in captured.out
    names = sorted(path.name for path in output_dir.iterdir())
    assert names == ["clean.csv", "group_summary.csv", "rejected.csv", "summary.json"]

    summary = json.loads((output_dir / "summary.json").read_text(encoding="utf-8"))
    assert summary["variant"] == 5
    assert summary["threshold"] == 50
    assert summary["quality"] == {
        "raw_count": 40,
        "rejected_count": 4,
        "duplicate_count": 2,
        "clean_count": 34,
        "missing_y_count": 2,
    }
    assert summary["correlation"]["overall"]["pairs"] == 32
    assert summary["correlation"]["overall"]["status"] == "ok"
    by_group = summary["correlation"]["by_group"]
    assert {name: by_group[name]["pairs"] for name in by_group} == {
        "group-1": 8,
        "group-2": 8,
        "group-3": 8,
        "group-4": 8,
    }
    assert by_group["group-4"] == {"pairs": 8, "r": None, "status": "constant_input"}
    assert by_group["group-1"]["status"] == "ok"


def test_group_summary_file_on_stand_in_data(stand_in_input, tmp_path):
    output_dir = tmp_path / "out"
    run_cli(stand_in_input, output_dir)

    table = pd.read_csv(output_dir / "group_summary.csv")

    assert table["group"].tolist() == ["group-1", "group-2", "group-3", "group-4"]
    assert table["rows"].tolist() == [9, 9, 8, 8]
    assert table["known_y"].tolist() == [8, 8, 8, 8]
    assert table["missing_y"].tolist() == [1, 1, 0, 0]
    assert table["above_count"].tolist() == [4, 4, 5, 4]
    means = [51.8125, 49.875, 53.0625, 48.9375]
    assert table["mean_y"].tolist() == pytest.approx(means)
    assert table["median_y"].tolist() == pytest.approx([50.25, 48.5, 50.5, 48.0])


def test_overall_statistics_on_stand_in_data(stand_in_input, tmp_path):
    output_dir = tmp_path / "out"
    run_cli(stand_in_input, output_dir)

    summary = json.loads((output_dir / "summary.json").read_text(encoding="utf-8"))

    # Очікувані значення обчислено окремо стандартною бібліотекою statistics.
    numpy_part = summary["numpy_summary"]
    assert numpy_part["mean_y"] == pytest.approx(50.921875)
    assert numpy_part["std_y"] == pytest.approx(10.304056676104562)
    overall = summary["correlation"]["overall"]
    assert overall["r"] == pytest.approx(0.8044144503959506)
    by_group = summary["correlation"]["by_group"]
    assert by_group["group-1"]["r"] == pytest.approx(0.9977562732992769)
    assert by_group["group-2"]["r"] == pytest.approx(0.9829313743272681)
    assert by_group["group-3"]["r"] == pytest.approx(0.9542241129118099)


def test_clean_and_rejected_files_on_stand_in_data(stand_in_input, tmp_path):
    output_dir = tmp_path / "out"
    run_cli(stand_in_input, output_dir)

    clean = pd.read_csv(output_dir / "clean.csv")
    rejected = pd.read_csv(output_dir / "rejected.csv")

    assert list(clean.columns) == analysis.CLEAN_COLUMNS
    assert len(clean) == 34
    kept = clean[clean["record_id"] == "V05-003"].iloc[0]
    origin = (kept["y"], kept["source_file"], kept["card_index"])
    assert origin == (44.5, "page_1.html", 3)
    assert clean["y"].isna().sum() == 2
    assert clean["observed_at"].str.fullmatch(r"\d{4}-\d{2}-\d{2}").all()
    assert list(rejected.columns) == analysis.REJECTED_COLUMNS
    assert rejected["reason"].tolist() == [
        "y: неправильний числовий текст",
        "x: від’ємне число",
        "observed_at: неіснуюча календарна дата",
        GROUP_RULE_TEXT,
    ]


def test_csv_files_are_utf8_without_pandas_index(stand_in_input, tmp_path):
    output_dir = tmp_path / "out"
    run_cli(stand_in_input, output_dir)

    header = (output_dir / "clean.csv").read_text(encoding="utf-8").splitlines()[0]
    summary_header = (output_dir / "group_summary.csv").read_text(encoding="utf-8")

    assert header == "record_id,observed_at,group,x,y,source_file,card_index"
    assert summary_header.splitlines()[0] == (
        "group,rows,known_y,missing_y,mean_y,median_y,above_count"
    )


def test_missing_y_is_an_empty_cell_in_clean_csv(stand_in_input, tmp_path):
    output_dir = tmp_path / "out"
    run_cli(stand_in_input, output_dir)

    lines = (output_dir / "clean.csv").read_text(encoding="utf-8").splitlines()
    row = next(line for line in lines if line.startswith("V05-005,"))

    assert row.split(",")[4] == ""


def test_summary_json_has_no_nan_literals(stand_in_input, tmp_path):
    output_dir = tmp_path / "out"
    run_cli(stand_in_input, output_dir)

    text = (output_dir / "summary.json").read_text(encoding="utf-8")

    assert "NaN" not in text
    assert "Infinity" not in text


def test_rejected_csv_has_headers_even_when_empty(tmp_path):
    cards = [card_html(f"R{i}", y=str(40 + i)) for i in range(3)]
    other = [card_html(f"S{i}", y=str(50 + i)) for i in range(3)]
    input_dir = write_input(tmp_path, page_html(cards), page_html(other))
    output_dir = tmp_path / "out"

    code = run_cli(input_dir, output_dir)

    assert code == 0
    lines = (output_dir / "rejected.csv").read_text(encoding="utf-8").splitlines()
    assert lines == ["source_file,card_index,record_id,observed_at,group,x,y,reason"]


def test_missing_output_directory_is_created(stand_in_input, tmp_path):
    output_dir = tmp_path / "a" / "b" / "run"

    assert run_cli(stand_in_input, output_dir) == 0
    assert (output_dir / "summary.json").is_file()


def test_empty_existing_output_directory_is_allowed(stand_in_input, tmp_path):
    output_dir = tmp_path / "empty"
    output_dir.mkdir()

    assert run_cli(stand_in_input, output_dir) == 0


def test_non_empty_output_directory_is_not_overwritten(
    stand_in_input, tmp_path, capsys
):
    output_dir = tmp_path / "old"
    output_dir.mkdir()
    previous = output_dir / "summary.json"
    previous.write_text("попередній результат", encoding="utf-8")

    code = run_cli(stand_in_input, output_dir)

    captured = capsys.readouterr()
    assert code == 1
    assert "не порожній" in captured.err
    assert str(output_dir) in captured.err
    assert captured.out == ""
    assert previous.read_text(encoding="utf-8") == "попередній результат"
    assert [path.name for path in output_dir.iterdir()] == ["summary.json"]


def test_output_path_that_is_a_file_is_an_error(stand_in_input, tmp_path, capsys):
    target = tmp_path / "file.txt"
    target.write_text("x", encoding="utf-8")

    code = run_cli(stand_in_input, target)

    assert code == 1
    assert "не є каталогом" in capsys.readouterr().err


@pytest.mark.parametrize("missing", ["page_1.html", "page_2.html"])
def test_missing_input_file_gives_error_and_no_results(
    stand_in_input, tmp_path, capsys, missing
):
    (stand_in_input / missing).unlink()
    output_dir = tmp_path / "out"

    code = run_cli(stand_in_input, output_dir)

    captured = capsys.readouterr()
    assert code == 1
    assert "файл не знайдено" in captured.err
    assert missing in captured.err
    assert "Traceback" not in captured.err
    assert captured.out == ""
    assert not output_dir.exists()


def test_invalid_utf8_gives_error_and_no_results(stand_in_input, tmp_path, capsys):
    (stand_in_input / "page_2.html").write_bytes(b"<main id='measurements'>\xff\xfe")
    output_dir = tmp_path / "out"

    code = run_cli(stand_in_input, output_dir)

    captured = capsys.readouterr()
    assert code == 1
    assert "UTF-8" in captured.err
    assert not output_dir.exists()


@pytest.mark.parametrize(
    "html",
    [
        pytest.param("<html><body><p>немає даних</p></body></html>", id="no-main"),
        pytest.param("<main id='measurements'><p>порожньо</p></main>", id="no-cards"),
    ],
)
def test_wrong_page_structure_gives_error_and_no_results(
    stand_in_input, tmp_path, capsys, html
):
    (stand_in_input / "page_2.html").write_text(html, encoding="utf-8")
    output_dir = tmp_path / "out"

    code = run_cli(stand_in_input, output_dir)

    captured = capsys.readouterr()
    assert code == 1
    assert "структури сторінки" in captured.err
    assert "page_2.html" in captured.err
    assert not output_dir.exists()


def test_no_valid_rows_after_cleaning_gives_error(tmp_path, capsys):
    bad = [card_html(f"B{i}", y="abc") for i in range(3)]
    input_dir = write_input(tmp_path, page_html(bad), page_html(bad))
    output_dir = tmp_path / "out"

    code = run_cli(input_dir, output_dir)

    captured = capsys.readouterr()
    assert code == 1
    assert "придатних рядків" in captured.err
    assert captured.out == ""
    assert not output_dir.exists()


def test_all_y_missing_is_not_an_error_and_gives_nulls(tmp_path):
    first = [card_html(f"A{i}", x=str(i), y="") for i in range(4)]
    second = [
        card_html(f"B{i}", group="group-2", x=str(i), y=MISSING) for i in range(3)
    ]
    input_dir = write_input(tmp_path, page_html(first), page_html(second))
    output_dir = tmp_path / "out"

    code = run_cli(input_dir, output_dir)

    assert code == 0
    summary = json.loads((output_dir / "summary.json").read_text(encoding="utf-8"))
    assert summary["numpy_summary"] == {"mean_y": None, "std_y": None}
    assert summary["quality"]["missing_y_count"] == 7
    expected = {"pairs": 0, "r": None, "status": "insufficient_data"}
    assert summary["correlation"]["overall"] == expected
    assert summary["correlation"]["by_group"]["group-1"] == {**expected}
    table = pd.read_csv(output_dir / "group_summary.csv")
    assert table["known_y"].tolist() == [0, 0]
    assert table["mean_y"].isna().all()
    assert table["above_count"].tolist() == [0, 0]
    lines = (output_dir / "group_summary.csv").read_text(encoding="utf-8").splitlines()
    assert lines[1] == "group-1,4,0,4,,,0"


def test_calculation_error_stops_before_writing_files(
    stand_in_input, tmp_path, monkeypatch, capsys
):
    def broken(clean):
        raise analysis.CalculationError("тестова помилка")

    monkeypatch.setattr(cli, "numpy_summary", broken)
    output_dir = tmp_path / "out"

    code = run_cli(stand_in_input, output_dir)

    captured = capsys.readouterr()
    assert code == 1
    assert "помилка обчислення" in captured.err
    assert captured.out == ""
    assert not output_dir.exists()


def test_write_failure_reports_incomplete_result_and_no_success(
    stand_in_input, tmp_path, monkeypatch, capsys
):
    def failing_write(self, *args, **kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(Path, "write_text", failing_write)
    output_dir = tmp_path / "out"

    code = run_cli(stand_in_input, output_dir)

    captured = capsys.readouterr()
    assert code == 1
    assert "результат неповний" in captured.err
    assert str(output_dir) in captured.err
    assert "Traceback" not in captured.err
    assert "Готово" not in captured.out


def test_pages_are_read_in_order_page_1_then_page_2(tmp_path):
    first = [card_html("SAME", y="41"), card_html("ONLY-1", y="42")]
    second = [card_html("SAME", y="99"), card_html("ONLY-2", y="43")]
    input_dir = write_input(tmp_path, page_html(first), page_html(second))

    raw = cli.load_raw_table(input_dir)

    assert raw["source_file"].tolist() == ["page_1.html"] * 2 + ["page_2.html"] * 2
    assert raw["card_index"].tolist() == [1, 2, 1, 2]
    clean = analysis.clean_records(raw).clean
    assert clean.set_index("record_id").loc["SAME", "y"] == 41.0


def test_unsupported_variant_gives_usage_error(
    stand_in_input, tmp_path, monkeypatch, capsys
):
    monkeypatch.setattr(cli, "VARIANT_NUMBER", 7)
    output_dir = tmp_path / "out"

    code = run_cli(stand_in_input, output_dir)

    assert code == 2
    assert "варіанта 7" in capsys.readouterr().err
    assert not output_dir.exists()


@pytest.mark.parametrize(
    "argv",
    [
        pytest.param([], id="no-arguments"),
        pytest.param(["--input-dir", "x"], id="no-output-dir"),
        pytest.param(["--output-dir", "x"], id="no-input-dir"),
    ],
)
def test_missing_arguments_exit_with_code_two(argv, capsys):
    with pytest.raises(SystemExit) as exc_info:
        cli.main(argv)

    assert exc_info.value.code == 2
    assert capsys.readouterr().err != ""


def test_variant_settings_of_variant_five():
    settings = analysis.VARIANT_SETTINGS[5]

    assert settings.threshold == 50
    assert settings.domain == "Ринок праці: вакансія"
    assert settings.x_label == "Потрібний досвід, міс"
    assert settings.y_label == "Пропонована зарплата, тис. грн"


def test_module_help_runs_without_side_effects(tmp_path):
    env = {**os.environ, "PYTHONIOENCODING": "utf-8"}

    result = subprocess.run(
        [sys.executable, "-m", "labs.lab05.main", "--help"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        check=False,
        timeout=60,
    )

    assert result.returncode == 0
    assert "--input-dir" in result.stdout
    assert "--output-dir" in result.stdout
    assert not (ROOT / "labs" / "lab05" / "results").exists()
