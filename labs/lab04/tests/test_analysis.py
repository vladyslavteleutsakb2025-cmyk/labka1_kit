"""Тести analysis.py для варіанта 5: confidentialityImpact == HIGH, поріг 7.0."""

from __future__ import annotations

import copy
from typing import Any

import pytest

from labs.lab04 import analysis

CVE_ID = "CVE-2099-10001"
VARIANT = 5
MISSING = object()  # позначка «видалити ключ» у mutate()
VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def cve_of(payload: dict[str, Any]) -> dict[str, Any]:
    return payload["vulnerabilities"][0]["cve"]


def cvss_data_of(payload: dict[str, Any]) -> dict[str, Any]:
    return cve_of(payload)["metrics"]["cvssMetricV31"][0]["cvssData"]


def make_metric(source: str, kind: str, score: Any, confidentiality: str) -> dict:
    return {
        "source": source,
        "type": kind,
        "cvssData": {
            "version": "3.1",
            "vectorString": VECTOR,
            "baseScore": score,
            "confidentialityImpact": confidentiality,
        },
    }


def mutate(payload: dict[str, Any], path: tuple, value: Any) -> None:
    """Змінює вкладене значення payload за шляхом; MISSING видаляє ключ."""
    target: Any = payload
    for key in path[:-1]:
        target = target[key]
    if value is MISSING:
        del target[path[-1]]
    else:
        target[path[-1]] = value


def analyze(payload: dict[str, Any], variant: int = VARIANT) -> dict[str, Any]:
    record = analysis.extract_record(payload, CVE_ID)
    return analysis.build_report(record, CVE_ID, variant)


# --- Рішення на порозі та за ознакою ---------------------------------------


@pytest.mark.parametrize(
    "score, confidentiality, expected",
    [
        (0.0, "HIGH", "other"),
        (6.9, "HIGH", "other"),
        (6.99, "HIGH", "other"),
        (7.0, "HIGH", "review"),
        (7, "HIGH", "review"),
        (7.1, "HIGH", "review"),
        (9.8, "HIGH", "review"),
        (10.0, "HIGH", "review"),
        (9.8, "LOW", "other"),
        (9.8, "NONE", "other"),
        (7.0, "LOW", "other"),
        (6.9, "LOW", "other"),
    ],
)
def test_decision_for_threshold_and_expected_value(
    sample_payload, score, confidentiality, expected
):
    cvss_data = cvss_data_of(sample_payload)
    cvss_data["baseScore"] = score
    cvss_data["confidentialityImpact"] = confidentiality

    report = analyze(sample_payload)

    assert report["decision"] == expected
    assert report["score"] == score
    assert report["observed"] == confidentiality


def test_sample_report_is_review_for_variant_5(sample_payload):
    expected = {
        "cve_id": "CVE-2099-10001",
        "variant": 5,
        "description": "Synthetic vulnerability for offline API testing.",
        "vuln_status": "Analyzed",
        "cvss_version": "3.1",
        "score": 9.8,
        "score_source": "nvd@nist.gov",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "rule": {
            "threshold": 7.0,
            "field": "confidentialityImpact",
            "expected": "HIGH",
        },
        "observed": "HIGH",
        "decision": "review",
    }

    assert analyze(sample_payload) == expected


@pytest.mark.parametrize(
    "variant, threshold, field, expected, decision",
    [
        (1, 7.0, "attackVector", "NETWORK", "review"),
        (2, 8.0, "attackComplexity", "LOW", "review"),
        (3, 7.0, "privilegesRequired", "NONE", "review"),
        (4, 8.0, "userInteraction", "NONE", "review"),
        (5, 7.0, "confidentialityImpact", "HIGH", "review"),
        (6, 7.0, "integrityImpact", "HIGH", "review"),
        (7, 7.0, "availabilityImpact", "HIGH", "review"),
        (8, 9.0, "scope", "CHANGED", "other"),
        (9, 5.0, "attackVector", "LOCAL", "other"),
        (10, 6.0, "privilegesRequired", "LOW", "other"),
        (11, 6.0, "userInteraction", "REQUIRED", "other"),
        (12, 6.0, "confidentialityImpact", "LOW", "other"),
        (13, 6.0, "integrityImpact", "LOW", "other"),
        (14, 6.0, "availabilityImpact", "LOW", "other"),
        (15, 8.0, "attackComplexity", "HIGH", "other"),
    ],
)
def test_rule_table_and_sample_decision_for_all_variants(
    sample_payload, variant, threshold, field, expected, decision
):
    report = analyze(sample_payload, variant)

    assert report["variant"] == variant
    assert report["rule"] == {
        "threshold": threshold,
        "field": field,
        "expected": expected,
    }
    assert report["decision"] == decision


def test_returned_rule_is_a_copy(sample_payload):
    first = analyze(sample_payload)
    first["rule"]["threshold"] = 0.0

    second = analyze(sample_payload)

    assert second["rule"]["threshold"] == 7.0


# --- Запис не знайдено, відхилено, брак даних -----------------------------


def test_empty_result_is_not_found(sample_payload):
    sample_payload["vulnerabilities"] = []

    assert analysis.extract_record(sample_payload, CVE_ID) is None
    assert analyze(sample_payload) == {
        "cve_id": CVE_ID,
        "variant": 5,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {
            "threshold": 7.0,
            "field": "confidentialityImpact",
            "expected": "HIGH",
        },
        "observed": None,
        "decision": "not_found",
    }


def test_rejected_ignores_high_score_but_keeps_status_and_description(
    sample_payload,
):
    mutate(sample_payload, ("vulnerabilities", 0, "cve", "vulnStatus"), "Rejected")

    report = analyze(sample_payload)

    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["description"] == "Synthetic vulnerability for offline API testing."
    assert report["cvss_version"] is None
    assert report["score"] is None
    assert report["score_source"] is None
    assert report["vector"] is None
    assert report["observed"] is None


def test_rejected_does_not_validate_scores(sample_payload):
    cve = cve_of(sample_payload)
    cve["vulnStatus"] = "Rejected"
    cve["metrics"] = None

    assert analyze(sample_payload)["decision"] == "rejected"


def test_missing_status_is_insufficient_data_without_score_analysis(sample_payload):
    cve = cve_of(sample_payload)
    del cve["vulnStatus"]
    cve["metrics"] = ["not", "a", "dict"]

    report = analyze(sample_payload)

    assert analysis.extract_record(sample_payload, CVE_ID)["vuln_status"] is None
    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] is None
    assert report["description"] == "Synthetic vulnerability for offline API testing."
    assert report["score"] is None
    assert report["observed"] is None


@pytest.mark.parametrize(
    "path, value",
    [
        pytest.param(("metrics",), MISSING, id="metrics-missing"),
        pytest.param(("metrics", "cvssMetricV31"), MISSING, id="v31-missing"),
        pytest.param(("metrics", "cvssMetricV31"), [], id="v31-empty-list"),
    ],
)
def test_missing_scores_are_insufficient_data(sample_payload, path, value):
    mutate(sample_payload, ("vulnerabilities", 0, "cve", *path), value)

    report = analyze(sample_payload)

    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] == "Analyzed"
    assert report["score"] is None
    assert report["observed"] is None


def test_only_other_cvss_versions_is_insufficient_data(sample_payload):
    cve_of(sample_payload)["metrics"] = {
        "cvssMetricV2": [
            {"type": "Primary", "cvssData": {"version": "2.0", "baseScore": 10.0}}
        ]
    }

    assert analyze(sample_payload)["decision"] == "insufficient_data"


def test_missing_variant_field_is_insufficient_data_but_keeps_score(sample_payload):
    del cvss_data_of(sample_payload)["confidentialityImpact"]

    report = analyze(sample_payload)

    assert report["decision"] == "insufficient_data"
    assert report["score"] == 9.8
    assert report["score_source"] == "nvd@nist.gov"
    assert report["observed"] is None


@pytest.mark.parametrize(
    "bad_value",
    [
        pytest.param(None, id="null"),
        pytest.param("MEDIUM", id="not-allowed"),
        pytest.param("high", id="lowercase"),
        pytest.param("", id="empty"),
        pytest.param(1, id="int"),
        pytest.param(True, id="bool"),
        pytest.param(["HIGH"], id="list"),
    ],
)
def test_invalid_variant_field_raises_value_error(sample_payload, bad_value):
    cvss_data_of(sample_payload)["confidentialityImpact"] = bad_value
    record = analysis.extract_record(sample_payload, CVE_ID)

    with pytest.raises(ValueError):
        analysis.build_report(record, CVE_ID, VARIANT)


def test_other_metric_fields_are_ignored_for_variant_5(sample_payload):
    cvss_data_of(sample_payload)["attackVector"] = "SOMETHING_ELSE"

    assert analyze(sample_payload)["decision"] == "review"


# --- Вибір оцінки -----------------------------------------------------------


def test_first_primary_wins_over_earlier_secondary(sample_payload):
    cve_of(sample_payload)["metrics"]["cvssMetricV31"] = [
        make_metric("secondary@example.invalid", "Secondary", 9.9, "LOW"),
        make_metric("nvd@nist.gov", "Primary", 7.0, "HIGH"),
        make_metric("other-primary@example.invalid", "Primary", 3.0, "NONE"),
    ]

    report = analyze(sample_payload)

    assert report["score"] == 7.0
    assert report["score_source"] == "nvd@nist.gov"
    assert report["observed"] == "HIGH"
    assert report["decision"] == "review"


def test_first_metric_is_used_when_there_is_no_primary(sample_payload):
    cve_of(sample_payload)["metrics"]["cvssMetricV31"] = [
        make_metric("first@example.invalid", "Secondary", 8.0, "HIGH"),
        make_metric("second@example.invalid", "Secondary", 9.9, "LOW"),
    ]

    report = analyze(sample_payload)

    assert report["score"] == 8.0
    assert report["score_source"] == "first@example.invalid"
    assert report["decision"] == "review"


def test_score_and_field_come_from_the_same_metric(sample_payload):
    # Primary має високу оцінку, але LOW; Secondary — HIGH, але нижчу оцінку.
    cve_of(sample_payload)["metrics"]["cvssMetricV31"] = [
        make_metric("secondary@example.invalid", "Secondary", 5.0, "HIGH"),
        make_metric("nvd@nist.gov", "Primary", 9.8, "LOW"),
    ]

    report = analyze(sample_payload)

    assert report["decision"] == "other"
    assert report["score"] == 9.8
    assert report["observed"] == "LOW"


def test_invalid_unselected_metric_still_must_be_a_dict(sample_payload):
    cve_of(sample_payload)["metrics"]["cvssMetricV31"].append("garbage")

    with pytest.raises(ValueError):
        analysis.extract_record(sample_payload, CVE_ID)


# --- Описи та необов'язкові поля -------------------------------------------


def test_first_non_empty_english_description_is_selected(sample_payload):
    cve_of(sample_payload)["descriptions"] = [
        {"lang": "es", "value": "Descripción"},
        {"lang": "en", "value": ""},
        {"lang": "en", "value": "First English"},
        {"lang": "en", "value": "Second English"},
    ]

    assert analyze(sample_payload)["description"] == "First English"


@pytest.mark.parametrize(
    "descriptions",
    [
        pytest.param(MISSING, id="missing"),
        pytest.param([], id="empty"),
        pytest.param([{"lang": "es", "value": "Solo español"}], id="no-english"),
        pytest.param([{"lang": "en", "value": ""}], id="english-empty"),
    ],
)
def test_description_is_none_when_no_english_text(sample_payload, descriptions):
    mutate(
        sample_payload,
        ("vulnerabilities", 0, "cve", "descriptions"),
        descriptions,
    )

    report = analyze(sample_payload)

    assert report["description"] is None
    assert report["decision"] == "review"


@pytest.mark.parametrize(
    "key, report_key",
    [
        ("version", "cvss_version"),
        ("vectorString", "vector"),
    ],
)
def test_missing_optional_cvss_data_fields_become_none(
    sample_payload, key, report_key
):
    del cvss_data_of(sample_payload)[key]

    report = analyze(sample_payload)

    assert report[report_key] is None
    assert report["score"] == 9.8
    assert report["decision"] == "review"


def test_missing_source_becomes_none(sample_payload):
    del cve_of(sample_payload)["metrics"]["cvssMetricV31"][0]["source"]

    report = analyze(sample_payload)

    assert report["score_source"] is None
    assert report["decision"] == "review"


def test_minimal_record_has_no_invented_values(sample_payload):
    sample_payload["vulnerabilities"][0]["cve"] = {"id": CVE_ID}

    report = analyze(sample_payload)

    assert report["decision"] == "insufficient_data"
    assert report["description"] is None
    assert report["vuln_status"] is None
    assert report["score"] is None


# --- Помилки структури та значень ------------------------------------------

CVE_PATH = ("vulnerabilities", 0, "cve")
METRIC_PATH = (*CVE_PATH, "metrics", "cvssMetricV31", 0)
DATA_PATH = (*METRIC_PATH, "cvssData")
DESCRIPTIONS_PATH = (*CVE_PATH, "descriptions")

STRUCTURE_ERRORS = [
    pytest.param(("vulnerabilities",), MISSING, id="vulnerabilities-missing"),
    pytest.param(("vulnerabilities",), None, id="vulnerabilities-null"),
    pytest.param(("vulnerabilities",), {}, id="vulnerabilities-dict"),
    pytest.param(("vulnerabilities",), "text", id="vulnerabilities-string"),
    pytest.param(("vulnerabilities", 0), "CVE", id="item-not-dict"),
    pytest.param(CVE_PATH, MISSING, id="cve-missing"),
    pytest.param(CVE_PATH, ["x"], id="cve-not-dict"),
    pytest.param((*CVE_PATH, "id"), MISSING, id="id-missing"),
    pytest.param((*CVE_PATH, "id"), "CVE-2099-99999", id="id-mismatch"),
    pytest.param((*CVE_PATH, "id"), "cve-2099-10001", id="id-case-differs"),
    pytest.param((*CVE_PATH, "vulnStatus"), None, id="status-null"),
    pytest.param((*CVE_PATH, "vulnStatus"), "", id="status-empty"),
    pytest.param((*CVE_PATH, "vulnStatus"), 7, id="status-int"),
    pytest.param(DESCRIPTIONS_PATH, None, id="descriptions-null"),
    pytest.param(DESCRIPTIONS_PATH, "text", id="descriptions-string"),
    pytest.param(DESCRIPTIONS_PATH, ["text"], id="description-not-dict"),
    pytest.param(DESCRIPTIONS_PATH, [{"lang": "en"}], id="description-no-value"),
    pytest.param(DESCRIPTIONS_PATH, [{"value": "x"}], id="description-no-lang"),
    pytest.param(
        DESCRIPTIONS_PATH,
        [{"lang": "en", "value": None}],
        id="description-null-value",
    ),
    pytest.param(
        DESCRIPTIONS_PATH,
        [{"lang": 1, "value": "x"}],
        id="description-int-lang",
    ),
    pytest.param((*CVE_PATH, "metrics"), None, id="metrics-null"),
    pytest.param((*CVE_PATH, "metrics"), [], id="metrics-list"),
    pytest.param((*CVE_PATH, "metrics", "cvssMetricV31"), None, id="v31-null"),
    pytest.param((*CVE_PATH, "metrics", "cvssMetricV31"), {}, id="v31-dict"),
    pytest.param((*CVE_PATH, "metrics", "cvssMetricV31"), "x", id="v31-string"),
    pytest.param(METRIC_PATH, "x", id="metric-not-dict"),
    pytest.param((*METRIC_PATH, "cvssData"), MISSING, id="cvss-data-missing"),
    pytest.param((*METRIC_PATH, "cvssData"), None, id="cvss-data-null"),
    pytest.param((*METRIC_PATH, "cvssData"), [], id="cvss-data-list"),
    pytest.param((*DATA_PATH, "baseScore"), MISSING, id="score-missing"),
    pytest.param((*DATA_PATH, "version"), "2.0", id="version-2.0"),
    pytest.param((*DATA_PATH, "version"), 3.1, id="version-number"),
    pytest.param((*DATA_PATH, "version"), "", id="version-empty"),
    pytest.param((*DATA_PATH, "version"), None, id="version-null"),
    pytest.param((*DATA_PATH, "vectorString"), "", id="vector-empty"),
    pytest.param((*DATA_PATH, "vectorString"), 5, id="vector-int"),
    pytest.param((*DATA_PATH, "vectorString"), None, id="vector-null"),
    pytest.param((*METRIC_PATH, "source"), "", id="source-empty"),
    pytest.param((*METRIC_PATH, "source"), 5, id="source-int"),
    pytest.param((*METRIC_PATH, "source"), None, id="source-null"),
]


@pytest.mark.parametrize("path, value", STRUCTURE_ERRORS)
def test_structure_violations_raise_value_error(sample_payload, path, value):
    mutate(sample_payload, path, value)

    with pytest.raises(ValueError):
        analysis.extract_record(sample_payload, CVE_ID)


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param(None, id="null"),
        pytest.param([], id="list"),
        pytest.param("text", id="string"),
        pytest.param(5, id="number"),
    ],
)
def test_non_dict_payload_raises_value_error(payload):
    with pytest.raises(ValueError):
        analysis.extract_record(payload, CVE_ID)


def test_two_vulnerabilities_raise_value_error(sample_payload):
    sample_payload["vulnerabilities"].append(
        copy.deepcopy(sample_payload["vulnerabilities"][0])
    )

    with pytest.raises(ValueError):
        analysis.extract_record(sample_payload, CVE_ID)


@pytest.mark.parametrize(
    "bad_score",
    [
        pytest.param("9.8", id="string"),
        pytest.param(True, id="bool-true"),
        pytest.param(False, id="bool-false"),
        pytest.param(None, id="null"),
        pytest.param(float("nan"), id="nan"),
        pytest.param(float("inf"), id="infinity"),
        pytest.param(float("-inf"), id="minus-infinity"),
        pytest.param(-0.1, id="below-zero"),
        pytest.param(10.1, id="above-ten"),
        pytest.param(10**400, id="huge-int"),
        pytest.param([9.8], id="list"),
    ],
)
def test_invalid_base_score_raises_value_error(sample_payload, bad_score):
    cvss_data_of(sample_payload)["baseScore"] = bad_score

    with pytest.raises(ValueError):
        analysis.extract_record(sample_payload, CVE_ID)


@pytest.mark.parametrize("variant", [0, 16, -1, True, "5", 5.0, None])
def test_invalid_variant_raises_value_error(sample_payload, variant):
    record = analysis.extract_record(sample_payload, CVE_ID)

    with pytest.raises(ValueError):
        analysis.build_report(record, CVE_ID, variant)


# --- Чистота функцій --------------------------------------------------------


def test_functions_do_not_modify_payload(sample_payload):
    original = copy.deepcopy(sample_payload)

    analyze(sample_payload)

    assert sample_payload == original
