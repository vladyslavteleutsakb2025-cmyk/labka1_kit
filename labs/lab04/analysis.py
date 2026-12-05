"""Перевірка відповіді NVD та правило аналізу за варіантом.

Модуль не читає файлів і змінних середовища, не звертається до мережі,
нічого не друкує та не змінює отриманий payload.

Внутрішній запис (результат extract_record) — словник:

    {
        "cve_id": str,                  # запитаний ідентифікатор
        "description": str | None,      # перший непорожній опис англійською
        "vuln_status": str | None,      # vulnStatus або None, якщо його немає
        "cvss": None | {                # None: оцінок не аналізували або їх немає
            "version": str | None,      # cvssData.version ("3.1") або None
            "score": int | float,       # cvssData.baseScore (скінченне, 0..10)
            "source": str | None,       # source вибраної оцінки
            "vector": str | None,       # cvssData.vectorString
            "metrics": dict[str, Any],  # наявні поля метрик cvssData (як у відповіді)
        },
    }

Поля метрик у "metrics" перевіряє build_report: лише поле свого варіанта.
"""

from __future__ import annotations

import copy
import math
from typing import Any

CVSS_VERSION = "3.1"
REJECTED_STATUS = "Rejected"
PRIMARY_TYPE = "Primary"
MIN_SCORE = 0
MAX_SCORE = 10

# Допустимі значення метрик CVSS v3.1 (розділ 2.2 завдання).
ALLOWED_VALUES: dict[str, tuple[str, ...]] = {
    "attackVector": ("NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"),
    "attackComplexity": ("LOW", "HIGH"),
    "privilegesRequired": ("NONE", "LOW", "HIGH"),
    "userInteraction": ("NONE", "REQUIRED"),
    "scope": ("UNCHANGED", "CHANGED"),
    "confidentialityImpact": ("NONE", "LOW", "HIGH"),
    "integrityImpact": ("NONE", "LOW", "HIGH"),
    "availabilityImpact": ("NONE", "LOW", "HIGH"),
}

# Правила варіантів: score >= threshold і cvssData[field] == expected.
VARIANT_RULES: dict[int, dict[str, Any]] = {
    1: {"threshold": 7.0, "field": "attackVector", "expected": "NETWORK"},
    2: {"threshold": 8.0, "field": "attackComplexity", "expected": "LOW"},
    3: {"threshold": 7.0, "field": "privilegesRequired", "expected": "NONE"},
    4: {"threshold": 8.0, "field": "userInteraction", "expected": "NONE"},
    5: {"threshold": 7.0, "field": "confidentialityImpact", "expected": "HIGH"},
    6: {"threshold": 7.0, "field": "integrityImpact", "expected": "HIGH"},
    7: {"threshold": 7.0, "field": "availabilityImpact", "expected": "HIGH"},
    8: {"threshold": 9.0, "field": "scope", "expected": "CHANGED"},
    9: {"threshold": 5.0, "field": "attackVector", "expected": "LOCAL"},
    10: {"threshold": 6.0, "field": "privilegesRequired", "expected": "LOW"},
    11: {"threshold": 6.0, "field": "userInteraction", "expected": "REQUIRED"},
    12: {"threshold": 6.0, "field": "confidentialityImpact", "expected": "LOW"},
    13: {"threshold": 6.0, "field": "integrityImpact", "expected": "LOW"},
    14: {"threshold": 6.0, "field": "availabilityImpact", "expected": "LOW"},
    15: {"threshold": 8.0, "field": "attackComplexity", "expected": "HIGH"},
}


def _optional_text(container: dict[str, Any], key: str, label: str) -> str | None:
    """Рядок за ключем; None, якщо ключа немає; інакше потрібен непорожній рядок."""
    if key not in container:
        return None
    value = container[key]
    if not isinstance(value, str) or value == "":
        raise ValueError(f"{label} має бути непорожнім рядком")
    return value


def _is_valid_score(score: Any) -> bool:
    """Скінченне число від 0 до 10; bool, рядки та None не підходять."""
    if isinstance(score, bool):
        return False
    if isinstance(score, float):
        return math.isfinite(score) and MIN_SCORE <= score <= MAX_SCORE
    if isinstance(score, int):
        return MIN_SCORE <= score <= MAX_SCORE
    return False


def _select_description(cve: dict[str, Any]) -> str | None:
    """Перший непорожній опис англійською; descriptions необов'язковий."""
    if "descriptions" not in cve:
        return None
    items = cve["descriptions"]
    if not isinstance(items, list):
        raise ValueError("descriptions має бути списком")
    for item in items:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("lang"), str)
            or not isinstance(item.get("value"), str)
        ):
            raise ValueError("елемент descriptions має містити рядки lang і value")
    for item in items:
        if item["lang"] == "en" and item["value"] != "":
            return item["value"]
    return None


def _select_metric(cve: dict[str, Any]) -> dict[str, Any] | None:
    """Оцінка CVSS v3.1: перша Primary, інакше перша; None, якщо оцінок немає."""
    if "metrics" not in cve:
        return None
    metrics = cve["metrics"]
    if not isinstance(metrics, dict):
        raise ValueError("metrics має бути словником")
    if "cvssMetricV31" not in metrics:
        return None
    items = metrics["cvssMetricV31"]
    if not isinstance(items, list):
        raise ValueError("metrics.cvssMetricV31 має бути списком")
    if not items:
        return None
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("елемент cvssMetricV31 має бути словником")
    for item in items:
        if item.get("type") == PRIMARY_TYPE:
            return item
    return items[0]


def _parse_cvss(entry: dict[str, Any]) -> dict[str, Any]:
    """Перевіряє вибрану оцінку й повертає частину внутрішнього запису."""
    cvss_data = entry.get("cvssData")
    if not isinstance(cvss_data, dict):
        raise ValueError("cvssData має бути словником")
    score = cvss_data.get("baseScore")
    if not _is_valid_score(score):
        raise ValueError("baseScore має бути скінченним числом від 0 до 10")
    version = _optional_text(cvss_data, "version", "cvssData.version")
    if version is not None and version != CVSS_VERSION:
        raise ValueError(f"cvssData.version має дорівнювати {CVSS_VERSION!r}")
    vector = _optional_text(cvss_data, "vectorString", "cvssData.vectorString")
    source = _optional_text(entry, "source", "source")
    return {
        "version": version,
        "score": score,
        "source": source,
        "vector": vector,
        "metrics": {
            name: copy.deepcopy(cvss_data[name])
            for name in ALLOWED_VALUES
            if name in cvss_data
        },
    }


def extract_record(payload: Any, cve_id: str) -> dict[str, Any] | None:
    """Перевіряє відповідь NVD і повертає внутрішній запис або None.

    None означає, що пошук не знайшов запису (порожній vulnerabilities).
    Порушення контракту даних піднімає ValueError. Для статусу Rejected і
    відсутнього vulnStatus оцінки не аналізуються (ключ "cvss" дорівнює None).
    Формат запису описано в docstring модуля.
    """
    if not isinstance(payload, dict):
        raise ValueError("відповідь має бути JSON-об'єктом")
    if "vulnerabilities" not in payload:
        raise ValueError("у відповіді немає поля vulnerabilities")
    vulnerabilities = payload["vulnerabilities"]
    if not isinstance(vulnerabilities, list):
        raise ValueError("vulnerabilities має бути списком")
    if not vulnerabilities:
        return None
    if len(vulnerabilities) > 1:
        raise ValueError("для точного cveId очікується не більше одного елемента")
    item = vulnerabilities[0]
    if not isinstance(item, dict) or not isinstance(item.get("cve"), dict):
        raise ValueError("елемент vulnerabilities має містити об'єкт cve")
    cve = item["cve"]
    if cve.get("id") != cve_id:
        raise ValueError("cve.id не збігається із запитаним ідентифікатором")

    status = _optional_text(cve, "vulnStatus", "vulnStatus")
    record: dict[str, Any] = {
        "cve_id": cve_id,
        "description": _select_description(cve),
        "vuln_status": status,
        "cvss": None,
    }
    if status is None or status == REJECTED_STATUS:
        return record
    entry = _select_metric(cve)
    if entry is not None:
        record["cvss"] = _parse_cvss(entry)
    return record


def _is_valid_variant(variant: Any) -> bool:
    return (
        isinstance(variant, int)
        and not isinstance(variant, bool)
        and variant in VARIANT_RULES
    )


def build_report(
    record: dict[str, Any] | None, cve_id: str, variant: int
) -> dict[str, Any]:
    """Застосовує правило варіанта до внутрішнього запису й повертає звіт.

    Звіт завжди містить усі ключі; відсутні значення — None (JSON null).
    Стани перевіряються в порядку: not_found, rejected, insufficient_data,
    review, other. Некоректний номер варіанта, некоректний тип запису чи
    недопустиме значення поля варіанта піднімають ValueError.
    """
    if not _is_valid_variant(variant):
        raise ValueError("номер варіанта має бути цілим числом від 1 до 15")
    if record is not None and not isinstance(record, dict):
        raise ValueError("запис має бути словником або None")

    rule = copy.deepcopy(VARIANT_RULES[variant])
    report: dict[str, Any] = {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": rule,
        "observed": None,
        "decision": "not_found",
    }
    if record is None:
        return report

    status = record["vuln_status"]
    report["description"] = record["description"]
    report["vuln_status"] = status
    if status == REJECTED_STATUS:
        report["decision"] = "rejected"
        return report
    cvss = record["cvss"]
    report["decision"] = "insufficient_data"
    if status is None or cvss is None:
        return report

    report["cvss_version"] = cvss["version"]
    report["score"] = cvss["score"]
    report["score_source"] = cvss["source"]
    report["vector"] = cvss["vector"]
    field = rule["field"]
    if field not in cvss["metrics"]:
        return report

    observed = cvss["metrics"][field]
    if not isinstance(observed, str) or observed not in ALLOWED_VALUES[field]:
        raise ValueError(f"{field} має недопустиме значення")
    report["observed"] = observed
    matches = cvss["score"] >= rule["threshold"] and observed == rule["expected"]
    report["decision"] = "review" if matches else "other"
    return report
