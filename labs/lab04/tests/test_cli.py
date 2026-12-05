"""Тести main.py: аргументи, локальний режим, помилки та коди завершення."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client
from labs.lab04 import main as cli
from shared import student

CVE_ID = "CVE-2099-10001"
ROOT = Path(__file__).resolve().parents[3]
SAMPLE = ROOT / "labs" / "lab04" / "data" / "nvd_sample.json"

EXPECTED_SAMPLE_REPORT = {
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


@pytest.fixture(autouse=True)
def variant_five(monkeypatch):
    """Фіксує варіант 5 у модулі main незалежно від shared/student.py."""
    monkeypatch.setattr(cli, "VARIANT_NUMBER", 5)


@pytest.fixture
def no_network(monkeypatch) -> Mock:
    """Підміна клієнта: будь-яка спроба мережевого виклику провалює тест."""
    guard = Mock(side_effect=AssertionError("мережевий виклик у локальному режимі"))
    monkeypatch.setattr(cli.api_client, "fetch_response", guard)
    return guard


def run_local(path: Path, cve_id: str = CVE_ID) -> int:
    return cli.main(["--cve", cve_id, "--input", str(path)])


def write_json(path: Path, data: Any) -> Path:
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_student_variant_is_five():
    assert student.VARIANT_NUMBER == 5


# --- Локальний режим --------------------------------------------------------


def test_local_run_prints_single_json_report(capsys, no_network):
    code = run_local(SAMPLE)

    captured = capsys.readouterr()
    assert code == 0
    assert captured.err == ""
    assert json.loads(captured.out) == EXPECTED_SAMPLE_REPORT
    no_network.assert_not_called()


def test_local_run_does_not_touch_network_even_for_missing_result(
    capsys, no_network, tmp_path
):
    path = write_json(tmp_path / "empty.json", {"vulnerabilities": []})

    code = run_local(path)

    report = json.loads(capsys.readouterr().out)
    assert code == 0
    assert report["decision"] == "not_found"
    assert report["cve_id"] == CVE_ID
    assert report["rule"]["field"] == "confidentialityImpact"
    no_network.assert_not_called()


def test_report_is_not_escaped_to_ascii(capsys, tmp_path, sample_payload):
    description = sample_payload["vulnerabilities"][0]["cve"]["descriptions"][0]
    description["value"] = "Опис українською"
    path = write_json(tmp_path / "ua.json", sample_payload)

    assert run_local(path) == 0

    out = capsys.readouterr().out
    assert "Опис українською" in out
    assert "\\u" not in out


def test_rejected_and_insufficient_data_exit_with_zero(
    capsys, tmp_path, sample_payload
):
    sample_payload["vulnerabilities"][0]["cve"]["vulnStatus"] = "Rejected"
    path = write_json(tmp_path / "rejected.json", sample_payload)

    assert run_local(path) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "rejected"

    del sample_payload["vulnerabilities"][0]["cve"]["vulnStatus"]
    path = write_json(tmp_path / "no_status.json", sample_payload)

    assert run_local(path) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "insufficient_data"


@pytest.mark.parametrize(
    "score, confidentiality, expected",
    [
        (6.9, "HIGH", "other"),
        (7.0, "HIGH", "review"),
        (9.8, "LOW", "other"),
    ],
)
def test_local_run_applies_threshold_rule(
    capsys, tmp_path, sample_payload, score, confidentiality, expected
):
    cve = sample_payload["vulnerabilities"][0]["cve"]
    cvss_data = cve["metrics"]["cvssMetricV31"][0]["cvssData"]
    cvss_data["baseScore"] = score
    cvss_data["confidentialityImpact"] = confidentiality
    path = write_json(tmp_path / "case.json", sample_payload)

    assert run_local(path) == 0

    assert json.loads(capsys.readouterr().out)["decision"] == expected


# --- Помилки читання та даних (код 1) ---------------------------------------


def assert_clean_failure(capsys, code: int, expected_code: int = 1) -> str:
    captured = capsys.readouterr()
    assert code == expected_code
    assert captured.out == ""
    assert captured.err.startswith("Помилка:")
    assert "Traceback" not in captured.err
    return captured.err


def test_missing_file_reports_error(capsys, no_network, tmp_path):
    code = run_local(tmp_path / "does_not_exist.json")

    err = assert_clean_failure(capsys, code)
    assert "не знайдено" in err
    no_network.assert_not_called()


def test_invalid_json_file_reports_error(capsys, no_network, tmp_path):
    path = tmp_path / "broken.json"
    path.write_text("{not valid json", encoding="utf-8")

    code = run_local(path)

    err = assert_clean_failure(capsys, code)
    assert "JSON" in err
    no_network.assert_not_called()


def test_non_utf8_file_reports_error(capsys, no_network, tmp_path):
    path = tmp_path / "latin.json"
    path.write_bytes(b'{"description": "\xff\xfe"}')

    code = run_local(path)

    assert_clean_failure(capsys, code)


def test_directory_instead_of_file_reports_error(capsys, no_network, tmp_path):
    code = run_local(tmp_path)

    assert_clean_failure(capsys, code)


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param([], id="list-instead-of-object"),
        pytest.param({}, id="no-vulnerabilities"),
        pytest.param({"vulnerabilities": "x"}, id="vulnerabilities-not-list"),
    ],
)
def test_structure_violation_in_file_reports_error(
    capsys, no_network, tmp_path, payload
):
    path = write_json(tmp_path / "bad.json", payload)

    code = run_local(path)

    err = assert_clean_failure(capsys, code)
    assert "перевірку" in err


def test_cve_mismatch_between_argument_and_file_reports_error(capsys, no_network):
    code = run_local(SAMPLE, cve_id="CVE-2099-99999")

    assert_clean_failure(capsys, code)


def test_invalid_score_type_reports_error(capsys, tmp_path, sample_payload):
    cve = sample_payload["vulnerabilities"][0]["cve"]
    cve["metrics"]["cvssMetricV31"][0]["cvssData"]["baseScore"] = "9.8"
    path = write_json(tmp_path / "string_score.json", sample_payload)

    code = run_local(path)

    assert_clean_failure(capsys, code)


def test_invalid_field_value_reports_error(capsys, tmp_path, sample_payload):
    cve = sample_payload["vulnerabilities"][0]["cve"]
    cve["metrics"]["cvssMetricV31"][0]["cvssData"]["confidentialityImpact"] = None
    path = write_json(tmp_path / "null_field.json", sample_payload)

    code = run_local(path)

    assert_clean_failure(capsys, code)


# --- Мережевий режим (fetch_response підмінено) -----------------------------


def test_network_mode_uses_fetch_response(capsys, monkeypatch, sample_payload):
    fake_fetch = Mock(return_value=sample_payload)
    monkeypatch.setattr(cli.api_client, "fetch_response", fake_fetch)

    code = cli.main(["--cve", CVE_ID])

    captured = capsys.readouterr()
    assert code == 0
    assert captured.err == ""
    assert json.loads(captured.out) == EXPECTED_SAMPLE_REPORT
    fake_fetch.assert_called_once_with(CVE_ID)


def test_empty_search_result_is_not_found_with_exit_zero(capsys, monkeypatch):
    fake_fetch = Mock(return_value={"vulnerabilities": []})
    monkeypatch.setattr(cli.api_client, "fetch_response", fake_fetch)

    code = cli.main(["--cve", CVE_ID])

    assert code == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "not_found"


def make_http_error(status_code: int) -> requests.exceptions.HTTPError:
    response = Mock(spec=requests.Response)
    response.status_code = status_code
    return requests.exceptions.HTTPError("boom", response=response)


@pytest.mark.parametrize(
    "error, fragment",
    [
        pytest.param(make_http_error(404), "404", id="http-404"),
        pytest.param(make_http_error(500), "500", id="http-500"),
        pytest.param(make_http_error(429), "429", id="http-429"),
        pytest.param(
            api_client.UnexpectedStatusError(302), "302", id="unexpected-status"
        ),
        pytest.param(requests.exceptions.ConnectTimeout("t"), "таймаут", id="connect"),
        pytest.param(requests.exceptions.ReadTimeout("t"), "таймаут", id="read"),
        pytest.param(
            requests.exceptions.ConnectionError("c"), "з'єднання", id="connection"
        ),
        pytest.param(
            requests.exceptions.JSONDecodeError("Invalid JSON", "{", 1),
            "JSON",
            id="invalid-json",
        ),
        pytest.param(requests.exceptions.InvalidURL("u"), "запиту", id="other-request"),
    ],
)
def test_fetch_errors_give_exit_one_and_message_in_stderr(
    capsys, monkeypatch, error, fragment
):
    monkeypatch.setattr(cli.api_client, "fetch_response", Mock(side_effect=error))

    code = cli.main(["--cve", CVE_ID])

    err = assert_clean_failure(capsys, code)
    assert fragment in err


def test_http_404_is_not_reported_as_empty_search_result(capsys, monkeypatch):
    monkeypatch.setattr(
        cli.api_client, "fetch_response", Mock(side_effect=make_http_error(404))
    )

    code = cli.main(["--cve", CVE_ID])

    captured = capsys.readouterr()
    assert code == 1
    assert "not_found" not in captured.out
    assert captured.out == ""


def test_secrets_and_exception_text_are_not_printed(capsys, monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "fake-secret-key")
    leaky = requests.exceptions.ConnectionError(
        "HTTPSConnectionPool apiKey=fake-secret-key unreachable-host-name"
    )
    monkeypatch.setattr(cli.api_client, "fetch_response", Mock(side_effect=leaky))

    code = cli.main(["--cve", CVE_ID])

    captured = capsys.readouterr()
    assert code == 1
    assert "fake-secret-key" not in captured.out + captured.err
    assert "unreachable-host-name" not in captured.out + captured.err
    assert "apiKey" not in captured.out + captured.err


def test_real_client_with_fake_get_end_to_end(capsys, monkeypatch, sample_payload):
    # Справжній fetch_response + підміна нижчої залежності requests.get.
    response = Mock(spec=requests.Response)
    response.status_code = 200
    response.json.return_value = sample_payload
    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)
    monkeypatch.setenv("NVD_API_KEY", "fake-key-123")

    code = cli.main(["--cve", CVE_ID])

    captured = capsys.readouterr()
    assert code == 0
    assert json.loads(captured.out)["decision"] == "review"
    assert "fake-key-123" not in captured.out + captured.err
    assert fake_get.call_args.kwargs["params"] == {"cveId": CVE_ID}
    assert fake_get.call_args.kwargs["timeout"] == (3.05, 10)


# --- Аргументи та варіант (код 2) -------------------------------------------


@pytest.mark.parametrize(
    "argv",
    [
        pytest.param([], id="no-arguments"),
        pytest.param(["--input", str(SAMPLE)], id="no-cve"),
        pytest.param(["--cve", "cve-2099-10001"], id="lowercase"),
        pytest.param(["--cve", "CVE-2099-123"], id="short-number"),
        pytest.param(["--cve", "CVE-99-10001"], id="short-year"),
        pytest.param(["--cve", "CVE-2099-10001\n"], id="trailing-newline"),
        pytest.param(["--cve", " CVE-2099-10001"], id="leading-space"),
        pytest.param(["--cve", "CVE-2099-10001x"], id="trailing-text"),
        pytest.param(["--cve", "CVE-٢٠٩٩-١٠٠٠١"], id="non-ascii-digits"),
        pytest.param(["--cve", ""], id="empty"),
        pytest.param(["--cve", CVE_ID, "--unknown"], id="unknown-option"),
        pytest.param(["--cve", CVE_ID, "--inp", str(SAMPLE)], id="abbreviation"),
    ],
)
def test_bad_arguments_exit_with_code_two(capsys, argv):
    with pytest.raises(SystemExit) as exc_info:
        cli.main(argv)

    captured = capsys.readouterr()
    assert exc_info.value.code == 2
    assert captured.out == ""
    assert captured.err != ""


@pytest.mark.parametrize(
    "value",
    ["CVE-2099-10001", "CVE-2021-44228", "CVE-1999-0001", "CVE-2024-1234567"],
)
def test_valid_cve_identifiers_are_accepted(value):
    assert cli.build_parser().parse_args(["--cve", value]).cve == value


@pytest.mark.parametrize(
    "variant",
    [
        pytest.param(0, id="zero"),
        pytest.param(16, id="sixteen"),
        pytest.param(-5, id="negative"),
        pytest.param(True, id="bool"),
        pytest.param("5", id="string"),
        pytest.param(5.0, id="float"),
        pytest.param(None, id="none"),
    ],
)
def test_invalid_variant_number_gives_exit_two(
    capsys, monkeypatch, no_network, variant
):
    monkeypatch.setattr(cli, "VARIANT_NUMBER", variant)

    code = run_local(SAMPLE)

    assert_clean_failure(capsys, code, expected_code=2)
    no_network.assert_not_called()


@pytest.mark.parametrize("variant, decision", [(1, "review"), (8, "other")])
def test_variant_is_taken_from_imported_name(
    capsys, monkeypatch, variant, decision
):
    monkeypatch.setattr(cli, "VARIANT_NUMBER", variant)

    assert run_local(SAMPLE) == 0

    report = json.loads(capsys.readouterr().out)
    assert report["variant"] == variant
    assert report["decision"] == decision


# --- load_response ----------------------------------------------------------


def test_load_response_reads_utf8_json(tmp_path):
    path = tmp_path / "data.json"
    path.write_text('{"опис": "значення"}', encoding="utf-8")

    assert cli.load_response(path) == {"опис": "значення"}
    assert cli.load_response(str(path)) == {"опис": "значення"}


def test_load_response_does_not_catch_errors(tmp_path):
    with pytest.raises(FileNotFoundError):
        cli.load_response(tmp_path / "missing.json")


# --- Запуск як програми -----------------------------------------------------


def run_module(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "labs.lab04.main", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        timeout=30,
    )


def test_module_run_with_local_file_exits_zero():
    # Варіант береться зі shared/student.py (для цієї роботи — 5).
    result = run_module("--cve", CVE_ID, "--input", str(SAMPLE))

    assert result.returncode == 0
    assert json.loads(result.stdout) == EXPECTED_SAMPLE_REPORT
    assert result.stderr == ""


def test_module_run_with_bad_cve_exits_two():
    result = run_module("--cve", "bad-id")

    assert result.returncode == 2
    assert result.stdout == ""
    assert "Traceback" not in result.stderr
