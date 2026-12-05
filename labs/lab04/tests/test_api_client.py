"""Тести api_client.py: заголовки та один GET-запит (requests.get підмінено)."""

from __future__ import annotations

from typing import Any
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client

URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_ID = "CVE-2099-10001"
EMPTY_PAYLOAD = {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}


def make_response(status_code: int = 200, payload: Any = None) -> Mock:
    response = Mock(spec=requests.Response)
    response.status_code = status_code
    response.headers = {"Content-Type": "application/json; charset=utf-8"}
    response.json.return_value = EMPTY_PAYLOAD if payload is None else payload
    return response


def install_fake_get(monkeypatch, response: Mock | None = None, **kwargs: Any) -> Mock:
    """Підміняє requests.get там, де його шукає api_client."""
    fake_get = Mock(return_value=response, **kwargs)
    monkeypatch.setattr(api_client.requests, "get", fake_get)
    return fake_get


# --- build_headers ----------------------------------------------------------


def test_headers_without_key():
    assert api_client.build_headers() == {"Accept": "application/json"}


def test_headers_with_fake_key(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "fake-key-123")

    assert api_client.build_headers() == {
        "Accept": "application/json",
        "apiKey": "fake-key-123",
    }


def test_headers_strip_surrounding_whitespace_of_key(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "  fake-key-123 \t")

    assert api_client.build_headers()["apiKey"] == "fake-key-123"


@pytest.mark.parametrize("value", ["", " ", "   \t\n"])
def test_blank_key_means_no_key(monkeypatch, value):
    monkeypatch.setenv("NVD_API_KEY", value)

    assert api_client.build_headers() == {"Accept": "application/json"}


def test_key_is_read_at_call_time_and_not_cached(monkeypatch):
    assert "apiKey" not in api_client.build_headers()

    monkeypatch.setenv("NVD_API_KEY", "fake-key-1")
    assert api_client.build_headers()["apiKey"] == "fake-key-1"

    monkeypatch.setenv("NVD_API_KEY", "fake-key-2")
    assert api_client.build_headers()["apiKey"] == "fake-key-2"

    monkeypatch.delenv("NVD_API_KEY")
    assert "apiKey" not in api_client.build_headers()


def test_headers_do_not_use_bearer_scheme(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "fake-key-123")

    headers = api_client.build_headers()

    assert "Authorization" not in headers
    assert "Bearer" not in " ".join(headers.values())


# --- fetch_response: успіх --------------------------------------------------


def test_fetch_uses_expected_request(monkeypatch):
    payload = {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}
    response = make_response(200, payload)
    fake_get = install_fake_get(monkeypatch, response)

    assert api_client.fetch_response(CVE_ID) == payload

    fake_get.assert_called_once_with(
        URL,
        params={"cveId": CVE_ID},
        headers={"Accept": "application/json"},
        timeout=(3.05, 10),
        allow_redirects=False,
    )
    response.raise_for_status.assert_called_once_with()


def test_fetch_passes_key_in_header_and_not_in_url(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "fake-key-123")
    fake_get = install_fake_get(monkeypatch, make_response())

    api_client.fetch_response(CVE_ID)

    _, kwargs = fake_get.call_args
    assert kwargs["headers"] == {
        "Accept": "application/json",
        "apiKey": "fake-key-123",
    }
    assert kwargs["params"] == {"cveId": CVE_ID}
    assert "fake-key-123" not in fake_get.call_args.args[0]


def test_fetch_returns_decoded_object_without_semantic_validation(monkeypatch):
    install_fake_get(monkeypatch, make_response(200, ["not", "a", "wrapper"]))

    assert api_client.fetch_response(CVE_ID) == ["not", "a", "wrapper"]


# --- fetch_response: помилки ------------------------------------------------


@pytest.mark.parametrize(
    "error",
    [
        pytest.param(requests.exceptions.ConnectTimeout("t"), id="connect-timeout"),
        pytest.param(requests.exceptions.ReadTimeout("t"), id="read-timeout"),
        pytest.param(requests.exceptions.ConnectionError("c"), id="connection-error"),
    ],
)
def test_network_errors_are_not_swallowed(monkeypatch, error):
    fake_get = install_fake_get(monkeypatch, side_effect=error)

    with pytest.raises(type(error)):
        api_client.fetch_response(CVE_ID)

    fake_get.assert_called_once()
    assert fake_get.call_args.kwargs["timeout"] == (3.05, 10)


@pytest.mark.parametrize("status_code", [400, 403, 404, 429, 500, 503])
def test_http_errors_are_raised_and_body_is_not_decoded(monkeypatch, status_code):
    response = make_response(status_code)
    response.raise_for_status.side_effect = requests.exceptions.HTTPError(
        "error", response=response
    )
    install_fake_get(monkeypatch, response)

    with pytest.raises(requests.exceptions.HTTPError) as exc_info:
        api_client.fetch_response(CVE_ID)

    assert exc_info.value.response.status_code == status_code
    response.json.assert_not_called()


def test_status_code_alone_does_not_raise_http_error():
    # Mock(spec=Response) не виконує логіку справжнього raise_for_status().
    response = make_response(500)

    response.raise_for_status()  # не піднімає виняток


@pytest.mark.parametrize("status_code", [201, 204, 301, 302, 304])
def test_unexpected_status_is_reported(monkeypatch, status_code):
    response = make_response(status_code)
    install_fake_get(monkeypatch, response)

    with pytest.raises(api_client.UnexpectedStatusError) as exc_info:
        api_client.fetch_response(CVE_ID)

    assert exc_info.value.status_code == status_code
    response.json.assert_not_called()


def test_invalid_json_error_is_raised(monkeypatch):
    response = make_response()
    response.json.side_effect = requests.exceptions.JSONDecodeError(
        "Invalid JSON", "{", 1
    )
    install_fake_get(monkeypatch, response)

    with pytest.raises(requests.exceptions.JSONDecodeError):
        api_client.fetch_response(CVE_ID)


def test_real_requests_are_blocked_by_autouse_fixture():
    with pytest.raises(AttributeError):
        _ = requests.sessions.Session.request
