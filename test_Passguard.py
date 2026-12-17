"""Automated tests for PassGuard. All network calls are mocked; no internet is needed."""

import hashlib
from unittest.mock import Mock, patch

import requests

from Passguard import (
    analyze_password,
    calculate_entropy,
    calculate_strength,
    check_password_breach,
    detect_patterns,
)


def make_hibp_response(password, count=123):
    """Build a fake HIBP response containing the supplied password's hash suffix."""
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    suffix = digest[5:]
    return f"{suffix}:{count}\n"


def test_entropy_empty_password_is_zero():
    assert calculate_entropy("") == 0.0


def test_entropy_increases_with_length_for_same_character_pool():
    assert calculate_entropy("abcdefgh") < calculate_entropy("abcdefghijkl")


def test_common_password_is_detected():
    assert "Common password detected." in detect_patterns("password")


def test_keyboard_sequence_is_detected():
    assert "Keyboard sequence detected." in detect_patterns("abcQWERTYxyz")


def test_repeated_characters_are_detected():
    assert "Repeated character pattern detected." in detect_patterns("Abc111!xyz")


def test_year_pattern_is_detected():
    assert "Year pattern detected." in detect_patterns("Mubbarra2004!")


def test_strength_returns_valid_label_and_score():
    score, label, warnings = calculate_strength("Mubbarra!Safe927")
    assert 0 <= score <= 6
    assert label in {"Weak", "Medium", "Strong"}
    assert isinstance(warnings, list)


def test_analysis_contains_week_two_fields():
    report = analyze_password("Example!Password927")
    assert {"score", "strength", "entropy", "warnings", "suggestions"} <= set(report)


@patch("Passguard.requests.get")
def test_breached_password_returns_count_and_sends_only_prefix(mock_get):
    password = "password"
    mock_response = Mock()
    mock_response.text = make_hibp_response(password, 987)
    mock_response.raise_for_status.return_value = None
    mock_get.return_value = mock_response

    result = check_password_breach(password)

    assert result == {"breached": True, "count": 987, "error": None}
    requested_url = mock_get.call_args.args[0]
    expected_prefix = hashlib.sha1(password.encode()).hexdigest().upper()[:5]
    assert requested_url == f"https://api.pwnedpasswords.com/range/{expected_prefix}"
    # The word "password" is part of the API hostname; inspect only the sent path value.
    assert requested_url.rsplit("/", 1)[-1] != password
    assert len(requested_url.rsplit("/", 1)[-1]) == 5
    assert mock_get.call_args.kwargs["timeout"] > 0
    assert mock_get.call_args.kwargs["headers"]["Add-Padding"] == "true"


@patch("Passguard.requests.get")
def test_password_not_found_returns_zero(mock_get):
    mock_response = Mock()
    mock_response.text = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:5\n"
    mock_response.raise_for_status.return_value = None
    mock_get.return_value = mock_response

    result = check_password_breach("A-unique-test-password-927!")

    assert result["breached"] is False
    assert result["count"] == 0
    assert result["error"] is None


@patch("Passguard.requests.get", side_effect=requests.exceptions.Timeout)
def test_timeout_returns_friendly_error(mock_get):
    result = check_password_breach("ExamplePassword!927")
    assert result["breached"] is False
    assert "too long" in result["error"].lower()


@patch("Passguard.requests.get", side_effect=requests.exceptions.ConnectionError)
def test_connection_error_returns_friendly_error(mock_get):
    result = check_password_breach("ExamplePassword!927")
    assert result["breached"] is False
    assert "internet connection" in result["error"].lower()


@patch("Passguard.requests.get")
def test_http_error_returns_friendly_error(mock_get):
    mock_response = Mock()
    mock_response.raise_for_status.side_effect = requests.exceptions.HTTPError
    mock_get.return_value = mock_response

    result = check_password_breach("ExamplePassword!927")
    assert result["breached"] is False
    assert result["error"] is not None


@patch("Passguard.requests.get")
def test_malformed_response_does_not_crash(mock_get):
    mock_response = Mock()
    mock_response.text = "not-a-valid-line\nalso-invalid"
    mock_response.raise_for_status.return_value = None
    mock_get.return_value = mock_response

    result = check_password_breach("ExamplePassword!927")
    assert result == {"breached": False, "count": 0, "error": None}


def test_empty_password_is_rejected_without_network_call():
    with patch("Passguard.requests.get") as mock_get:
        result = check_password_breach("")
    assert result["error"] is not None
    mock_get.assert_not_called()
