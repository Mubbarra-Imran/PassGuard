"""
PassGuard - Password Strength, Pattern and Breach Checker
Week 3: Have I Been Pwned Pwned Passwords range API.

Privacy: the password is hashed locally. Only the first five characters
of its SHA-1 hash are sent to the HIBP range endpoint. The password and
the complete hash are never sent or saved.
"""

import hashlib
import math
import re
from pathlib import Path
from getpass import getpass

import requests

HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/{}"
REQUEST_TIMEOUT = 10
COMMON_PASSWORDS_FILE = Path(__file__).with_name("common.txt")


def load_common_passwords(file_path=COMMON_PASSWORDS_FILE):
    """Load common passwords as lowercase strings."""
    try:
        with open(file_path, "r", encoding="utf-8") as file:
            return {line.strip().lower() for line in file if line.strip()}
    except FileNotFoundError:
        return set()


def calculate_entropy(password):
    """Estimate password entropy in bits using its character pool."""
    if not password:
        return 0.0

    pool_size = 0
    if any(char.islower() for char in password):
        pool_size += 26
    if any(char.isupper() for char in password):
        pool_size += 26
    if any(char.isdigit() for char in password):
        pool_size += 10
    if any(not char.isalnum() for char in password):
        pool_size += 32

    if pool_size == 0:
        return 0.0
    return len(password) * math.log2(pool_size)


def detect_patterns(password, common_passwords=None):
    """Return human-readable warnings for common or predictable patterns."""
    common_passwords = common_passwords or load_common_passwords()
    lowered = password.lower()
    warnings = []

    if lowered in common_passwords:
        warnings.append("Common password detected.")

    common_words = ("password", "admin", "welcome", "letmein", "qwerty")
    if any(word in lowered for word in common_words) and lowered not in common_passwords:
        warnings.append("Common password word detected.")

    keyboard_sequences = (
        "qwerty", "asdf", "zxcv", "12345", "23456",
        "98765", "87654", "qwert", "asdfg",
    )
    if any(sequence in lowered for sequence in keyboard_sequences):
        warnings.append("Keyboard sequence detected.")

    if re.search(r"(.)\1{2,}", password):
        warnings.append("Repeated character pattern detected.")

    if re.search(r"(?:19|20)\d{2}", password):
        warnings.append("Year pattern detected.")

    return warnings


def calculate_strength(password, common_passwords=None):
    """
    Return a score out of 6 and a strength label.
    Base points: length (0-2), lowercase, uppercase, digit and symbol (1 each).
    Predictable patterns reduce the score by one point each.
    """
    score = 0
    if len(password) >= 12:
        score += 2
    elif len(password) >= 8:
        score += 1

    score += int(any(char.islower() for char in password))
    score += int(any(char.isupper() for char in password))
    score += int(any(char.isdigit() for char in password))
    score += int(any(not char.isalnum() for char in password))

    warnings = detect_patterns(password, common_passwords)
    score = max(0, score - len(warnings))
    score = min(score, 6)

    if score <= 2:
        label = "Weak"
    elif score <= 4:
        label = "Medium"
    else:
        label = "Strong"

    return score, label, warnings


def analyze_password(password, common_passwords=None):
    """Combine Week 2 password checks into one report dictionary."""
    score, strength, warnings = calculate_strength(password, common_passwords)
    suggestions = []

    if len(password) < 12:
        suggestions.append("Use at least 12 characters.")
    if not any(char.islower() for char in password):
        suggestions.append("Add lowercase letters.")
    if not any(char.isupper() for char in password):
        suggestions.append("Add uppercase letters.")
    if not any(char.isdigit() for char in password):
        suggestions.append("Add numbers.")
    if not any(not char.isalnum() for char in password):
        suggestions.append("Add symbols.")
    if warnings:
        suggestions.append("Avoid common words, keyboard sequences, repeated characters and years.")

    return {
        "score": score,
        "strength": strength,
        "entropy": calculate_entropy(password),
        "warnings": warnings,
        "suggestions": suggestions,
    }


def check_password_breach(password, timeout=REQUEST_TIMEOUT):
    """
    Check a password using HIBP's k-anonymity range API.

    Returns:
        {"breached": bool, "count": int, "error": str|None}

    Only the first five SHA-1 hash characters are sent to HIBP.
    The full hash suffix is compared locally.
    """
    if not isinstance(password, str) or not password:
        return {"breached": False, "count": 0, "error": "Please enter a non-empty password."}

    sha1_hash = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1_hash[:5], sha1_hash[5:]
    url = HIBP_RANGE_URL.format(prefix)

    headers = {
        "Add-Padding": "true",
        "User-Agent": "PassGuard-Password-Checker",
    }

    try:
        response = requests.get(url, headers=headers, timeout=timeout)
        response.raise_for_status()
    except requests.exceptions.Timeout:
        return {
            "breached": False,
            "count": 0,
            "error": "The breach-check service took too long to respond. Please try again.",
        }
    except requests.exceptions.RequestException:
        return {
            "breached": False,
            "count": 0,
            "error": "Could not connect to the breach-check service. Check your internet connection and try again.",
        }

    for line in response.text.splitlines():
        if ":" not in line:
            continue
        returned_suffix, count_text = line.strip().split(":", 1)
        if returned_suffix.upper() == suffix:
            try:
                count = int(count_text.strip())
            except ValueError:
                continue
            if count > 0:
                return {"breached": True, "count": count, "error": None}

    return {"breached": False, "count": 0, "error": None}


def print_report(password):
    """Print the strength, entropy, pattern and breach report."""
    report = analyze_password(password)
    print("\n========== PASSGUARD SECURITY REPORT ==========")
    print(f"Strength       : {report['strength']} ({report['score']}/6)")
    print(f"Estimated entropy: {report['entropy']:.2f} bits")

    if report["warnings"]:
        print("\nWarnings:")
        for warning in report["warnings"]:
            print(f"- {warning}")
    else:
        print("\nWarnings       : No common patterns detected.")

    if report["suggestions"]:
        print("\nSuggestions:")
        for suggestion in report["suggestions"]:
            print(f"- {suggestion}")

    print("\nChecking known password breaches...")
    breach = check_password_breach(password)

    if breach["error"]:
        print(f"Breach status  : Unable to check. {breach['error']}")
    elif breach["breached"]:
        print("Breach status  : BREACHED")
        print(f"Breach count   : Found {breach['count']:,} times in the HIBP dataset.")
        print("Recommendation : Do not use this password. Choose a unique password.")
    else:
        print("Breach status  : Not found in the HIBP Pwned Passwords dataset.")
        print("Note           : This does not guarantee that a password is completely safe.")

    print("================================================")
    print("Privacy note: Your password and complete hash were not sent to HIBP.")


def main():
    print("PassGuard - Password Strength & Breach Checker")
    print("Your password is hidden while you type.")
    password = getpass("Enter a password to check: ")
    if not password:
        print("No password entered. Exiting.")
        return
    print_report(password)


if __name__ == "__main__":
    main()
