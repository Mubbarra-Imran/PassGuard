# PassGuard – Password Strength & Breach Checker

**Week 3: HIBP Pwned Passwords Range API**

PassGuard is a Python learning project that checks password strength, estimates entropy, detects common patterns, and checks whether a password appears in the Have I Been Pwned (HIBP) Pwned Passwords dataset.

## Features

### Week 1
- Hidden password input using Python's `getpass`.
- Password strength score out of 6.
- Weak, Medium and Strong classifications.
- Suggestions for improving password strength.

### Week 2
- Entropy estimation using `length × log2(character pool size)`.
- Common password detection using `common.txt`.
- Keyboard-sequence detection.
- Repeated-character detection.
- Year-pattern detection.

### Week 3
- SHA-1 hashing using `hashlib`.
- HIBP Pwned Passwords range API integration.
- K-anonymity: only the first five characters of the SHA-1 hash are sent.
- The remaining hash suffix is compared locally.
- Request timeout and friendly network-error handling.
- Automated tests using mocked network requests.

## Privacy and security

PassGuard does **not** send the original password or the complete SHA-1 hash to HIBP. The SHA-1 hash is generated locally. Only its first five hexadecimal characters are included in the HTTPS API request. HIBP returns matching hash suffixes, and PassGuard compares the suffix locally.

The request also uses the `Add-Padding: true` header. Entries with a count of zero are ignored by the matching logic.

SHA-1 is used here because it is the hash format required by the HIBP Pwned Passwords range API. It is not being used to store passwords. PassGuard does not save entered passwords.

**Important:** A password not found in this dataset is not guaranteed to be safe or secret. A breached password should not be reused.

## Requirements

- Python 3.9 or newer
- Internet connection for a live breach check
- `requests` and `pytest` Python packages

## Installation

Open a terminal in the project folder and run:

```bash
py -m pip install -r requirements.txt
```

If `py` is unavailable, use:

```bash
python -m pip install -r requirements.txt
```

## Run PassGuard

```bash
py Passguard.py
```

Enter a password when prompted. The password is hidden while typing.

For the internship's required demonstration, enter:

```text
password
```

The HIBP service should report a positive breach count for this known demonstration password when the service is reachable. The exact count can change as the dataset is updated.

## Run automated tests

```bash
py -m pytest -v
```

All network calls in the tests are mocked, so the test suite does not need an internet connection.

## Project files

```text
PassGuard/
├── Passguard.py
├── test_Passguard.py
├── common.txt
├── requirements.txt
└── README.md
```

## API reference

- [Have I Been Pwned – Pwned Passwords API documentation](https://haveibeenpwned.com/API/v3#PwnedPasswords)

## Learning note

This project is for educational purposes. It demonstrates password-strength checks, hashing, privacy-preserving range queries, HTTP requests, exception handling and unit testing. It is not a replacement for a professional password manager or a complete security audit.
