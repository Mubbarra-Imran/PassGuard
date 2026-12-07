# Passguard - Password Strength & Pattern Checker

Passguard is a Python command-line tool that evaluates password strength, estimates password entropy, detects common password patterns, and provides suggestions to improve password security.

The password is hidden while typing and is not stored by the program.

## Features

- Password strength evaluation (Weak, Medium, Strong).
- Password length and character-type checking.
- Estimated password entropy in bits.
- Common password word detection using `common.txt`.
- Keyboard sequence detection.
- Repeated character detection.
- Year pattern detection.
- Warnings for detected password patterns.
- Suggestions to improve password security.
- Automated testing using pytest.

## Requirements

- Python 3.6+
- pytest (required only for running tests).

## Installation & Run

Clone the repository:

```bash
git clone https://github.com/Mubbarra-Imran/PassGuard.git
cd PassGuard
```

Run the program:

```bash
python Passguard.py
```

## Scoring (out of 6)

- **Length:** Under 8 characters = 0, 8 to 11 characters = 1, 12 or more characters = 2.
- **Character types:** +1 each for lowercase letters, uppercase letters, digits, and symbols.

| Score | Strength |
| ----- | -------- |
| 0–2   | Weak     |
| 3–4   | Medium   |
| 5–6   | Strong   |

Detected predictable patterns can also reduce the password score.

## Entropy Estimation

Passguard estimates password entropy using the following formula:

```text
Entropy = Password Length × log2(Character Pool Size)
```

Entropy is displayed in bits and provides an estimate of password unpredictability.

## Password Pattern Detection

Passguard checks for:

- Common password words.
- Keyboard sequences.
- Repeated characters.
- Year patterns.

When a predictable pattern is detected, Passguard displays a warning and suggests improvements.

## Example Output

```text
========================================
       PASSGUARD - PASSWORD CHECKER
========================================

Your typing is hidden for privacy.

Strength: Medium (4/6)
Estimated Entropy: 85.21 bits

Password pattern warnings:
- Common password word detected
- Year pattern detected

Suggestions to improve your password:
- Avoid common words or passwords.
- Avoid using a year in your password.
```

## Running Tests

Install pytest if needed:

```bash
python -m pip install pytest
```

Run the automated tests:

```bash
python -m pytest -v
```

Passguard currently includes 10 automated test cases covering password strength, entropy calculation, common password detection, pattern detection, and scoring.

## Project Limitations

- Entropy is an estimate, not a guarantee of password security.
- Pattern detection depends on the implemented rules and the contents of `common.txt`.
- Passguard does not perform an online check against known breached-password databases.

## Disclaimer

Passguard is an educational cybersecurity project developed for learning password security concepts. Test it using sample passwords, never other people's private passwords.

## Author

**Mubbarra Imran**
