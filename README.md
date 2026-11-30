# PassGuard - Password Strength Checker

A simple Python command-line tool that checks how strong a password is and gives tips to improve it. The password is hidden while typing and is never saved.

## Run

```bash
python Passguard.py
```

Requires Python 3.6+. No extra packages needed.

## Scoring (out of 6)

- **Length:** under 8 = 0, 8 to 11 = 1, 12 or more = 2
- **Character types:** +1 each for lowercase, uppercase, digit, and symbol

| Score | Strength |
|---|---|
| 0 to 2 | Weak |
| 3 to 4 | Medium |
| 5 to 6 | Strong |

## Example

```
Strength: Medium (4/6)

Suggestions to improve your password:
- Use at least 12 characters.
- Add at least one symbol.
```

## Limitations

PassGuard only checks length and character types. It does not detect common passwords, so `Password1!` is still rated Strong.


## Ethical Use and Legal Disclaimer

This project is designed to run locally on your own machine.

Scanning or attacking systems you do not own or have
written permission to test is illegal.

This project is for educational purposes only.
