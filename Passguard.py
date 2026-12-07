

# ==========================================
# PASSGUARD - PASSWORD STRENGTH CHECKER
# ==========================================

import getpass
import math
import re
from pathlib import Path


# Locate common.txt in the same folder as this file
COMMON_FILE = Path(__file__).with_name("common.txt")


# ==========================================
# WEEK 1 - PASSWORD CHECKING FUNCTIONS
# ==========================================

# Check password length and return a score
def check_length(pw):
    if len(pw) >= 12:
        return 2
    elif len(pw) >= 8:
        return 1
    else:
        return 0


# Check for at least one lowercase letter
def check_lowercase(pw):
    return any(c.islower() for c in pw)


# Check for at least one uppercase letter
def check_uppercase(pw):
    return any(c.isupper() for c in pw)


# Check for at least one digit
def check_digits(pw):
    return any(c.isdigit() for c in pw)


# Check for at least one special symbol
def check_symbols(pw):
    return any(
        not c.isalnum() and not c.isspace()
        for c in pw
    )


# Calculate the original password score
def calculate_score(pw):
    score = check_length(pw)

    if check_lowercase(pw):
        score += 1

    if check_uppercase(pw):
        score += 1

    if check_digits(pw):
        score += 1

    if check_symbols(pw):
        score += 1

    return score


# Classify password strength
def get_strength(score):
    if score <= 2:
        return "Weak"
    elif score <= 4:
        return "Medium"
    else:
        return "Strong"


# ==========================================
# WEEK 2 - ENTROPY
# ==========================================

# Calculate estimated password entropy
def calculate_entropy(pw):
    if not pw:
        return 0

    pool_size = 0

    if check_lowercase(pw):
        pool_size += 26

    if check_uppercase(pw):
        pool_size += 26

    if check_digits(pw):
        pool_size += 10

    if check_symbols(pw):
        pool_size += 32

    if pool_size == 0:
        return 0

    entropy = len(pw) * math.log2(pool_size)

    return round(entropy, 2)


# ==========================================
# WEEK 2 - COMMON PASSWORD DETECTION
# ==========================================

# Read common passwords from common.txt
def load_common_passwords():
    try:
        content = COMMON_FILE.read_text(encoding="utf-8")

        common_passwords = [
            line.strip().lower()
            for line in content.splitlines()
            if line.strip()
            and not line.strip().startswith("#")
        ]

        return common_passwords

    except FileNotFoundError:
        print("Warning: common.txt file not found.")
        return []


# Check whether password contains a common word
def check_common_password(pw):
    common_passwords = load_common_passwords()

    password = pw.lower()

    for common in common_passwords:
        if common in password:
            return True

    return False


# ==========================================
# WEEK 2 - KEYBOARD SEQUENCE DETECTION
# ==========================================

# Detect predictable keyboard and character sequences
def check_keyboard_sequence(pw):
    sequences = [
        "qwerty",
        "asdf",
        "zxcv",
        "1234",
        "abcd"
    ]

    password = pw.lower()

    for sequence in sequences:
        if sequence in password:
            return True

    return False


# ==========================================
# WEEK 2 - REPEATED CHARACTER DETECTION
# ==========================================

# Detect the same character repeated 4 or more times
def check_repeated_characters(pw):
    return bool(re.search(r"(.)\1{3,}", pw))


# ==========================================
# WEEK 2 - YEAR PATTERN DETECTION
# ==========================================

# Detect years between 1900 and 2099
def check_year_pattern(pw):
    return bool(re.search(r"(?:19|20)\d{2}", pw))


# ==========================================
# WEEK 2 - PATTERN WARNINGS
# ==========================================

# Collect all detected password patterns
def get_pattern_warnings(pw):
    warnings = []

    if check_common_password(pw):
        warnings.append("Common password word detected")

    if check_keyboard_sequence(pw):
        warnings.append("Keyboard or character sequence detected")

    if check_repeated_characters(pw):
        warnings.append("Repeated character pattern detected")

    if check_year_pattern(pw):
        warnings.append("Year pattern detected")

    return warnings


# Reduce score when predictable patterns are detected
def calculate_final_score(pw):
    original_score = calculate_score(pw)

    pattern_warnings = get_pattern_warnings(pw)

    final_score = original_score - len(pattern_warnings)

    # Prevent the score from going below zero
    return max(0, final_score)


# ==========================================
# PASSWORD IMPROVEMENT TIPS
# ==========================================

# Generate password improvement suggestions
def get_tips(pw):
    tips = []

    if len(pw) < 12:
        tips.append("Use at least 12 characters.")

    if not check_lowercase(pw):
        tips.append("Add at least one lowercase letter.")

    if not check_uppercase(pw):
        tips.append("Add at least one uppercase letter.")

    if not check_digits(pw):
        tips.append("Add at least one number.")

    if not check_symbols(pw):
        tips.append("Add at least one symbol.")

    if check_common_password(pw):
        tips.append("Avoid common words or passwords.")

    if check_keyboard_sequence(pw):
        tips.append("Avoid keyboard or sequential patterns.")

    if check_repeated_characters(pw):
        tips.append("Avoid repeating the same character 4 or more times.")

    if check_year_pattern(pw):
        tips.append("Avoid using a year in your password.")

    return tips


# ==========================================
# MAIN PROGRAM
# ==========================================

def main():

    # Display the PassGuard welcome message
    print("\n" + "=" * 40)
    print("       PASSGUARD - PASSWORD CHECKER")
    print("=" * 40)
    print("Your typing is hidden for privacy.")
    print("Press Enter on an empty line to quit.")
    print()

    # Ask the user to enter a password securely
    password = getpass.getpass(
        "Enter a password to check: "
    )

    # Exit if the user enters an empty password
    if not password:
        print("No password entered. Exiting PassGuard.")
        return

    # Calculate original password score
    original_score = calculate_score(password)

    # Detect password patterns
    pattern_warnings = get_pattern_warnings(password)

    # Reduce score according to detected patterns
    score = max(
        0,
        original_score - len(pattern_warnings)
    )

    # Determine password strength
    strength = get_strength(score)

    # Calculate estimated password entropy
    entropy = calculate_entropy(password)

    # Display password strength
    print(f"\nStrength: {strength} ({score}/6)")

    # Display estimated entropy
    print(f"Estimated Entropy: {entropy} bits")

    # Display detected patterns
    if pattern_warnings:
        print("\nPassword pattern warnings:")

        for warning in pattern_warnings:
            print("-", warning)

    # Generate improvement suggestions
    tips = get_tips(password)

    # Display suggestions
    if tips:
        print("\nSuggestions to improve your password:")

        for tip in tips:
            print("-", tip)

    elif not pattern_warnings:
        print("No tips needed - nice password!")


# Run the program only when this file is executed directly
# This prevents the main program from running during pytest
if __name__ == "__main__":
    main()


