
# ==========================================
# PASSGUARD - PASSWORD STRENGTH CHECKER
# ==========================================

# Import getpass to hide password while typing
import getpass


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
    return any(not c.isalnum() and not c.isspace() for c in pw)


# Calculate the total password score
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

    return tips


# ==========================================
# MAIN PROGRAM
# ==========================================

# Display the PassGuard welcome message
print("\n" + "=" * 40)
print("       PASSGUARD - PASSWORD CHECKER")
print("=" * 40)
print("Your typing is hidden for privacy.")
print("Press Enter on an empty line to quit.")
print()


# Ask the user to enter a password securely
password = getpass.getpass("Enter a password to check: ")


# Exit if the user enters an empty password
if not password:
    print("No password entered. Exiting PassGuard.")

else:
    # Calculate password score
    score = calculate_score(password)

    # Determine password strength
    strength = get_strength(score)

    # Display password strength
    print(f"\nStrength: {strength} ({score}/6)")

    # Generate improvement suggestions
    tips = get_tips(password)

    # Display suggestions if any requirements are missing
    if tips:
        print("\nSuggestions to improve your password:")

        for tip in tips:
            print("-", tip)

    else:
        print("No tips needed - nice password!")

