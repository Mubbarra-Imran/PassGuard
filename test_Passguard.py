
import Passguard


# Test password length
def test_short_password_length():
    assert Passguard.check_length("abc") == 0


def test_medium_password_length():
    assert Passguard.check_length("Password1") == 1


def test_long_password_length():
    assert Passguard.check_length("Password123!") == 2


# Test entropy
def test_entropy_calculation():
    entropy = Passguard.calculate_entropy("abcdefgh")

    assert entropy > 0


# Test common password detection
def test_common_password_detection(monkeypatch, tmp_path):
    common_file = tmp_path / "common.txt"
    common_file.write_text("password\nadmin\n")

    monkeypatch.setattr(
        Passguard,
        "COMMON_FILE",
        common_file
    )

    assert Passguard.check_common_password(
        "Password2024!"
    ) is True


# Test keyboard sequence detection
def test_keyboard_sequence_detection():
    assert Passguard.check_keyboard_sequence(
        "MyQwerty2024!"
    ) is True


# Test repeated characters
def test_repeated_character_detection():
    assert Passguard.check_repeated_characters(
        "Abc1111!"
    ) is True


# Test year detection
def test_year_pattern_detection():
    assert Passguard.check_year_pattern(
        "Password2004!"
    ) is True


# Test pattern-based score reduction
def test_pattern_reduces_score(monkeypatch, tmp_path):
    common_file = tmp_path / "common.txt"
    common_file.write_text("password\n")

    monkeypatch.setattr(
        Passguard,
        "COMMON_FILE",
        common_file
    )

    password = "Password2024!"

    original_score = Passguard.calculate_score(password)
    final_score = Passguard.calculate_final_score(password)

    assert final_score < original_score


# Test strength classification
def test_strength_classification():
    assert Passguard.get_strength(1) == "Weak"
    assert Passguard.get_strength(3) == "Medium"
    assert Passguard.get_strength(5) == "Strong"
