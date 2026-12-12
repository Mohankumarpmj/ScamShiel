"""Tests for password registration and login policies."""

import pytest
from pydantic import ValidationError

from app.schemas.auth import UserLoginRequest, UserRegisterRequest


def register(password: str) -> UserRegisterRequest:
    return UserRegisterRequest(
        email="student@example.com",
        username="student123",
        password=password,
    )


def test_registration_accepts_valid_password():
    request = register("MySecurePassphrase2026")
    assert request.password == "MySecurePassphrase2026"


def test_registration_rejects_password_shorter_than_15_characters():
    with pytest.raises(ValidationError):
        register("ShortPass123!")


def test_registration_accepts_password_with_128_characters():
    request = register("a" * 128)
    assert len(request.password) == 128


def test_registration_rejects_password_longer_than_128_characters():
    with pytest.raises(ValidationError):
        register("a" * 129)


def test_registration_rejects_common_password():
    with pytest.raises(ValidationError):
        register("passwordpassword")


def test_common_password_check_is_case_insensitive():
    with pytest.raises(ValidationError):
        register("PASSWORDPASSWORD")


def test_registration_rejects_whitespace_only_password():
    with pytest.raises(ValidationError):
        register(" " * 15)


def test_registration_allows_spaces_in_password():
    password = "My secure passphrase 2026"
    request = register(password)
    assert request.password == password


def test_registration_accepts_unicode_password():
    password = "SecurePassphrase2026தமிழ்"
    request = register(password)
    assert request.password == password


def test_login_still_accepts_existing_short_passwords():
    request = UserLoginRequest(
        email="student@example.com",
        password="Student@123",
    )
    assert request.password == "Student@123"