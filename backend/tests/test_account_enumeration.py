
"""Tests for account-enumeration resistance."""

import app.api.v1.auth as auth_module

from app.core.security import DUMMY_PASSWORD_HASH
from app.db.models import User


def register_user(client, email, username, password="StrongPassword@123"):
    return client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "username": username,
            "password": password,
        },
    )


def login_user(client, email, password):
    return client.post(
        "/api/v1/auth/login",
        json={
            "email": email,
            "password": password,
        },
    )


def test_unknown_email_uses_dummy_hash_and_generic_response(
    client,
    monkeypatch,
):
    """Unknown accounts should perform dummy password verification."""

    registered = register_user(
        client,
        "enumeration@test.com",
        "enumeration_user",
    )

    assert registered.status_code == 201

    original_verify = auth_module.verify_password
    verified_hashes = []

    def verify_spy(password, hashed_password):
        verified_hashes.append(hashed_password)
        return original_verify(password, hashed_password)

    monkeypatch.setattr(
        auth_module,
        "verify_password",
        verify_spy,
    )

    known_email_response = login_user(
        client,
        "enumeration@test.com",
        "WrongPassword@123",
    )

    unknown_email_response = login_user(
        client,
        "unknown-account@test.com",
        "WrongPassword@123",
    )

    assert known_email_response.status_code == 401
    assert unknown_email_response.status_code == 401

    assert (
        known_email_response.json()["detail"]
        == unknown_email_response.json()["detail"]
    )

    assert verified_hashes[-1] == DUMMY_PASSWORD_HASH


def test_disabled_account_returns_generic_login_response(
    client,
    test_db_session,
):
    """Disabled accounts should not receive a distinguishable response."""

    registration = register_user(
        client,
        "disabled@test.com",
        "disabled_user",
    )

    assert registration.status_code == 201

    user = (
        test_db_session.query(User)
        .filter(User.email == "disabled@test.com")
        .first()
    )

    assert user is not None

    user.is_active = False
    test_db_session.commit()

    response = login_user(
        client,
        "disabled@test.com",
        "StrongPassword@123",
    )

    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid email or password."


def test_duplicate_email_and_username_share_generic_response(client):
    """Duplicate registration details should not identify which field exists."""

    registration = register_user(
        client,
        "duplicate@test.com",
        "duplicate_user",
    )

    assert registration.status_code == 201

    duplicate_email = register_user(
        client,
        "duplicate@test.com",
        "different_username",
    )

    duplicate_username = register_user(
        client,
        "different@test.com",
        "duplicate_user",
    )

    assert duplicate_email.status_code == 409
    assert duplicate_username.status_code == 409

    assert (
        duplicate_email.json()["detail"]
        == duplicate_username.json()["detail"]
        == "Unable to create an account with the provided details."
    )
