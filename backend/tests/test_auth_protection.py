
"""Unit tests for account-level failed-login protection."""

from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from app.core.auth_protection import FailedLoginProtector


@pytest.fixture
def protector(monkeypatch):
    """Create an isolated protector with a test-only secret."""

    monkeypatch.setattr(
        "app.core.auth_protection.get_settings",
        lambda: SimpleNamespace(
            JWT_SECRET="test-secret-key-for-auth-protection"
        ),
    )

    return FailedLoginProtector()


def record_failed_attempt(protector, email):
    """Reserve and finalize one failed login attempt."""

    reservation = protector.check_allowed(email)
    protector.finish_attempt(reservation, False)
    return reservation


def test_first_ten_failed_attempts_are_allowed(protector):
    """The first ten failed attempts should be recorded."""

    for _ in range(10):
        record_failed_attempt(protector, "user@example.com")

    key = protector._account_key("user@example.com")

    assert len(protector._failures[key]) == 10


def test_eleventh_attempt_is_throttled(protector):
    """The next attempt after ten failures should return HTTP 429."""

    for _ in range(10):
        record_failed_attempt(protector, "user@example.com")

    with pytest.raises(HTTPException) as exc:
        protector.check_allowed("user@example.com")

    assert exc.value.status_code == 429
    assert "Retry-After" in exc.value.headers
    assert int(exc.value.headers["Retry-After"]) > 0


def test_expired_failures_no_longer_block_login(
    protector,
    monkeypatch,
):
    """Failed attempts should expire after the configured window."""

    clock = [1000.0]

    monkeypatch.setattr(
        "app.core.auth_protection.time.monotonic",
        lambda: clock[0],
    )

    for _ in range(10):
        record_failed_attempt(protector, "user@example.com")

    clock[0] += protector.WINDOW_SECONDS + 1

    reservation = protector.check_allowed("user@example.com")

    assert reservation is not None

    # Release the admitted attempt without recording another failure.
    protector.finish_attempt(reservation, None)


def test_successful_login_clears_failed_attempts(protector):
    """Successful authentication should clear failure history."""

    email = "user@example.com"

    for _ in range(5):
        record_failed_attempt(protector, email)

    reservation = protector.check_allowed(email)

    protector.finish_attempt(reservation, True)

    key = protector._account_key(email)

    assert key not in protector._failures

    # The account should be allowed again.
    new_reservation = protector.check_allowed(email)

    assert new_reservation is not None

    protector.finish_attempt(new_reservation, None)


def test_account_keys_are_normalized_and_private(protector):
    """Account keys should be normalized HMACs, not raw email addresses."""

    key_one = protector._account_key(" User@Example.com ")
    key_two = protector._account_key("user@example.com")

    assert key_one == key_two
    assert key_one != "user@example.com"
    assert "user@example.com" not in key_one


def test_failed_attempts_are_isolated_by_account(protector):
    """One account's failed attempts should not block another account."""

    for _ in range(10):
        record_failed_attempt(protector, "first@example.com")

    second_reservation = protector.check_allowed(
        "second@example.com"
    )

    assert second_reservation is not None

    protector.finish_attempt(second_reservation, None)


def test_maximum_tracked_accounts_is_enforced(
    protector,
    monkeypatch,
):
    """New accounts should be rejected when tracking capacity is full."""

    monkeypatch.setattr(protector, "MAX_TRACKED_ACCOUNTS", 1)

    first_reservation = protector.check_allowed("first@example.com")
    protector.finish_attempt(first_reservation, False)

    with pytest.raises(HTTPException) as exc:
        protector.check_allowed("second@example.com")

    assert exc.value.status_code == 429
    assert exc.value.headers["Retry-After"] == "60"


def test_concurrent_reservations_respect_account_limit(protector):
    """Concurrent requests must not reserve more than ten account slots."""

    email = "concurrent@example.com"

    def reserve_attempt(_):
        try:
            return protector.check_allowed(email)
        except HTTPException as exc:
            assert exc.status_code == 429
            return None

    # Submit thirty simultaneous reservations for the same account.
    with ThreadPoolExecutor(max_workers=20) as executor:
        results = list(executor.map(reserve_attempt, range(30)))

    reservations = [
        reservation
        for reservation in results
        if reservation is not None
    ]

    # Exactly ten requests should be admitted.
    assert len(reservations) == protector.MAX_FAILED_ATTEMPTS

    # Finalize all admitted requests as failed attempts.
    for reservation in reservations:
        protector.finish_attempt(reservation, False)

    # Another request must now be rejected.
    with pytest.raises(HTTPException) as exc:
        protector.check_allowed(email)

    assert exc.value.status_code == 429
