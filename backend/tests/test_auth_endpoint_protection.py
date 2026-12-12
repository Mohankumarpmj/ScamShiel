
"""Integration tests for account-level login abuse protection."""

from app.core.auth_protection import FailedLoginProtector


MODERATOR_EMAIL = "moderator@scamshield.in"
MODERATOR_PASSWORD = "Moderator@123"
WRONG_PASSWORD = "WrongPassword@Test123"


def attempt_login(client, password):
    """Send a login request using the seeded moderator account."""

    return client.post(
        "/api/v1/auth/login",
        json={
            "email": MODERATOR_EMAIL,
            "password": password,
        },
    )


def test_login_endpoint_throttles_after_failed_attempts(client):
    """The eleventh failed login attempt should receive HTTP 429."""

    for _ in range(FailedLoginProtector.MAX_FAILED_ATTEMPTS):
        response = attempt_login(client, WRONG_PASSWORD)
        assert response.status_code == 401

    blocked_response = attempt_login(client, WRONG_PASSWORD)

    assert blocked_response.status_code == 429
    assert "Retry-After" in blocked_response.headers
    assert int(blocked_response.headers["Retry-After"]) > 0


def test_successful_login_resets_failed_attempt_history(client):
    """A successful login should clear previous failed attempts."""

    # Record nine failed attempts.
    for _ in range(FailedLoginProtector.MAX_FAILED_ATTEMPTS - 1):
        response = attempt_login(client, WRONG_PASSWORD)
        assert response.status_code == 401

    # Correct credentials should still be accepted.
    successful_response = attempt_login(
        client,
        MODERATOR_PASSWORD,
    )

    assert successful_response.status_code == 200
    assert "access_token" in successful_response.json()

    # The previous failures must have been cleared.
    for _ in range(FailedLoginProtector.MAX_FAILED_ATTEMPTS):
        response = attempt_login(client, WRONG_PASSWORD)
        assert response.status_code == 401

    # The next failed attempt should now be throttled.
    blocked_response = attempt_login(client, WRONG_PASSWORD)

    assert blocked_response.status_code == 429
    assert "Retry-After" in blocked_response.headers
