
"""Tests for password hash edge cases and safe hash migration."""

import bcrypt

from app.core.security import (
    can_safely_rehash_password,
    needs_password_rehash,
    verify_password,
)


def make_bcrypt_hash(password: bytes) -> str:
    """Create a legacy bcrypt hash for testing."""
    return bcrypt.hashpw(
        password,
        bcrypt.gensalt(),
    ).decode("utf-8")


def test_long_legacy_bcrypt_password_is_not_safely_rehashed():
    effective_password = "A" * 72
    submitted_password = effective_password + "unverified-suffix"

    legacy_hash = make_bcrypt_hash(
        effective_password.encode("utf-8")
    )

    # Historical bcrypt verification still works.
    assert verify_password(submitted_password, legacy_hash)

    # The unverified suffix must not be migrated into Argon2id.
    assert not can_safely_rehash_password(
        submitted_password,
        legacy_hash,
    )


def test_72_byte_legacy_bcrypt_password_can_be_rehashed():
    password = "A" * 72
    legacy_hash = make_bcrypt_hash(password.encode("utf-8"))

    assert verify_password(password, legacy_hash)

    assert can_safely_rehash_password(
        password,
        legacy_hash,
    )

    assert needs_password_rehash(legacy_hash)


def test_short_legacy_bcrypt_password_can_be_rehashed():
    password = "LegacyPassword@123"
    legacy_hash = make_bcrypt_hash(password.encode("utf-8"))

    assert verify_password(password, legacy_hash)

    assert can_safely_rehash_password(
        password,
        legacy_hash,
    )


def test_malformed_argon2_hash_fails_safely():
    malformed_hash = "$argon2id$invalid-hash"

    assert not verify_password(
        "SomePassword123",
        malformed_hash,
    )

    assert needs_password_rehash(malformed_hash)


def test_malformed_bcrypt_hash_fails_safely():
    malformed_hash = "$2b$not-a-valid-bcrypt-hash"

    assert not verify_password(
        "SomePassword123",
        malformed_hash,
    )


def test_unsupported_hash_format_fails_safely():
    assert not verify_password(
        "SomePassword123",
        "unsupported-hash-format",
    )


def test_non_string_hash_fails_safely():
    assert not verify_password(
        "SomePassword123",
        None,
    )
