
"""Authentication, password hashing, JWT tokens, and RBAC dependencies."""

import secrets
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from typing import Optional

import bcrypt
from argon2 import PasswordHasher
from argon2.exceptions import (
    HashingError,
    InvalidHashError,
    VerificationError,
    VerifyMismatchError,
)
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.database import get_db
from app.db.models import User, UserRole


bearer_scheme = HTTPBearer(auto_error=False)

BCRYPT_MAX_PASSWORD_BYTES = 72
LEGACY_BCRYPT_PREFIXES = ("$2a$", "$2b$", "$2y$")

# Argon2id password hashing configuration.
password_hasher = PasswordHasher()

# Dummy hash used to reduce timing differences for unknown accounts.
# Generated once at application startup, never stored as a real user password.
DUMMY_PASSWORD_HASH = password_hasher.hash(
    secrets.token_urlsafe(32)
)


def hash_password(password: str) -> str:
    """Hash a new password using Argon2id."""
    return password_hasher.hash(password)


def verify_password(
    plain_password: str,
    hashed_password: str,
) -> bool:
    """Verify Argon2id or legacy bcrypt password hashes."""

    if not isinstance(plain_password, str):
        return False

    if not isinstance(hashed_password, str):
        return False

    if hashed_password.startswith("$argon2"):
        try:
            return password_hasher.verify(
                hashed_password,
                plain_password,
            )
        except (
            VerifyMismatchError,
            VerificationError,
            InvalidHashError,
            HashingError,
            TypeError,
            ValueError,
        ):
            return False

    # Legacy bcrypt verification.
    if hashed_password.startswith(LEGACY_BCRYPT_PREFIXES):
        try:
            password_bytes = plain_password.encode("utf-8")

            # Preserve historical bcrypt verification behaviour.
            return bcrypt.checkpw(
                password_bytes[:BCRYPT_MAX_PASSWORD_BYTES],
                hashed_password.encode("utf-8"),
            )
        except (ValueError, TypeError):
            return False

    return False


def needs_password_rehash(hashed_password: str) -> bool:
    """Check whether a password hash needs upgrading to current Argon2id settings."""

    if not isinstance(hashed_password, str):
        return True

    if not hashed_password.startswith("$argon2"):
        return True

    try:
        return password_hasher.check_needs_rehash(hashed_password)
    except (
        InvalidHashError,
        VerificationError,
        HashingError,
        TypeError,
        ValueError,
    ):
        return True


def can_safely_rehash_password(
    plain_password: str,
    hashed_password: str,
) -> bool:
    """
    Prevent unsafe migration of long legacy bcrypt passwords.

    Bcrypt verifies only the first 72 UTF-8 bytes. Rehashing the complete
    submitted password would bind a previously unverified suffix to the
    new Argon2id hash.

    A long legacy bcrypt password can still authenticate, but it is not
    migrated until the submitted password is at most 72 UTF-8 bytes.
    """

    if not isinstance(plain_password, str):
        return False

    if not isinstance(hashed_password, str):
        return False

    if hashed_password.startswith(LEGACY_BCRYPT_PREFIXES):
        try:
            return (
                len(plain_password.encode("utf-8"))
                <= BCRYPT_MAX_PASSWORD_BYTES
            )
        except UnicodeEncodeError:
            return False

    return True


def create_access_token(
    data: dict,
    expires_delta: Optional[timedelta] = None,
) -> str:
    """Create a signed JWT access token."""
    settings = get_settings()
    to_encode = data.copy()

    expire = datetime.now(timezone.utc) + (
        expires_delta
        if expires_delta is not None
        else timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    )

    to_encode.update({"exp": expire})

    return jwt.encode(
        to_encode,
        settings.JWT_SECRET,
        algorithm=settings.JWT_ALGORITHM,
    )


def anonymize_identifier(raw_value: str) -> str:
    """Return a deterministic privacy-preserving pseudonym hash."""
    settings = get_settings()

    digest = sha256(
        f"{settings.JWT_SECRET}:{raw_value}".encode("utf-8")
    ).hexdigest()

    return f"anon-{digest[:10]}"


def get_current_user_optional(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(
        bearer_scheme
    ),
    db: Session = Depends(get_db),
) -> Optional[User]:
    """Return the authenticated active user, or None if authentication fails."""

    if credentials is None:
        return None

    token = credentials.credentials
    settings = get_settings()

    try:
        payload = jwt.decode(
            token,
            settings.JWT_SECRET,
            algorithms=[settings.JWT_ALGORITHM],
            options={
                "require_exp": True,
                "require_sub": True,
            },
        )

        user_id = payload.get("sub")

        if not isinstance(user_id, str) or not user_id.isdigit():
            return None

        user_id_int = int(user_id)

        if user_id_int <= 0 or user_id_int > 2147483647:
            return None

    except (JWTError, ValueError, TypeError):
        return None

    return (
        db.query(User)
        .filter(
            User.id == user_id_int,
            User.is_active.is_(True),
        )
        .first()
    )


def get_current_user(
    user: Optional[User] = Depends(get_current_user_optional),
) -> User:
    """Require an authenticated user."""

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return user


def require_roles(*allowed_roles: UserRole):
    """Dependency factory enforcing RBAC roles."""

    def _checker(
        current_user: User = Depends(get_current_user),
    ) -> User:

        if current_user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions for this action.",
            )

        return current_user

    return _checker
