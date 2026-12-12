
"""Authentication and user schemas."""

from datetime import datetime

from pydantic import BaseModel, Field, field_validator

from app.db.models import UserRole


EMAIL_PATTERN = r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$"

# Starter blocklist of common and predictable passwords.
# This is not a substitute for a comprehensive compromised-password database.
COMMON_PASSWORDS = frozenset(
    {
        "passwordpassword",
        "password123456",
        "123456789012345",
        "1234567890123456",
        "qwertyuiopasdfg",
        "qwertyuiopasdfgh",
        "letmeinletmein",
        "adminadminadmin",
        "iloveyouiloveyou",
        "welcome1234567",
    }
)


class UserRegisterRequest(BaseModel):
    email: str = Field(
        ...,
        min_length=5,
        max_length=255,
        pattern=EMAIL_PATTERN,
    )
    username: str = Field(
        ...,
        min_length=3,
        max_length=50,
        pattern=r"^[a-zA-Z0-9_.-]+$",
    )
    password: str = Field(
        ...,
        min_length=15,
        max_length=128,
    )

    @field_validator("email")
    @classmethod
    def normalize_email(cls, v: str) -> str:
        return v.strip().lower()

    @field_validator("password")
    @classmethod
    def validate_password_strength(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("Password cannot contain only whitespace.")

        if v.casefold() in COMMON_PASSWORDS:
            raise ValueError("This password is too common. Choose another password.")

        return v


class UserLoginRequest(BaseModel):
    email: str = Field(
        ...,
        min_length=5,
        max_length=255,
        pattern=EMAIL_PATTERN,
    )
    password: str = Field(
        ...,
        min_length=1,
        max_length=128,
    )

    @field_validator("email")
    @classmethod
    def normalize_email(cls, v: str) -> str:
        return v.strip().lower()


class UserOut(BaseModel):
    id: int
    email: str
    username: str
    role: UserRole
    is_active: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut
