
"""Create a moderator account for local development only."""

import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_DIR))

from getpass import getpass

from pydantic import TypeAdapter, ValidationError

from app.core.config import get_settings
from app.core.security import hash_password
from app.db.database import SessionLocal
from app.db.models import User, UserRole
from app.schemas.auth import UserRegisterRequest


def main():
    settings = get_settings()

    if settings.ENVIRONMENT.lower() != "development":
        print("ERROR: This script is only allowed in development.")
        return

    print("\n=== ScamShield Moderator Account Setup ===")

    email = input("Moderator email: ").strip().lower()
    username = input("Moderator username: ").strip()

    try:
        TypeAdapter(UserRegisterRequest).validate_python({
            "email": email,
            "username": username,
            "password": "TemporaryValidationPass123"
        })
    except ValidationError:
        print("ERROR: Invalid email or username.")
        return

    password = getpass("Moderator password (minimum 8 characters): ")
    confirm_password = getpass("Confirm password: ")

    if not 8 <= len(password) <= 128:
        print("ERROR: Password must contain 8-128 characters.")
        return

    if password != confirm_password:
        print("ERROR: Passwords do not match.")
        return

    db = SessionLocal()

    try:
        existing = db.query(User).filter(
            (User.email == email) | (User.username == username)
        ).first()

        if existing:
            print("ERROR: Email or username already exists.")
            return

        moderator = User(
            email=email,
            username=username,
            hashed_password=hash_password(password),
            role=UserRole.MODERATOR,
            is_active=True,
        )

        db.add(moderator)
        db.commit()
        db.refresh(moderator)

        print("\nModerator account created successfully.")
        print("User ID:", moderator.id)
        print("Username:", moderator.username)
        print("Role:", moderator.role.value)

    except Exception:
        db.rollback()
        print("ERROR: Moderator account creation failed.")

    finally:
        db.close()


if __name__ == "__main__":
    main()
