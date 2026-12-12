
"""Pytest fixtures providing isolated SQLite database and FastAPI TestClient."""

import os

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

# Set test environment before importing application modules.
os.environ["ENVIRONMENT"] = "test"

from app.core.auth_protection import login_attempt_protector
from app.core.rate_limit import rate_limiter
from app.db.database import Base, get_db
from app.db.seed import seed_database
from app.main import app


@pytest.fixture()
def test_db_session(tmp_path):
    """Provide an isolated SQLite database for each test."""

    db_file = tmp_path / "test_scamshield.db"

    engine = create_engine(
        f"sqlite:///{db_file.as_posix()}",
        connect_args={"check_same_thread": False},
    )

    TestingSessionLocal = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=engine,
    )

    Base.metadata.create_all(bind=engine)

    db = TestingSessionLocal()

    try:
        seed_database(db)
        yield db
    finally:
        db.close()
        engine.dispose()


@pytest.fixture()
def client(test_db_session):
    """Provide a FastAPI test client with isolated authentication state."""

    # Reset global protection state before each test.
    rate_limiter.reset()
    login_attempt_protector.reset()

    def _override_get_db():
        try:
            yield test_db_session
        finally:
            pass

    app.dependency_overrides[get_db] = _override_get_db

    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.clear()

        # Prevent state leaking into subsequent tests.
        rate_limiter.reset()
        login_attempt_protector.reset()
