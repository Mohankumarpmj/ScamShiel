
"""Application configuration loaded from environment variables."""

from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parents[2]

_DEFAULT_DEV_JWT_VALUE = (
    "dev-only-change-this-to-a-long-random-secret-key"
)


class Settings(BaseSettings):
    """Centralized configuration for ScamShield backend."""

    APP_NAME: str = "ScamShield"
    APP_VERSION: str = "1.0.0"
    ENVIRONMENT: str = "development"
    DEBUG: bool = True

    DATABASE_URL: str = f"sqlite:///{(BASE_DIR / 'scamshield.db').as_posix()}"
    REDIS_URL: str = "redis://127.0.0.1:6379/0"

    JWT_SECRET: str = _DEFAULT_DEV_JWT_VALUE
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60

    CORS_ORIGINS: str = (
        "http://localhost:3000,http://localhost:5173,"
        "http://127.0.0.1:5173"
    )

    OPENPHISH_FEED_URL: str = (
        "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"
    )
    URLHAUS_FEED_URL: str = "https://urlhaus.abuse.ch/downloads/text_online/"
    FEED_REFRESH_HOURS: int = 12
    ENABLE_LIVE_WHOIS: bool = False
    REQUEST_TIMEOUT_SECONDS: int = 10
    MAX_URL_LENGTH: int = 2048

    TELEGRAM_BOT_TOKEN: str = ""
    TELEGRAM_WEBHOOK_SECRET: str = "dev-webhook-secret-change-me"
    SCAMSHIELD_API_URL: str = "http://127.0.0.1:8000"

    RATE_LIMIT_DEFAULT: str = "120/minute"
    RATE_LIMIT_ANALYZE: str = "60/minute"
    RATE_LIMIT_REPORT: str = "20/minute"

    MODEL_PATH: str = str(
        BASE_DIR / "data" / "models" / "scam_classifier.joblib"
    )
    DATASET_PATH: str = str(BASE_DIR / "data" / "scam_dataset.csv")

    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR.parent / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @model_validator(mode="after")
    def validate_production_security(self):
        """Enforce security requirements in production."""

        if self.ENVIRONMENT.lower() == "production":
            if (
                self.JWT_SECRET == _DEFAULT_DEV_JWT_VALUE
                or len(self.JWT_SECRET) < 32
            ):
                raise ValueError(
                    "Production requires a secure JWT_SECRET "
                    "of at least 32 characters."
                )

            if self.DEBUG:
                raise ValueError(
                    "DEBUG must be False in production."
                )

        return self

    @property
    def cors_origin_list(self) -> List[str]:
        """Return configured CORS origins as a list."""

        return [
            origin.strip()
            for origin in self.CORS_ORIGINS.split(",")
            if origin.strip()
        ]


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings."""

    return Settings()
