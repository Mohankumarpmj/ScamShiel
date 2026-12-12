
"""Account-level failed-login protection against brute-force attacks."""

import hashlib
import hmac
import math
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Deque, Dict, Optional

from fastapi import HTTPException, status

from app.core.config import get_settings


@dataclass(frozen=True)
class LoginAttemptReservation:
    """Represents an admitted login attempt."""

    account_key: str
    generation: int


class FailedLoginProtector:
    """Thread-safe account-level failed-login protection."""

    MAX_FAILED_ATTEMPTS = 10
    WINDOW_SECONDS = 15 * 60
    MAX_TRACKED_ACCOUNTS = 10_000
    CLEANUP_INTERVAL = 60
    CAPACITY_RETRY_SECONDS = 60

    def __init__(self) -> None:
        self._failures: Dict[str, Deque[float]] = {}
        self._in_flight: Dict[str, int] = {}
        self._generations: Dict[str, int] = {}

        self._last_cleanup = 0.0
        self._lock = threading.Lock()

    @staticmethod
    def _account_key(email: str) -> str:
        """Generate a privacy-preserving account tracking key."""

        settings = get_settings()
        normalized_email = str(email).strip().casefold()

        return hmac.new(
            settings.JWT_SECRET.encode("utf-8"),
            normalized_email.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    def _prune_attempts(
        self,
        attempts: Deque[float],
        now: float,
    ) -> None:
        """Remove failed attempts outside the observation window."""

        cutoff = now - self.WINDOW_SECONDS

        while attempts and attempts[0] <= cutoff:
            attempts.popleft()

    def _cleanup(self, now: float) -> None:
        """Remove expired account buckets without pending requests."""

        for account_key, attempts in list(self._failures.items()):
            self._prune_attempts(attempts, now)

            if not attempts and not self._in_flight.get(account_key, 0):
                del self._failures[account_key]
                self._generations.pop(account_key, None)

        self._last_cleanup = now

    def check_allowed(self, email: str) -> LoginAttemptReservation:
        """
        Atomically reserve an account login attempt.

        Both failed attempts and currently executing attempts count
        toward the account threshold.
        """

        account_key = self._account_key(email)
        now = time.monotonic()

        with self._lock:

            if (
                now - self._last_cleanup >= self.CLEANUP_INTERVAL
                or len(self._failures) >= self.MAX_TRACKED_ACCOUNTS
            ):
                self._cleanup(now)

            attempts = self._failures.get(account_key)

            if attempts is None:

                if len(self._failures) >= self.MAX_TRACKED_ACCOUNTS:
                    raise HTTPException(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        detail="Login temporarily unavailable. Please try again later.",
                        headers={
                            "Retry-After": str(self.CAPACITY_RETRY_SECONDS)
                        },
                    )

                attempts = deque()
                self._failures[account_key] = attempts
                self._generations[account_key] = 0

            self._prune_attempts(attempts, now)

            in_flight = self._in_flight.get(account_key, 0)

            if len(attempts) + in_flight >= self.MAX_FAILED_ATTEMPTS:

                if len(attempts) >= self.MAX_FAILED_ATTEMPTS:
                    remaining = (
                        attempts[0] + self.WINDOW_SECONDS - now
                    )

                    retry_after = max(
                        1,
                        math.ceil(remaining),
                    )
                else:
                    # Requests already executing occupy the remaining slots.
                    retry_after = 1

                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Too many login attempts. Please try again later.",
                    headers={"Retry-After": str(retry_after)},
                )

            self._in_flight[account_key] = in_flight + 1

            return LoginAttemptReservation(
                account_key=account_key,
                generation=self._generations[account_key],
            )

    def finish_attempt(
        self,
        reservation: LoginAttemptReservation,
        success: Optional[bool],
    ) -> None:
        """
        Finish a reserved attempt.

        True: successful credential verification; clear failure history.
        False: failed credentials; record the failure.
        None: release reservation without recording a failure.
        """

        now = time.monotonic()
        account_key = reservation.account_key

        with self._lock:

            in_flight = self._in_flight.get(account_key, 0)

            if in_flight <= 0:
                raise RuntimeError(
                    "Login attempt reservation was already released."
                )

            if in_flight == 1:
                self._in_flight.pop(account_key)
            else:
                self._in_flight[account_key] = in_flight - 1

            current_generation = self._generations.get(
                account_key,
                reservation.generation,
            )

            attempts = self._failures.get(account_key)

            # Ignore outcomes from requests that started before
            # another successful login reset the account history.
            if reservation.generation == current_generation:

                if success is True:
                    if attempts is not None:
                        attempts.clear()

                    self._generations[account_key] = (
                        current_generation + 1
                    )

                elif success is False:
                    if attempts is not None:
                        self._prune_attempts(attempts, now)
                        attempts.append(now)

            # Remove the bucket when no failures or requests remain.
            attempts = self._failures.get(account_key)

            if (
                attempts is not None
                and not attempts
                and not self._in_flight.get(account_key, 0)
            ):
                self._failures.pop(account_key, None)
                self._generations.pop(account_key, None)

    def reset(self) -> None:
        """Clear all account tracking and pending reservations."""

        with self._lock:
            self._failures.clear()
            self._in_flight.clear()
            self._generations.clear()
            self._last_cleanup = 0.0


login_attempt_protector = FailedLoginProtector()
