"""Contraseñas, tokens de sesión, CSRF y límite de intentos de login."""

import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import UTC, datetime, timedelta

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError

from app.config import get_settings

SESSION_COOKIE = "boss_session"
CSRF_COOKIE = "boss_csrf"
CSRF_HEADER = "X-CSRF-Token"
MIN_PASSWORD_LENGTH = 10

_hasher = PasswordHasher()
# Hash fijo para gastar el mismo tiempo cuando el correo no existe (evita enumerar usuarios).
_DUMMY_HASH = _hasher.hash("boss-dummy-password")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str | None) -> bool:
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerifyMismatchError, InvalidHashError):
        return False


def create_session_token(user_id: int) -> str:
    s = get_settings()
    now = datetime.now(UTC)
    payload = {"sub": str(user_id), "iat": now, "exp": now + timedelta(minutes=s.token_minutes)}
    return jwt.encode(payload, s.secret_key, algorithm="HS256")


def read_session_token(token: str) -> int | None:
    try:
        payload = jwt.decode(token, get_settings().secret_key, algorithms=["HS256"])
        return int(payload["sub"])
    except (jwt.PyJWTError, KeyError, ValueError):
        return None


def new_csrf_token() -> str:
    return secrets.token_urlsafe(32)


class LoginRateLimiter:
    """Ventana deslizante en memoria. Suficiente para una sola instancia del backend."""

    def __init__(self) -> None:
        self._fails: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def _prune(self, key: str, now: float, window: int) -> deque[float]:
        q = self._fails[key]
        while q and now - q[0] > window:
            q.popleft()
        return q

    def blocked(self, key: str) -> bool:
        s = get_settings()
        with self._lock:
            return len(self._prune(key, time.monotonic(), s.login_window_seconds)) >= s.login_max_attempts

    def fail(self, key: str) -> None:
        s = get_settings()
        with self._lock:
            self._prune(key, time.monotonic(), s.login_window_seconds).append(time.monotonic())

    def reset(self, key: str | None = None) -> None:
        with self._lock:
            if key is None:
                self._fails.clear()
            else:
                self._fails.pop(key, None)


login_limiter = LoginRateLimiter()
