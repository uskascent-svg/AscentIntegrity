import pytest

from app.config import Settings
from app.rate_limit import LoginRateLimiter
from app.security import hash_password, needs_rehash, verify_password


def test_new_passwords_use_argon2id_and_verify():
    password_hash = hash_password("a-long-development-password")

    assert password_hash.startswith("$argon2id$")
    assert verify_password("a-long-development-password", password_hash)
    assert not verify_password("wrong-development-password", password_hash)
    assert not needs_rehash(password_hash)


def test_login_limiter_blocks_after_configured_attempts():
    limiter = LoginRateLimiter(max_attempts=2, window_seconds=60)

    assert limiter.allow("client:user@example.com")
    assert limiter.allow("client:user@example.com")
    assert not limiter.allow("client:user@example.com")
    limiter.clear("client:user@example.com")
    assert limiter.allow("client:user@example.com")


def test_upload_and_login_limits_are_validated():
    with pytest.raises(ValueError):
        Settings(secret_key="x" * 48, max_upload_bytes=0)
    with pytest.raises(ValueError):
        Settings(secret_key="x" * 48, login_max_attempts=0)
