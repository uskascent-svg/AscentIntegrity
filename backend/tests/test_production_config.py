import pytest
from pydantic import ValidationError
from app.config import Settings


def test_production_rejects_default_signing_secret():
    with pytest.raises(ValidationError):
        Settings(app_env="production", secret_key="unsafe-development-secret-change-before-use", allow_dev_registration=False,
                 cors_origins="https://integrity.example")


def test_production_rejects_development_registration():
    with pytest.raises(ValidationError):
        Settings(app_env="production", secret_key="x" * 48,
                 allow_dev_registration=True, cors_origins="https://integrity.example")


def test_production_rejects_wildcard_cors():
    with pytest.raises(ValidationError):
        Settings(app_env="production", secret_key="x" * 48,
                 allow_dev_registration=False, cors_origins="*")


def test_production_accepts_explicit_https_origin_and_strong_secret():
    config = Settings(app_env="production", secret_key="x" * 48,
                      allow_dev_registration=False,
                      cors_origins="https://integrity.example")
    assert config.app_env == "production"
