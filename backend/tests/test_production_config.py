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


def test_checkpoint_retention_requires_matching_ed25519_keypair():
    import base64
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private = Ed25519PrivateKey.generate()
    other = Ed25519PrivateKey.generate()
    private_seed = private.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    other_public = other.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    with pytest.raises(ValidationError):
        Settings(
            checkpoint_retention_enabled=True,
            checkpoint_s3_bucket="test-bucket",
            custody_signing_private_key=base64.b64encode(private_seed).decode(),
            custody_signing_public_key=base64.b64encode(other_public).decode(),
        )
