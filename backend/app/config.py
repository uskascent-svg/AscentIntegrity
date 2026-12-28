import base64

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
class Settings(BaseSettings):
    app_env: str = "development"
    app_name: str = "AscentIntegrity"
    secret_key: str = "unsafe-development-secret-change-before-use"
    database_url: str = "postgresql+psycopg://ascent:replace-with-a-unique-local-password@localhost:5432/ascentintegrity"
    storage_root: str = "./private_storage"
    max_upload_bytes: int = 15 * 1024 * 1024
    login_max_attempts: int = 5
    login_window_seconds: int = 900
    allow_dev_registration: bool = True
    cors_origins: str = "http://localhost:5173"
    blockchain_rpc_url: str = ""
    blockchain_contract_address: str = ""
    blockchain_private_key: str = ""
    certificate_signing_private_key: str = ""
    certificate_signing_key_id: str = "ascent-dev-ed25519-1"
    custody_signing_private_key: str = ""  # Base64-encoded 32-byte Ed25519 seed; keep in a secret manager.
    custody_signing_public_key: str = ""  # Independently distributed base64 Ed25519 public key.
    checkpoint_retention_enabled: bool = False
    checkpoint_s3_bucket: str = ""
    checkpoint_s3_region: str = "us-east-1"
    checkpoint_s3_endpoint_url: str = ""
    checkpoint_s3_access_key_id: str = ""
    checkpoint_s3_secret_access_key: str = ""
    checkpoint_s3_prefix: str = "ascentintegrity/custody-checkpoints"
    checkpoint_retention_days: int = 3650
    model_config = SettingsConfigDict(env_file="../.env", extra="ignore")

    @model_validator(mode="after")
    def validate_security_settings(self):
        if len(self.secret_key) < 32:
            raise ValueError("SECRET_KEY must contain at least 32 characters")
        if self.max_upload_bytes < 1 or self.max_upload_bytes > 1024 * 1024 * 1024:
            raise ValueError("MAX_UPLOAD_BYTES must be between 1 byte and 1 GiB")
        if self.login_max_attempts < 1 or self.login_window_seconds < 1:
            raise ValueError("Login rate-limit settings must be positive")
        if self.app_env.lower() == "production":
            if self.secret_key == "unsafe-development-secret-change-before-use":
                raise ValueError("Production requires a unique, randomly generated SECRET_KEY")
            if self.allow_dev_registration:
                raise ValueError("ALLOW_DEV_REGISTRATION must be false in production")
            origins = [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]
            if not origins or "*" in origins:
                raise ValueError("Production CORS_ORIGINS must be explicit; wildcard origins are forbidden")
            if any(not origin.startswith("https://") for origin in origins):
                raise ValueError("Production CORS origins must use HTTPS")
        if self.checkpoint_retention_enabled:
            if not self.checkpoint_s3_bucket:
                raise ValueError("CHECKPOINT_S3_BUCKET is required when checkpoint retention is enabled")
            if not self.custody_signing_private_key or not self.custody_signing_public_key:
                raise ValueError("Checkpoint retention requires signing private and independently pinned public keys")
            if not 1 <= self.checkpoint_retention_days <= 36500:
                raise ValueError("CHECKPOINT_RETENTION_DAYS must be between 1 and 36500")
            if bool(self.checkpoint_s3_access_key_id) != bool(self.checkpoint_s3_secret_access_key):
                raise ValueError("Both CHECKPOINT_S3_ACCESS_KEY_ID and CHECKPOINT_S3_SECRET_ACCESS_KEY must be set together")
            try:
                private_raw = base64.b64decode(self.custody_signing_private_key, validate=True)
                public_raw = base64.b64decode(self.custody_signing_public_key, validate=True)
                if len(private_raw) != 32 or len(public_raw) != 32:
                    raise ValueError("Ed25519 keys must decode to 32 bytes")
                derived_public = Ed25519PrivateKey.from_private_bytes(private_raw).public_key().public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw,
                )
                if derived_public != public_raw:
                    raise ValueError("CUSTODY_SIGNING_PUBLIC_KEY does not match CUSTODY_SIGNING_PRIVATE_KEY")
            except Exception as exc:
                raise ValueError(f"Invalid custody checkpoint Ed25519 key configuration: {exc}") from exc
        return self

settings = Settings()
