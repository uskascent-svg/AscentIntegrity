from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
class Settings(BaseSettings):
    app_env: str = "development"
    app_name: str = "AscentIntegrity"
    secret_key: str = "unsafe-development-secret-change-before-use"
    database_url: str = "postgresql+psycopg://ascent:change-me@localhost:5432/ascentintegrity"
    storage_root: str = "./private_storage"
    max_upload_bytes: int = 15 * 1024 * 1024
    allow_dev_registration: bool = True
    cors_origins: str = "http://localhost:5173"
    blockchain_rpc_url: str = ""
    blockchain_contract_address: str = ""
    blockchain_private_key: str = ""
    custody_signing_private_key: str = ""  # Base64-encoded 32-byte Ed25519 seed; keep in a secret manager.
    model_config = SettingsConfigDict(env_file="../.env", extra="ignore")

    @model_validator(mode="after")
    def validate_security_settings(self):
        if len(self.secret_key) < 32:
            raise ValueError("SECRET_KEY must contain at least 32 characters")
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
        return self

settings = Settings()
