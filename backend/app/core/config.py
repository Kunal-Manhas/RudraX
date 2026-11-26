import re
from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, model_validator
from sqlalchemy.engine import make_url
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "Malware Analysis Platform"
    app_env: str = "development"
    debug: bool = True

    backend_host: str = "127.0.0.1"
    backend_port: int = 8000

    database_url: str
    profile: Literal["local", "cloud"] = "local"
    redis_url: str = ""
    cloud_access_token: SecretStr = SecretStr("")
    cors_origins: list[str] = []
    upload_limit_bytes: int | None = Field(default=None, gt=0, le=100 * 1024 * 1024)
    job_timeout_seconds: int = Field(default=25, ge=2, le=60)
    cloud_queue_limit: int = Field(default=8, ge=1, le=16)
    cloud_result_limit: int = Field(default=100, ge=1, le=200)
    threat_intel_provider: Literal["virustotal", "disabled"] = "virustotal"
    dynamic_provider: Literal["external", "disabled"] = "disabled"

    virustotal_api_key: str = ""

    ai_provider: Literal["disabled", "ollama", "gemini", "openai"] = "ollama"
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = ""

    gemini_api_key: str = ""

    cape_api_url: str = ""
    cape_api_token: str = ""

    sample_storage_path: str = "./storage/samples"
    result_storage_path: str = "./storage/results"
    report_storage_path: str = "./storage/reports"
    quarantine_storage_path: str = "./storage/quarantine"
    ghidra_headless_path: str = ""

    @property
    def max_upload_bytes(self) -> int:
        return self.upload_limit_bytes or (2 * 1024 * 1024 if self.profile == "cloud" else 100 * 1024 * 1024)

    @model_validator(mode="after")
    def validate_profile(self):
        if self.profile == "local":
            if not self.redis_url:
                raise ValueError("Local profile requires REDIS_URL.")
            return self
        if self.debug or self.max_upload_bytes > 4 * 1024 * 1024:
            raise ValueError("Cloud profile requires DEBUG=false and uploads capped at 4 MiB.")
        try:
            database = make_url(self.database_url)
        except Exception:
            raise ValueError("Invalid cloud database URL.") from None
        if (
            database.drivername != "postgresql+psycopg" or not database.host
            or database.query.get("sslmode") not in {"require", "verify-ca", "verify-full"}
        ):
            raise ValueError("Cloud requires a PostgreSQL psycopg URL with TLS enabled.")
        if not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", self.cloud_access_token.get_secret_value()):
            raise ValueError("Cloud demo access requires a URL-safe token of 32 to 128 characters.")
        for origin in self.cors_origins:
            url = urlsplit(origin)
            if (url.scheme != "https" or not url.hostname or "*" in url.hostname
                or url.path or url.query or url.fragment or url.username):
                raise ValueError("CORS requires exact HTTPS origins.")
        return self

    model_config = SettingsConfigDict(
        hide_input_in_errors=True,
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )


settings = Settings()
