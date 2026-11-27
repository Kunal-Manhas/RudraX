import os
import re
from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, field_validator, model_validator
from sqlalchemy.engine import make_url
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "RudraX"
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
    cloud_requests_per_minute: int = Field(default=120, ge=10, le=600)
    cloud_upload_mode: Literal["demo", "private"] = "demo"
    private_upload_token: SecretStr = SecretStr("")
    advanced_static_enabled: bool = False
    advanced_static_components: list[Literal["capstone", "lief", "yara"]] = ["capstone", "lief", "yara"]
    advanced_static_timeout_seconds: int = Field(default=26, ge=2, le=30)
    demo_approved_sha256: list[str] = Field(default_factory=list, max_length=32)
    virustotal_minute_limit: int = Field(default=4, ge=0, le=4)
    virustotal_daily_limit: int = Field(default=500, ge=0, le=500)
    triage_daily_limit: int = Field(default=60, ge=0, le=500)
    threat_intel_provider: Literal["virustotal", "disabled"] = "virustotal"
    dynamic_provider: Literal["triage", "hybrid_analysis", "external", "disabled"] = "disabled"
    triage_public_submissions: bool = False
    triage_api_key: SecretStr = SecretStr("")
    triage_approved_sha256: list[str] = Field(default_factory=list, max_length=16)
    triage_timeout_seconds: int = Field(default=12, ge=4, le=20)
    hybrid_analysis_api_key: SecretStr = SecretStr("")
    hybrid_analysis_submission_approved: bool = False
    hybrid_analysis_environment_id: int | None = Field(default=None, gt=0, le=10000)
    hybrid_analysis_approved_sha256: list[str] = Field(default_factory=list, max_length=16)
    hybrid_analysis_daily_limit: int = Field(default=0, ge=0, le=100)
    hybrid_analysis_timeout_seconds: int = Field(default=10, ge=4, le=20)
    virustotal_timeout_seconds: int = Field(default=20, ge=2, le=30)

    virustotal_api_key: str = ""

    ai_provider: Literal["disabled", "ollama", "gemini", "openai"] = "ollama"
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = ""

    gemini_api_key: SecretStr = SecretStr("")
    gemini_model: str = Field(default="", max_length=128, pattern=r"^[A-Za-z0-9_.-]+$|^$")
    openai_api_key: SecretStr = SecretStr("")
    ai_reporting_enabled: bool = False
    ai_model: str = Field(default="", max_length=128, pattern=r"^[A-Za-z0-9_.-]*$")
    ai_allow_paid: bool = False
    ai_gemini_free_confirmed: bool = False
    ai_timeout_seconds: int = Field(default=15, ge=4, le=30)
    ai_max_input_bytes: int = Field(default=8192, ge=2048, le=32768)
    ai_max_output_tokens: int = Field(default=512, ge=128, le=2048)
    ai_retry_limit: int = Field(default=0, ge=0, le=2)
    ai_daily_request_limit: int = Field(default=5, ge=0, le=100)
    ai_report_capacity: int = Field(default=200, ge=1, le=1000)

    cape_api_url: str = ""
    cape_api_token: str = ""

    sample_storage_path: str = "./storage/samples"
    result_storage_path: str = "./storage/results"
    report_storage_path: str = "./storage/reports"
    quarantine_storage_path: str = "./storage/quarantine"
    ghidra_container_image: str = ""

    @property
    def max_upload_bytes(self) -> int:
        return self.upload_limit_bytes or (2 * 1024 * 1024 if self.profile == "cloud" else 100 * 1024 * 1024)

    @field_validator("app_name")
    @classmethod
    def normalize_legacy_name(cls, value: str) -> str:
        return "RudraX" if value == "Malware Analysis Platform" else value

    @field_validator("hybrid_analysis_environment_id", mode="before")
    @classmethod
    def empty_hybrid_environment(cls, value):
        return None if value == "" else value

    @model_validator(mode="after")
    def validate_profile(self):
        allowlists = self.triage_approved_sha256 + self.hybrid_analysis_approved_sha256 + self.demo_approved_sha256
        if any(not re.fullmatch(r"[a-f0-9]{64}", digest) for digest in allowlists):
            raise ValueError("Fixture allowlists must contain lowercase SHA-256 digests.")
        if self.profile == "local":
            if self.cloud_upload_mode == "private":
                raise ValueError("Private file intake requires an isolated cloud-profile test or staging host.")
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
        if (self.cloud_upload_mode == "demo"
                and not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", self.cloud_access_token.get_secret_value())):
            raise ValueError("Cloud demo access requires a URL-safe token of 32 to 128 characters.")
        if self.cloud_upload_mode == "private":
            if not self.private_upload_allowed():
                raise ValueError("Private file intake requires an isolated cloud-profile test or staging host.")
            token = self.private_upload_token.get_secret_value()
            if (not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", token)
                    or token == self.cloud_access_token.get_secret_value()):
                raise ValueError("Private intake requires a separate URL-safe access token of 32 to 128 characters.")
        if self.app_env == "production":
            if database.query.get("sslmode") != "verify-full":
                raise ValueError("Cloud production requires PostgreSQL hostname verification.")
            if not self.cors_origins:
                raise ValueError("Cloud production requires an explicit CORS origin allowlist.")
        for origin in self.cors_origins:
            url = urlsplit(origin)
            if (url.scheme != "https" or not url.hostname or "*" in url.hostname
                or url.path or url.query or url.fragment or url.username):
                raise ValueError("CORS requires exact HTTPS origins.")
        return self

    def private_upload_allowed(self) -> bool:
        host = (make_url(self.database_url).host or "").rstrip(".").lower()
        return (
            self.profile == "cloud" and self.app_env in {"test", "development", "staging"}
            and "RENDER" not in os.environ and "RENDER_SERVICE_ID" not in os.environ
            and host in {"127.0.0.1", "::1", "localhost"}
        )

    model_config = SettingsConfigDict(
        hide_input_in_errors=True,
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )


settings = Settings()
