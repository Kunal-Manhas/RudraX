from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "Malware Analysis Platform"
    app_env: str = "development"
    debug: bool = True

    backend_host: str = "127.0.0.1"
    backend_port: int = 8000

    database_url: str
    redis_url: str

    virustotal_api_key: str = ""

    ai_provider: str = "ollama"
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

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )


settings = Settings()
