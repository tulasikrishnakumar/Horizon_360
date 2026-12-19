"""Application configuration for Horizon 360° Cyber Protection & NY CTI."""

from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_env: str = "development"
    app_name: str = "Horizon360-CTI"
    api_host: str = "0.0.0.0"
    api_port: int = 8000
    cors_origins: str = "http://localhost:3000"

    api_secret_key: str = "dev-secret-change-in-production"
    internal_api_key: str = "dev-internal-api-key-change-me"
    database_url: str = "sqlite+aiosqlite:///./horizon_soc.db"
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 480

    llm_provider: str = "gemini"
    llm_api_key: str = ""
    llm_model: str = "gemini-2.5-flash"

    tor_socks5_proxy: str = "socks5h://127.0.0.1:9050"

    quantum_alert_email: str = "security-alerts@horizonfamilymedgroup.com"
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = "cti-alerts@roblocksec.local"
    digest_schedule_hour_est: int = 8
    digest_schedule_minute_est: int = 0
    emergency_code_word: str = "MORSE-RED-HORIZON"

    sms_webhook_url: str = ""
    emergency_phone_numbers: str = ""

    # Monitored Horizon Family Medical Group Assets
    monitored_domains: list[str] = [
        "horizonfamilymedgroup.com",
        "mail.horizonfamilymedgroup.com",
        "portal.horizonfamilymedgroup.com",
    ]
    monitored_keywords: list[str] = [
        "horizon family medical",
        "horizonfamilymedgroup",
        "horizon medical group",
    ]

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
