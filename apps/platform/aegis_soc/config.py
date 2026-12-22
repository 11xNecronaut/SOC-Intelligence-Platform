from __future__ import annotations
import os
from dataclasses import dataclass


def _bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    database_url: str = os.getenv("DATABASE_URL", "sqlite:///./data/aegis_soc.db")
    redis_url: str = os.getenv("REDIS_URL", "redis://localhost:6379/0")
    api_token: str = os.getenv("AEGIS_API_TOKEN", "dev-only-change-me")
    log_level: str = os.getenv("LOG_LEVEL", "INFO")
    auto_analyze: bool = _bool("AUTO_ANALYZE", True)
    ollama_url: str = os.getenv("OLLAMA_URL", "")
    ollama_model: str = os.getenv("OLLAMA_MODEL", "qwen3:8b")
    ollama_timeout: float = float(os.getenv("OLLAMA_TIMEOUT_SECONDS", "90"))
    aegisrag_url: str = os.getenv("AEGISRAG_INTEGRATION_URL", "").strip()
    aegisrag_token: str = os.getenv("AEGISRAG_API_TOKEN", "")
    aegisrag_timeout: float = float(os.getenv("AEGISRAG_TIMEOUT_SECONDS", "60"))
    sigma_rules_dir: str = os.getenv("SIGMA_RULES_DIR", "")


settings = Settings()
