from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="K1_")

    port: int = 8765
    data_dir: Path = ROOT / "data"
    openrouter_model: str = "anthropic/claude-sonnet-5.5"  # verified against OpenRouter in phase 5
    openrouter_base_url: str = "https://openrouter.ai/api/v1"
    keychain_service: str = "k1-tracker-openrouter"

    @property
    def db_path(self) -> Path:
        return self.data_dir / "k1.sqlite3"

    @property
    def vault_dir(self) -> Path:
        return self.data_dir / "vault"


settings = Settings()
