from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="K1_")

    port: int = 8765
    data_dir: Path = ROOT / "data"
    repo_dir: Path = ROOT          # the git checkout that carries the encrypted `sync/` folder
    sync_enabled: bool = True      # set K1_SYNC_ENABLED=false to turn syncing off on this laptop
    openrouter_model: str = "anthropic/claude-sonnet-5.5"  # verified against OpenRouter in phase 5
    openrouter_base_url: str = "https://openrouter.ai/api/v1"
    max_llm_calls_per_day: int = 100
    keychain_service: str = "k1-tracker-openrouter"

    @property
    def db_path(self) -> Path:
        return self.data_dir / "k1.sqlite3"

    @property
    def vault_dir(self) -> Path:
        return self.data_dir / "vault"


settings = Settings()


def harden_process() -> None:
    """Owner-only files; keep upload temp files inside the private data directory."""
    import os
    import tempfile

    os.umask(0o077)
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    settings.data_dir.chmod(0o700)
    tmp = settings.data_dir / "tmp"
    tmp.mkdir(exist_ok=True)
    tmp.chmod(0o700)
    tempfile.tempdir = str(tmp)


def sweep_tmp() -> int:
    """Delete leftover upload/OCR spool files (plaintext) from a previous run that did not exit cleanly."""
    tmp = settings.data_dir / "tmp"
    n = 0
    if tmp.is_dir():
        for f in tmp.iterdir():
            if f.is_file() and not f.is_symlink():
                f.unlink()
                n += 1
    return n
