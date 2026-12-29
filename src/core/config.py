"""
Konfigurasi global python-moon-api.
Semua modul (*_mod) mengambil setting dari sini, bukan baca os.environ sendiri.
"""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from .lib_errors import ConfigError

# ── Path dasar proyek ──────────────────────────────────────────────
# src/core/config.py -> parent = core, parent.parent = src, parent.parent.parent = root
CORE_DIR = Path(__file__).resolve().parent
SRC_DIR = CORE_DIR.parent
PROJECT_ROOT = SRC_DIR.parent


# ── Sub-config per kelompok modul ──────────────────────────────────
class AppConfig(BaseModel):
    name: str = "MoonAPI"
    env: Literal["dev", "staging", "prod"] = "dev"
    debug: bool = True
    timezone: str = "Asia/Jakarta"


class LogsConfig(BaseModel):
    level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    dir: Path = PROJECT_ROOT / "logs"
    to_file: bool = True
    max_bytes: int = 5 * 1024 * 1024  # 10 MB
    backup_count: int = 3


class DatabaseConfig(BaseModel):
    url: str = "sqlite:///moon.db"
    echo: bool = True
    pool_size: int = 40
    timeout: int = 60


class AuthConfig(BaseModel):
    secret_key: SecretStr = SecretStr("")
    algorithm: str = "HS256"
    access_token_expire_minutes: int = 60
    api_key_header: str = "X-API-Key"


class HttpConfig(BaseModel):
    """Dipakai oleh http_mod, fetcher_mod, web_mod, scraper_mod."""
    timeout: int = 60
    max_retries: int = 5
    user_agent: str = "MonzDevAPI/1.0"
    proxy: str | None = None
    verify_ssl: bool = True


class ScraperConfig(BaseModel):
    headless: bool = True
    browser: Literal["chromium", "firefox", "webkit"] = "chromium"
    page_timeout_ms: int = 60000 # 60 SEC TIMEOUT TO SCRAPE


class DownloaderConfig(BaseModel):
    dir: Path = PROJECT_ROOT / "downloads"
    max_size_mb: int = 100
    chunk_size: int = 8192
    concurrent: int = 2


class ConverterConfig(BaseModel):
    """converter_mod / file_conv_mod, generator_mod/qr_mod."""
    output_dir: Path = PROJECT_ROOT / "output"
    temp_dir: Path = PROJECT_ROOT / "tmp"
    qr_default_size: int = 256


class ExecConfig(BaseModel):
    """exec_mod — batasi eksekusi biar aman."""
    timeout_seconds: int = 10
    allowed_dirs: list[Path] = Field(default_factory=lambda: [PROJECT_ROOT / "tmp"])
    allow_network: bool = False


class EncryptorConfig(BaseModel):
    key: SecretStr = SecretStr("change-me-32-bytes-key")
    default_algorithm: str = "AES-256-GCM"


class BotConfig(BaseModel):
    """bot_mod."""
    token: SecretStr | None = None
    webhook_url: str | None = None
    polling_interval: float = 1.0


class AiConfig(BaseModel):
    """ai_mod."""
    api_key: SecretStr | None = None
    model: str = "gpt-4o-mini"
    base_url: str | None = None
    temperature: float = 0.7
    max_tokens: int = 2048


class McpConfig(BaseModel):
    """mcp_mod."""
    server_url: str | None = None
    timeout: float = 30.0
    enabled: bool = False


class TypeCheckerConfig(BaseModel):
    strict: bool = False
    fail_on_any: bool = False


class ModulesConfig(BaseModel):
    """
    Daftar modul sesuai struktur src/.
    Bisa dipakai core/moon.py untuk auto-discovery / feature-flag.
    """
    ai_mod: bool = True
    app_mod: bool = True
    auth_mod: bool = True
    bot_mod: bool = False
    converter_mod: bool = True
    database_mod: bool = True
    downloader_mod: bool = True
    encryptor_mod: bool = True
    exec_mod: bool = False
    fetcher_mod: bool = True
    generator_mod: bool = True
    http_mod: bool = True
    logs_mod: bool = True
    mcp_mod: bool = False
    scraper_mod: bool = True
    type_checker_mod: bool = True
    web_mod: bool = True

    def enabled_names(self) -> list[str]:
        return [name for name, on in self.model_dump().items() if on]


# ── Root Settings ──────────────────────────────────────────────────
class MoonConfig(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="MOON_",          # MOON_DEBUG=true, MOON_HTTP__TIMEOUT=10
        env_nested_delimiter="__",   # nested pakai double underscore
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app: AppConfig = Field(default_factory=AppConfig)
    logs: LogsConfig = Field(default_factory=LogsConfig)
    database: DatabaseConfig = Field(default_factory=DatabaseConfig)
    auth: AuthConfig = Field(default_factory=AuthConfig)
    http: HttpConfig = Field(default_factory=HttpConfig)
    scraper: ScraperConfig = Field(default_factory=ScraperConfig)
    downloader: DownloaderConfig = Field(default_factory=DownloaderConfig)
    converter: ConverterConfig = Field(default_factory=ConverterConfig)
    exec: ExecConfig = Field(default_factory=ExecConfig)
    encryptor: EncryptorConfig = Field(default_factory=EncryptorConfig)
    bot: BotConfig = Field(default_factory=BotConfig)
    ai: AiConfig = Field(default_factory=AiConfig)
    mcp: McpConfig = Field(default_factory=McpConfig)
    type_checker: TypeCheckerConfig = Field(default_factory=TypeCheckerConfig)
    modules: ModulesConfig = Field(default_factory=ModulesConfig)

    @model_validator(mode="after")
    def _validate_and_prepare(self) -> "MoonConfig":
        for folder in (
            self.logs.dir,
            self.downloader.dir,
            self.converter.output_dir,
            self.converter.temp_dir,
        ):
            try:
                folder.mkdir(parents=True, exist_ok=True)
            except OSError as e:
                raise ConfigError(f"Gagal membuat direktori '{folder}': {e}") from e

        # 2) Proteksi dasar: prod tidak boleh pakai secret default
        if self.app.env == "prod":
            if self.auth.secret_key.get_secret_value() == "change-me-in-production":
                raise ConfigError("MOON_AUTH__SECRET_KEY wajib diganti saat env=prod")
            if self.app.debug:
                raise ConfigError("MOON_APP__DEBUG tidak boleh True saat env=prod")

        return self

    def to_safe_dict(self) -> dict:
        """Dump config tanpa membocorkan secret (aman untuk log)."""
        return self.model_dump(mode="json", exclude={
            "auth": {"secret_key"},
            "encryptor": {"key"},
            "bot": {"token"},
            "ai": {"api_key"},
        })

config = MoonConfig()