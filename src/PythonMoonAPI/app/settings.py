"""Validasi konfigurasi environment saat startup (APP-11)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field, SecretStr, ValidationError
from pydantic_settings import BaseSettings, SettingsConfigDict

from PythonMoonAPI.core.errors import ConfigError

__all__ = [
    "AppSettings",
    "AuthSettings",
    "ConfigError",
    "ConverterSettings",
    "DatabaseSettings",
    "DownloaderSettings",
    "EncryptorSettings",
    "ExecSettings",
    "HttpSettings",
    "LogsSettings",
    "MoonConfig",
    "ensure_directories",
    "load_settings",
]


class AppSettings(BaseModel):
    """Konfigurasi dasar aplikasi."""

    name: str = "MoonAPI"
    env: str = "dev"
    debug: bool = True
    data_dir: Path = Field(default_factory=lambda: Path("data"))


class DatabaseSettings(BaseModel):
    """Konfigurasi koneksi database."""

    url: str = "sqlite:///moon.db"
    pool_size: int = Field(default=5, ge=1)


class LogsSettings(BaseModel):
    """Konfigurasi logging."""

    level: str = "INFO"
    dir: Path = Field(default_factory=lambda: Path("logs"))


class HttpSettings(BaseModel):
    """Konfigurasi klien HTTP."""

    verify_ssl: bool = True
    timeout: float = Field(default=30.0, gt=0)


class AuthSettings(BaseModel):
    """Konfigurasi keamanan dan autentikasi."""

    secret_key: SecretStr = Field(default_factory=lambda: SecretStr(""))


class EncryptorSettings(BaseModel):
    """Konfigurasi enkripsi."""

    key: SecretStr = Field(default_factory=lambda: SecretStr(""))


class DownloaderSettings(BaseModel):
    """Konfigurasi downloader."""

    dir: Path = Field(default_factory=lambda: Path("downloads"))


class ConverterSettings(BaseModel):
    """Konfigurasi converter."""

    output_dir: Path = Field(default_factory=lambda: Path("output"))
    temp_dir: Path = Field(default_factory=lambda: Path("temp"))


class ExecSettings(BaseModel):
    """Konfigurasi eksekusi."""

    allowed_dirs: list[Path] = Field(default_factory=list)


class MoonConfig(BaseSettings):
    """Konfigurasi terpusat PythonMoonAPI yang divalidasi saat startup."""

    model_config = SettingsConfigDict(
        env_prefix="MOON_",
        env_nested_delimiter="__",
        extra="forbid",
    )

    app: AppSettings = Field(default_factory=AppSettings)
    database: DatabaseSettings = Field(default_factory=DatabaseSettings)
    logs: LogsSettings = Field(default_factory=LogsSettings)
    http: HttpSettings = Field(default_factory=HttpSettings)
    auth: AuthSettings = Field(default_factory=AuthSettings)
    encryptor: EncryptorSettings = Field(default_factory=EncryptorSettings)
    downloader: DownloaderSettings = Field(default_factory=DownloaderSettings)
    converter: ConverterSettings = Field(default_factory=ConverterSettings)
    exec: ExecSettings = Field(default_factory=ExecSettings)

    def to_safe_dict(self) -> dict[str, Any]:
        """Ekspor konfigurasi sebagai dict aman tanpa field rahasia."""
        data = self.model_dump(mode="json")
        if "auth" in data and isinstance(data["auth"], dict):
            data["auth"].pop("secret_key", None)
        if "encryptor" in data and isinstance(data["encryptor"], dict):
            data["encryptor"].pop("key", None)
        return data


def _validate_production(config: MoonConfig) -> None:
    if config.app.env.lower() in ("prod", "production"):
        if config.app.debug:
            raise ConfigError("MOON_APP__DEBUG harus False pada environment production.")
        secret = config.auth.secret_key.get_secret_value()
        if len(secret) < 32 or secret == "change-me-in-production":
            raise ConfigError(
                "MOON_AUTH__SECRET_KEY minimal 32 karakter dan bukan nilai default pada production."
            )
        enc_key = config.encryptor.key.get_secret_value()
        if len(enc_key) < 32 or enc_key == "change-me-32-bytes-key":
            raise ConfigError(
                "MOON_ENCRYPTOR__KEY minimal 32 karakter dan bukan nilai default pada production."
            )
        if not config.http.verify_ssl:
            raise ConfigError("MOON_HTTP__VERIFY_SSL tidak boleh False pada production.")


def load_settings(*, env_file: str | Path | None = ".env") -> MoonConfig:
    """Muat dan validasi konfigurasi dari environment dan env_file."""
    try:
        config = MoonConfig(_env_file=env_file)  # pyright: ignore[reportCallIssue]
    except ValidationError as exc:
        raise ConfigError(f"Konfigurasi environment tidak valid: {exc}") from exc
    _validate_production(config)
    return config


def ensure_directories(config: MoonConfig) -> None:
    """Buat direktori kerja yang dibutuhkan aplikasi secara eksplisit."""
    config.logs.dir.mkdir(parents=True, exist_ok=True)
    config.downloader.dir.mkdir(parents=True, exist_ok=True)
    config.converter.output_dir.mkdir(parents=True, exist_ok=True)
    config.converter.temp_dir.mkdir(parents=True, exist_ok=True)
