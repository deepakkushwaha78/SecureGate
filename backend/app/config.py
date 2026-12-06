from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")
    database_url: str = "postgresql+psycopg://securegate:securegate@postgres/securegate"
    public_origin: str = "https://localhost:8443"
    cookie_secure: bool = True
    session_hours: int = 8
    session_idle_minutes: int = 30
    terminal_idle_seconds: int = 600
    terminal_max_seconds: int = 28800
    terminal_concurrency: int = 3
    bao_addr: str = "http://openbao:8200"
    bao_role_id: str = ""
    bao_secret_id: str = ""
    rdp_enabled: bool = False
    guacd_host: str = "guacd"
    guacd_port: int = Field(default=4822, ge=1, le=65535)

    mfa_encryption_key: str = ""
    recording_enabled: bool = False
    recording_encryption_key: str = ""
    recording_dir: str = "/var/lib/securegate/recordings"
    recording_retention_days: int = Field(default=7, ge=1, le=365)
    recording_max_bytes: int = Field(default=8 * 1024 * 1024, ge=16384, le=128 * 1024 * 1024)
    recording_total_bytes: int = Field(default=1024 * 1024 * 1024, ge=16384)
    recording_max_events: int = Field(default=20000, ge=10, le=100000)


settings = Settings()
