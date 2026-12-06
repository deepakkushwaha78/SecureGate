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

    mfa_encryption_key: str = ""

settings = Settings()
