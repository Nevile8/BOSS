from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Configuración leída de variables de entorno (prefijo BOSS_)."""

    model_config = SettingsConfigDict(env_prefix="BOSS_", env_file=".env", extra="ignore")

    database_url: str = "postgresql+psycopg://boss:boss@localhost:5432/boss"
    secret_key: str = "cambia-esta-clave-larga-antes-de-usar-boss-en-produccion"
    token_minutes: int = 8 * 60
    # Cookies con Secure solo detrás de HTTPS. En local (http://localhost) debe ser False.
    cookie_secure: bool = False
    # Habilita los endpoints para cargar y reiniciar datos de demostración.
    demo_mode: bool = True
    # Usuario administrador inicial (se crea si la base no tiene usuarios).
    admin_email: str = "admin@boss.local"
    admin_password: str = "boss-admin-2026"
    admin_name: str = "Administración BOSS"
    # Consultar OSV.dev en internet para completar severidad y CVSS (además de la caché incluida).
    enrich_online: bool = True
    # Intentos de login fallidos permitidos por IP y correo en la ventana.
    login_max_attempts: int = 5
    login_window_seconds: int = 300
    # Zona horaria para las horas que se muestran en los reportes a ANCI y la CMF.
    timezone: str = "America/Santiago"
    # Carpeta con el frontend ya compilado (versión de escritorio): la API también sirve las pantallas.
    static_dir: str | None = None


@lru_cache
def get_settings() -> Settings:
    return Settings()
