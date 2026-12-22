"""BOSS de escritorio: un solo ejecutable con la API, las pantallas y una base SQLite local.

Uso (BOSS.exe o `python boss_desktop.py`):
    BOSS.exe                  abre BOSS en el navegador
    BOSS.exe --port 9000      usa otro puerto
    BOSS.exe --no-browser     no abre el navegador (pruebas)
    BOSS.exe --data DIR       guarda la base en otra carpeta

Los datos quedan en %LOCALAPPDATA%\\BOSS (Windows) o ~/.local/share/boss. Pensado para demos y uso individual:
la instalación multiusuario sigue siendo Docker con PostgreSQL.
"""

import argparse
import os
import secrets
import socket
import sys
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path

APP_NAME = "BOSS"
DEFAULT_PORT = 8765


def bundle_dir() -> Path:
    """Carpeta con los archivos empaquetados (PyInstaller los descomprime en sys._MEIPASS)."""
    return Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))


def default_data_dir() -> Path:
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
        return base / APP_NAME
    base = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
    return base / "boss"


def port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


def boss_running(port: int) -> bool:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=1) as r:
            return r.status == 200 and b"ok" in r.read()
    except OSError:
        return False


def configure(data: Path) -> None:
    """Variables de entorno antes de importar la app: la conexión a la base se arma al importar."""
    data.mkdir(parents=True, exist_ok=True)
    key_file = data / "secret.key"
    if not key_file.exists():
        key_file.write_text(secrets.token_urlsafe(48), encoding="utf-8")
    db = (data / "boss.db").as_posix()
    os.environ.setdefault("BOSS_DATABASE_URL", f"sqlite:///{db}")
    os.environ.setdefault("BOSS_SECRET_KEY", key_file.read_text(encoding="utf-8").strip())
    os.environ.setdefault("BOSS_DEMO_MODE", "true")
    os.environ.setdefault("BOSS_COOKIE_SECURE", "false")
    web = bundle_dir() / "web"
    if web.is_dir():
        os.environ.setdefault("BOSS_STATIC_DIR", str(web))
    os.chdir(data)  # pydantic-settings lee un .env de aquí si la persona quiere cambiar algo


def migrate() -> None:
    from alembic.config import Config

    from alembic import command

    root = bundle_dir()
    cfg = Config(str(root / "alembic.ini"))
    cfg.set_main_option("script_location", str(root / "alembic"))
    command.upgrade(cfg, "head")


def main() -> int:
    # Una consola de Windows con otra página de códigos no debe botar BOSS por un acento.
    for stream in (sys.stdout, sys.stderr):
        if stream and hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    ap = argparse.ArgumentParser(prog=APP_NAME, description="BOSS · Bitácora Open Source Software")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--no-browser", action="store_true")
    ap.add_argument("--data", type=Path, default=default_data_dir())
    args = ap.parse_args()

    url = f"http://127.0.0.1:{args.port}"
    if boss_running(args.port):
        print(f"BOSS ya está abierto en {url}")
        if not args.no_browser:
            webbrowser.open(url)
        return 0
    if not port_free(args.port):
        print(f"El puerto {args.port} está ocupado por otro programa. Prueba con: BOSS.exe --port 9000")
        return 1

    configure(args.data)
    print("BOSS · Bitácora Open Source Software")
    print(f"Datos: {args.data}")
    print("Preparando la base de datos…")
    migrate()

    import uvicorn

    from app.main import app

    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=args.port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(120):
        if boss_running(args.port):
            break
        time.sleep(0.25)
    else:
        print("BOSS no alcanzó a iniciar. Revisa los mensajes de arriba.")
        return 1
    print(f"\nBOSS está corriendo en {url}")
    print("Administrador inicial: admin@boss.local / boss-admin-2026")
    print("Cierra esta ventana (o presiona Ctrl+C) para detener BOSS.\n")
    if not args.no_browser:
        webbrowser.open(url)
    try:
        while thread.is_alive():
            thread.join(0.5)
    except KeyboardInterrupt:
        server.should_exit = True
        thread.join(5)
    return 0


if __name__ == "__main__":
    sys.exit(main())
