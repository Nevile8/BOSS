# PyInstaller: genera BOSS.exe (Windows) o BOSS (Linux/macOS) en un solo archivo.
# Antes: compilar el frontend (cd frontend && npm ci && npm run build).
# Uso, desde backend/:  pyinstaller desktop/boss.spec --noconfirm
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files, collect_submodules

ROOT = Path(SPECPATH).parent  # backend/
WEB = ROOT.parent / "frontend" / "dist"
if not (WEB / "index.html").is_file():
    raise SystemExit("Falta frontend/dist: corre `npm ci && npm run build` en frontend/ antes de empaquetar.")

datas = [
    (str(WEB), "web"),
    (str(ROOT / "alembic"), "alembic"),
    (str(ROOT / "alembic.ini"), "."),
    (str(ROOT / "app" / "demo" / "files"), "app/demo/files"),
]
for pattern in ("app/demo/*.json", "app/ingest/*.json", "app/ingest/*.gz", "app/ingest/*.csv"):
    for f in ROOT.glob(pattern):
        datas.append((str(f), str(f.parent.relative_to(ROOT))))
datas += collect_data_files("tzdata") + collect_data_files("fpdf")

hiddenimports = (
    collect_submodules("app")
    + collect_submodules("uvicorn")
    + ["alembic.runtime.migration", "alembic.ddl.sqlite", "argon2", "multipart", "email_validator"]
)

a = Analysis(
    [str(ROOT / "boss_desktop.py")],
    pathex=[str(ROOT)],
    datas=datas,
    hiddenimports=hiddenimports,
    excludes=["psycopg", "psycopg_binary", "pytest", "ruff", "tkinter"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    name="BOSS",
    icon=str(ROOT / "desktop" / "boss.ico"),
    console=True,  # la ventana muestra la dirección y permite cerrar BOSS
    upx=False,
)
