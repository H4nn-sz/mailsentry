r"""Construye el programa para Windows: dist/MailSentry/MailSentry.exe (carpeta lista para instalar).

Uso (desde la raíz del proyecto):
    .venv\Scripts\python.exe -m pip install pyinstaller pystray
    .venv\Scripts\python.exe herramientas/construir_exe.py
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
SEP = ";" if sys.platform == "win32" else ":"


def main() -> None:
    web = RAIZ / "mailsentry" / "web"
    orden = [
        sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean",
        "--name", "MailSentry", "--windowed", "--onedir",
        "--icon", str(RAIZ / "herramientas" / "mailsentry.ico"),
        "--add-data", f"{web / 'templates'}{SEP}mailsentry/web/templates",
        "--add-data", f"{web / 'static'}{SEP}mailsentry/web/static",
        "--add-data", f"{RAIZ / 'config.example.toml'}{SEP}.",
        "--hidden-import", "main",
        "--hidden-import", "waitress",
        "--hidden-import", "psycopg_binary",
        "--hidden-import", "pystray._win32",
        "--collect-submodules", "mailsentry",
        # Lectura de QR: pyzbar carga sus DLL (zbar, iconv) desde su propia carpeta
        "--collect-binaries", "pyzbar",
        # Números telefónicos: los metadatos de cada país van como archivos de datos
        "--collect-data", "phonenumbers",
        # Reconocer el proveedor de correo de un dominio propio (registros MX)
        "--collect-submodules", "dns",
        # IA semántica (fastembed + ONNX Runtime + tokenizers). El modelo (220 MB) no va en el instalador:
        # se descarga la primera vez a %LOCALAPPDATA%\MailSentry\data\modelos_ia
        "--collect-all", "fastembed",
        "--collect-all", "onnxruntime",
        "--collect-submodules", "tokenizers",
        "--hidden-import", "sklearn.utils._typedefs",
        "--exclude-module", "tkinter",
        "--exclude-module", "matplotlib",
        "--distpath", str(RAIZ / "dist"), "--workpath", str(RAIZ / "build"),
        "--specpath", str(RAIZ / "build"),
        str(RAIZ / "lanzador.py"),
    ]
    sys.exit(subprocess.call(orden, cwd=RAIZ))


if __name__ == "__main__":
    main()
