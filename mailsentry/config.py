"""Carga de configuración (config.toml + variables de entorno / .env)."""

from __future__ import annotations

import logging
import os
import re
import secrets
import shutil
import sys
import tomllib
from dataclasses import dataclass, field, replace
from pathlib import Path

from . import secretos

log = logging.getLogger(__name__)

# Instalado como .exe, el programa vive en una carpeta de solo lectura (Archivos de programa):
# los datos de la empresa van a %LOCALAPPDATA%\MailSentry y la plantilla viaja dentro del paquete.
EMPAQUETADO = bool(getattr(sys, "frozen", False))
if EMPAQUETADO:
    RAIZ = Path(os.environ.get("MAILSENTRY_HOME") or Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "MailSentry")
    RAIZ.mkdir(parents=True, exist_ok=True)
    RECURSOS = Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
else:
    RECURSOS = Path(__file__).resolve().parent.parent
    # MAILSENTRY_HOME separa los datos de cada empresa (una carpeta por cliente) sin copiar el programa
    RAIZ = Path(os.environ["MAILSENTRY_HOME"]).resolve() if os.environ.get("MAILSENTRY_HOME") else RECURSOS
    RAIZ.mkdir(parents=True, exist_ok=True)
DIR_DATOS = RAIZ / "data"
RUTA_CONFIG = RAIZ / "config.toml"
RUTA_CONFIG_EJEMPLO = RECURSOS / "config.example.toml"

NIVELES = ("bajo", "medio", "alto", "critico")


@dataclass
class Buzon:
    nombre: str
    usuario: str
    conexion: str = "imap"  # "imap" | "graph"
    servidor: str = ""
    puerto: int = 993
    password_env: str = ""
    carpeta: str = "INBOX"
    cuarentena: str = ""
    tipo: str = "entrada"  # "entrada" | "reportes"
    activo: bool = True
    tenant_id: str = ""
    client_id: str = ""
    secret_env: str = ""

    @property
    def password(self) -> str:
        return os.environ.get(self.password_env, "") if self.password_env else ""

    @property
    def secreto(self) -> str:
        return os.environ.get(self.secret_env, "") if self.secret_env else ""

    @property
    def credencial_configurada(self) -> bool:
        return bool(self.secreto if self.conexion == "graph" else self.password)


@dataclass
class Config:
    empresa_nombre: str = "Mi Empresa"
    dominios_propios: list[str] = field(default_factory=list)
    zona_horaria: str = "America/Lima"
    host: str = "127.0.0.1"
    puerto: int = 8050
    abrir_navegador: bool = True
    db_url: str = ""
    guardar_original: bool = True
    umbral_sospechoso: int = 35
    umbral_phishing: int = 65
    umbral_critico: int = 85
    peso_ml: float = 0.30
    intervalo_buzones: int = 120
    historial_inicial_dias: int = 30
    lote_maximo: int = 200
    webhook_url: str = ""
    alerta_nivel_minimo: str = "alto"
    virustotal_env: str = "VT_API_KEY"
    abuse_env: str = "ABUSECH_AUTH_KEY"
    defender: bool = True  # revisar adjuntos con Microsoft Defender (si el equipo lo tiene)
    feeds: list[str] = field(default_factory=list)
    api_token_env: str = "MAILSENTRY_API_TOKEN"
    buzones: list[Buzon] = field(default_factory=list)
    secret_key: str = ""
    archivo_modelo: str = "modelo_ml.joblib"
    ubicacion: tuple[float, float] = (-12.046, -77.043)  # latitud, longitud de la empresa (Lima)
    archivo_geoip: str = "geoip/ip-pais.bin"
    geoip_demo: bool = False  # acepta IPs de documentación (solo para la demostración)

    def con_ajustes(self, ajustes: dict) -> "Config":
        """Aplica lo configurado desde el panel (tiene prioridad sobre config.toml)."""
        cambios = {}
        if ajustes.get("empresa_nombre"):
            cambios["empresa_nombre"] = str(ajustes["empresa_nombre"])
        if isinstance(ajustes.get("ubicacion"), (list, tuple)) and len(ajustes["ubicacion"]) == 2:
            cambios["ubicacion"] = (float(ajustes["ubicacion"][0]), float(ajustes["ubicacion"][1]))
        url = str(ajustes.get("webhook_url") or "").strip()
        if url:
            cambios["webhook_url"] = url
        if ajustes.get("alerta_nivel_minimo") in NIVELES:
            cambios["alerta_nivel_minimo"] = ajustes["alerta_nivel_minimo"]
        return replace(self, **cambios) if cambios else self

    @property
    def ruta_geoip(self) -> Path:
        return DIR_DATOS / self.archivo_geoip

    @property
    def virustotal_key(self) -> str:
        return os.environ.get(self.virustotal_env, "") if self.virustotal_env else ""

    @property
    def abuse_key(self) -> str:
        return os.environ.get(self.abuse_env, "") if self.abuse_env else ""

    @property
    def api_token(self) -> str:
        return os.environ.get(self.api_token_env, "") if self.api_token_env else ""

    @property
    def ruta_modelo(self) -> Path:
        return DIR_DATOS / self.archivo_modelo


def _cargar_env(ruta: Path) -> None:
    """Lector mínimo de archivos .env (CLAVE=valor). No pisa variables ya definidas.

    Los secretos se guardan cifrados (ver secretos.py) y se descifran solo en memoria. Si quedó alguno en
    texto plano (escrito a mano o de una versión anterior), se cifra en el archivo en este momento.
    """
    if not ruta.exists():
        return
    planos = []
    for linea in ruta.read_text(encoding="utf-8").splitlines():
        linea = linea.strip()
        if not linea or linea.startswith("#") or "=" not in linea:
            continue
        clave, valor = linea.split("=", 1)
        clave, valor = clave.strip(), valor.strip().strip('"').strip("'")
        if not valor:
            continue
        try:
            os.environ.setdefault(clave, secretos.revelar(valor))
        except secretos.ErrorSecreto as error:
            log.warning("No se pudo leer %s del .env (%s). Si cambió de PC o de cuenta de Windows, vuelva a "
                        "conectarlo desde el panel.", clave, error)
            continue
        if secretos.es_secreto(clave) and not valor.startswith(secretos.PREFIJO):
            planos.append(clave)
    if planos and secretos.disponible():
        for clave in planos:
            try:
                guardar_variable_env(clave, os.environ[clave], ruta.parent)
            except (OSError, ValueError, secretos.ErrorSecreto) as error:
                log.warning("No se pudo cifrar %s en el .env: %s", clave, error)


def guardar_variable_env(nombre: str, valor: str, raiz: Path | None = None) -> None:
    """Guarda (o borra, con valor vacío) una variable en el .env de la instalación y la aplica ya.

    Las credenciales se escriben cifradas: el texto plano solo existe en la memoria del programa.
    """
    if not re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", nombre):
        raise ValueError(f"Nombre de variable no válido: {nombre!r}")
    if any(ord(c) < 32 or ord(c) == 127 for c in valor):
        raise ValueError("El valor no puede tener saltos de línea ni caracteres de control.")
    ruta = (raiz or RAIZ) / ".env"
    lineas = ruta.read_text(encoding="utf-8").splitlines() if ruta.exists() else []
    lineas = [linea for linea in lineas if not re.match(rf"\s*{re.escape(nombre)}\s*=", linea)]
    if valor:
        lineas.append(f"{nombre}={secretos.proteger(valor) if secretos.es_secreto(nombre) else valor}")
        os.environ[nombre] = valor
    else:
        os.environ.pop(nombre, None)
    ruta.write_text("\n".join(lineas) + "\n", encoding="utf-8")
    _solo_propietario(ruta)


def leer_variable_env(nombre: str, raiz: Path | None = None) -> str:
    """Valor (descifrado) de una variable del .env; vacío si no está."""
    ruta = (raiz or RAIZ) / ".env"
    if not ruta.exists():
        return ""
    for linea in ruta.read_text(encoding="utf-8").splitlines():
        clave, _, valor = linea.partition("=")
        if clave.strip() == nombre:
            return secretos.revelar(valor.strip())
    return ""


def _solo_propietario(ruta: Path) -> None:
    """Archivos con secretos: solo los puede abrir la cuenta que corre MailSentry."""
    try:
        os.chmod(ruta, 0o600)
    except OSError:
        pass
    if os.name == "nt" and os.environ.get("USERNAME"):
        # En Windows chmod no restringe la lectura: se quitan los permisos heredados y se deja solo al usuario
        import subprocess

        try:
            subprocess.run(["icacls", str(ruta), "/inheritance:r", "/grant:r", f"{os.environ['USERNAME']}:F"],
                           capture_output=True, timeout=10, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except (OSError, subprocess.SubprocessError):
            pass


def normalizar_url_bd(url: str) -> str:
    """Acepta la URL tal como la copia Supabase/Neon/Postgres y la adapta al driver psycopg 3."""
    url = url.strip()
    for prefijo in ("postgres://", "postgresql://"):
        if url.startswith(prefijo):
            url = "postgresql+psycopg://" + url[len(prefijo):]
    if url.startswith("postgresql+psycopg://") and "sslmode=" not in url:
        url += ("&" if "?" in url else "?") + "sslmode=require"  # conexión cifrada obligatoria
    return _url_sqlite(url)


def describir_url_bd(url: str) -> str:
    """URL sin la contraseña, para mostrarla en pantalla o en registros."""
    return re.sub(r"://([^:/@]+):[^@]*@", r"://\1:****@", url)


def _url_sqlite(url: str) -> str:
    """Convierte rutas SQLite relativas en absolutas respecto a la raíz del proyecto."""
    prefijo = "sqlite:///"
    if not url.startswith("sqlite:") or url == "sqlite://":
        return url
    ruta = url[len(prefijo):] if url.startswith(prefijo) else url.split(":", 1)[1]
    ruta_p = Path(ruta)
    if not ruta_p.is_absolute():
        ruta_p = RAIZ / ruta_p
    ruta_p.parent.mkdir(parents=True, exist_ok=True)
    return prefijo + ruta_p.as_posix()


def _clave_secreta() -> str:
    ruta = DIR_DATOS / ".secret_key"
    if ruta.exists():
        clave = ruta.read_text(encoding="utf-8").strip()
        if len(clave) >= 32:
            return clave
    clave = secrets.token_hex(32)  # 256 bits; se rehace si el archivo estaba vacío o era débil
    ruta.write_text(clave, encoding="utf-8")
    _solo_propietario(ruta)
    return clave


def cargar(ruta: Path | None = None) -> Config:
    DIR_DATOS.mkdir(parents=True, exist_ok=True)
    _cargar_env(RAIZ / ".env")
    ruta = ruta or RUTA_CONFIG
    if not ruta.exists() and RUTA_CONFIG_EJEMPLO.exists():
        shutil.copyfile(RUTA_CONFIG_EJEMPLO, ruta)
    datos = tomllib.loads(ruta.read_text(encoding="utf-8")) if ruta.exists() else {}

    emp = datos.get("empresa", {})
    srv = datos.get("servidor", {})
    bd = datos.get("base_datos", {})
    det = datos.get("deteccion", {})
    mon = datos.get("monitoreo", {})
    ale = datos.get("alertas", {})
    intel = datos.get("inteligencia", {})
    api = datos.get("api", {})

    campos_buzon = set(Buzon.__dataclass_fields__)
    buzones = [Buzon(**{k: v for k, v in b.items() if k in campos_buzon}) for b in datos.get("buzones", [])]

    nivel = str(ale.get("nivel_minimo", "alto")).lower()
    return Config(
        empresa_nombre=emp.get("nombre") or "Mi empresa",
        dominios_propios=[d.strip().lower() for d in emp.get("dominios", []) if d.strip()],
        zona_horaria=emp.get("zona_horaria", "America/Lima"),
        ubicacion=tuple(emp.get("ubicacion", (-12.046, -77.043)))[:2],
        host=srv.get("host", "127.0.0.1"),
        puerto=int(srv.get("puerto", 8050)),
        abrir_navegador=bool(srv.get("abrir_navegador", True)),
        # La URL con contraseña (p. ej. Supabase) va en .env como MAILSENTRY_DB_URL, nunca en config.toml
        db_url=normalizar_url_bd(os.environ.get("MAILSENTRY_DB_URL") or bd.get("url", "sqlite:///data/mailsentry.db")),
        guardar_original=bool(bd.get("guardar_original", True)),
        umbral_sospechoso=int(det.get("umbral_sospechoso", 35)),
        umbral_phishing=int(det.get("umbral_phishing", 65)),
        umbral_critico=int(det.get("umbral_critico", 85)),
        peso_ml=float(det.get("peso_ml", 0.30)),
        intervalo_buzones=int(mon.get("intervalo_segundos", 120)),
        historial_inicial_dias=int(mon.get("historial_inicial_dias", 30)),
        lote_maximo=int(mon.get("lote_maximo", 200)),
        webhook_url=ale.get("webhook_url", ""),
        alerta_nivel_minimo=nivel if nivel in NIVELES else "alto",
        virustotal_env=intel.get("virustotal_api_key_env", "VT_API_KEY"),
        abuse_env=intel.get("abusech_auth_key_env", "ABUSECH_AUTH_KEY"),
        defender=bool(datos.get("antivirus", {}).get("defender", True)),
        feeds=list(intel.get("feeds", [])),
        api_token_env=api.get("token_env", "MAILSENTRY_API_TOKEN"),
        buzones=buzones,
        secret_key=_clave_secreta(),
    )
