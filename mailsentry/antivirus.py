"""Antivirus de MailSentry: revisa adjuntos y archivos con varios motores a la vez.

1. Microsoft Defender: el antivirus que ya trae Windows 10/11. Se le pide revisar una copia temporal del
   archivo (nunca se abre ni se ejecuta) y la copia se borra al terminar. Gratis y sin enviar nada a internet
   además de lo que Defender ya hace por su cuenta.
2. MalwareBazaar (abuse.ch): base pública de muestras de malware. Se envía solo la huella SHA-256.
3. VirusTotal: más de 70 antivirus. También solo la huella.
4. El análisis propio de MailSentry (ejecutables disfrazados, macros, comprimidos cifrados, HTML de captura).

Las claves de los servicios externos son de cada empresa y viven cifradas en su equipo (ver secretos.py).
"""

from __future__ import annotations

import json
import logging
import os
import re
import secrets
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .config import DIR_DATOS
from .deteccion.adjuntos import _analizar_adjunto, tipo_real
from .deteccion.inteligencia import USER_AGENT, url_para_compartir
from .parser import Adjunto

log = logging.getLogger(__name__)

DIR_MUESTRAS = DIR_DATOS / "muestras_temporales"
TAMANO_MAXIMO = 32 * 1024 * 1024
DEFENDER = "Microsoft Defender"
_SIN_VENTANA = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_RE_AMENAZA = re.compile(r"^\s*Threat\s*:\s*(.+?)\s*$", re.M)
_RE_SHA256 = re.compile(r"[0-9a-f]{64}")
_escaneos = threading.BoundedSemaphore(2)  # Defender usa CPU: como mucho dos revisiones a la vez


@dataclass
class Hallazgo:
    motor: str
    estado: str  # limpio | amenaza | sospechoso | desconocido | no_disponible | error
    detalle: str = ""

    def a_dict(self) -> dict:
        return asdict(self)


@dataclass
class InformeArchivo:
    nombre: str
    tamano: int
    sha256: str
    tipo_real: str
    veredicto: str  # peligroso | sospechoso | sin_amenazas
    motores: list[Hallazgo] = field(default_factory=list)
    indicadores: list[dict] = field(default_factory=list)
    resumen: str = ""
    recomendacion: str = ""

    def a_dict(self) -> dict:
        datos = asdict(self)
        datos["motores"] = [m.a_dict() for m in self.motores]
        return datos


# ------------------------------------------------------------------ Microsoft Defender

def ruta_defender() -> Path | None:
    """MpCmdRun.exe, la herramienta de línea de comandos de Defender (solo Windows)."""
    if os.name != "nt":
        return None
    candidatos = [Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Windows Defender" / "MpCmdRun.exe"]
    plataforma = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "Microsoft" / "Windows Defender" / "Platform"
    if plataforma.is_dir():
        candidatos += sorted((p / "MpCmdRun.exe" for p in plataforma.iterdir()), reverse=True)
    return next((c for c in candidatos if c.is_file()), None)


def escanear_defender(datos: bytes) -> Hallazgo:
    """Revisa el contenido con Defender. La copia temporal tiene un nombre aleatorio y una extensión que
    Windows no sabe abrir, así que nadie puede ejecutarla por accidente; se borra siempre al terminar."""
    exe = ruta_defender()
    if exe is None:
        return Hallazgo(DEFENDER, "no_disponible", "Este equipo no tiene Microsoft Defender.")
    if len(datos) > TAMANO_MAXIMO:
        return Hallazgo(DEFENDER, "no_disponible", "Archivo demasiado grande para revisarlo aquí.")
    DIR_MUESTRAS.mkdir(parents=True, exist_ok=True)
    ruta = (DIR_MUESTRAS / f"{secrets.token_hex(16)}.muestra").resolve()
    with _escaneos:
        try:
            ruta.write_bytes(datos)
        except OSError:
            # La protección en tiempo real de Windows bloqueó la escritura: ya lo considera malicioso
            return Hallazgo(DEFENDER, "amenaza", "Windows bloqueó el archivo apenas se intentó guardar.")
        try:
            r = subprocess.run([str(exe), "-Scan", "-ScanType", "3", "-File", str(ruta), "-DisableRemediation"],
                               capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120,
                               creationflags=_SIN_VENTANA)
        except (OSError, subprocess.SubprocessError) as error:
            return Hallazgo(DEFENDER, "error", f"Defender no respondió ({type(error).__name__}).")
        finally:
            desaparecio = not ruta.exists()
            try:
                ruta.unlink(missing_ok=True)
            except OSError:
                pass
    if r.returncode == 2:
        m = _RE_AMENAZA.search(r.stdout)
        return Hallazgo(DEFENDER, "amenaza", m.group(1) if m else "Amenaza detectada")
    if r.returncode == 0:
        return Hallazgo(DEFENDER, "limpio", "Sin amenazas conocidas.")
    if desaparecio:
        return Hallazgo(DEFENDER, "amenaza", "La protección en tiempo real de Windows eliminó el archivo.")
    log.warning("Defender terminó con código %s: %s", r.returncode, (r.stdout or r.stderr)[-300:])
    return Hallazgo(DEFENDER, "error", "Defender no pudo revisar el archivo (¿otro antivirus lo reemplaza?).")


_estado_cache: tuple[float, dict | None] = (0.0, None)


def estado_defender() -> dict | None:
    """Estado de la protección del equipo (activa, tiempo real, antigüedad de las firmas). Caché de 10 min."""
    global _estado_cache
    if os.name != "nt":
        return None
    if time.time() - _estado_cache[0] < 600:
        return _estado_cache[1]
    comando = ("Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,"
               "AntivirusSignatureAge,AMRunningMode | ConvertTo-Json -Compress")
    estado = None
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", comando],
                           capture_output=True, text=True, timeout=20, creationflags=_SIN_VENTANA)
        datos = json.loads(r.stdout or "null")
        if isinstance(datos, dict):
            estado = {
                "activo": bool(datos.get("AntivirusEnabled")),
                "tiempo_real": bool(datos.get("RealTimeProtectionEnabled")),
                "firmas_dias": int(datos.get("AntivirusSignatureAge") or 0),
                "modo": str(datos.get("AMRunningMode") or ""),
            }
    except (OSError, subprocess.SubprocessError, ValueError):
        estado = None
    _estado_cache = (time.time(), estado)
    return estado


# ------------------------------------------------------------------ abuse.ch (MalwareBazaar y URLhaus)

class AbuseCh:
    """MalwareBazaar (archivos por hash) y URLhaus (enlaces que reparten malware). Requieren una Auth-Key
    gratuita de https://auth.abuse.ch/ que es de cada empresa."""

    BAZAAR = "https://mb-api.abuse.ch/api/v1/"
    URLHAUS = "https://urlhaus-api.abuse.ch/v1/url/"
    TTL = 12 * 3600

    def __init__(self, clave: str) -> None:
        self.clave = clave
        self._cache: dict[str, tuple[float, object]] = {}
        self._lock = threading.Lock()
        self.consultas_hoy = 0
        self._dia = ""
        self.ultimo_error = ""

    def estado(self) -> dict:
        return {"consultas_hoy": self.consultas_hoy, "ultimo_error": self.ultimo_error}

    def _post(self, url: str, campos: dict) -> dict:
        with self._lock:
            dia = time.strftime("%Y-%m-%d")
            if dia != self._dia:
                self._dia, self.consultas_hoy = dia, 0
            self.consultas_hoy += 1
        peticion = urllib.request.Request(url, data=urllib.parse.urlencode(campos).encode("ascii"),
                                          headers={"Auth-Key": self.clave, "User-Agent": USER_AGENT})
        with urllib.request.urlopen(peticion, timeout=10) as respuesta:
            return json.loads(respuesta.read(2_000_000))

    def _consultar(self, clave_cache: str, url: str, campos: dict) -> dict | None:
        en_cache = self._cache.get(clave_cache)
        if en_cache and time.time() - en_cache[0] < self.TTL:
            return en_cache[1]  # type: ignore[return-value]
        try:
            datos = self._post(url, campos)
            self.ultimo_error = ""
        except urllib.error.HTTPError as error:
            self.ultimo_error = ("La Auth-Key de abuse.ch no es válida." if error.code in (401, 403)
                                 else f"abuse.ch respondió con error {error.code}.")
            return None
        except Exception as error:  # sin internet, tiempo agotado, respuesta no JSON
            self.ultimo_error = f"abuse.ch no disponible: {type(error).__name__}"
            return None
        self._cache[clave_cache] = (time.time(), datos)
        return datos

    def probar(self) -> tuple[bool, str]:
        datos = self._consultar("prueba:" + secrets.token_hex(4), self.BAZAAR,
                                {"query": "get_info", "hash": "0" * 64})
        if datos is None:
            return False, self.ultimo_error or "No se pudo conectar con abuse.ch."
        if str(datos.get("query_status", "")).endswith("auth_key"):
            return False, "abuse.ch rechazó la Auth-Key. Cópiela de nuevo desde auth.abuse.ch."
        return True, "abuse.ch conectado: MalwareBazaar y URLhaus activos."

    def archivo(self, sha256: str) -> Hallazgo:
        h = sha256.strip().lower()
        if not _RE_SHA256.fullmatch(h):
            return Hallazgo("MalwareBazaar", "error", "Huella no válida.")
        datos = self._consultar(f"mb:{h}", self.BAZAAR, {"query": "get_info", "hash": h})
        if datos is None:
            return Hallazgo("MalwareBazaar", "error", self.ultimo_error)
        if datos.get("query_status") == "ok" and datos.get("data"):
            muestra = datos["data"][0]
            familia = muestra.get("signature") or ", ".join((muestra.get("tags") or [])[:3]) or "malware"
            return Hallazgo("MalwareBazaar", "amenaza", f"Muestra de malware conocida: {familia}")
        return Hallazgo("MalwareBazaar", "desconocido", "No figura en la base de malware.")

    def url(self, url: str) -> Hallazgo | None:
        """Busca el enlace (sin parámetros, por privacidad) en URLhaus. None si no se pudo consultar."""
        limpia = url_para_compartir(url)
        if not limpia:
            return None
        datos = self._consultar(f"uh:{limpia}", self.URLHAUS, {"url": limpia})
        if datos is None:
            return None
        if datos.get("query_status") == "ok":
            activo = datos.get("url_status") == "online"
            amenaza = datos.get("threat") or "malware"
            return Hallazgo("URLhaus", "amenaza",
                            f"Enlace que reparte {amenaza.replace('_', ' ')}" + (" (activo ahora)" if activo else ""))
        return Hallazgo("URLhaus", "desconocido", "No figura en URLhaus.")


_abuse: dict[str, AbuseCh] = {}


def cliente_abuse(clave: str) -> AbuseCh | None:
    """Cliente compartido (la caché vale para toda la instalación)."""
    if not clave:
        return None
    if clave not in _abuse:
        _abuse.clear()
        _abuse[clave] = AbuseCh(clave)
    return _abuse[clave]


# ------------------------------------------------------------------ motor combinado

class Antivirus:
    """Lo que el motor de detección usa para cada adjunto (se arma en servicio.construir_contexto)."""

    def __init__(self, *, defender: bool = True, abuse: AbuseCh | None = None) -> None:
        self.defender = defender and ruta_defender() is not None
        self.abuse = abuse

    def revisar(self, datos: bytes, sha256: str) -> list[Hallazgo]:
        hallazgos = []
        if self.abuse is not None:
            hallazgos.append(self.abuse.archivo(sha256))
            if hallazgos[-1].estado == "amenaza":
                return hallazgos  # ya se sabe que es malware: no hace falta gastar CPU en Defender
        if self.defender and datos:
            hallazgos.append(escanear_defender(datos))
        return hallazgos


def analizar_archivo(nombre: str, datos: bytes, ctx=None) -> InformeArchivo:
    """Revisión completa de un archivo subido desde el panel (no se guarda en ningún lado)."""
    import hashlib

    nombre = (nombre or "archivo").replace("\\", "/").rsplit("/", 1)[-1][:200]
    sha256 = hashlib.sha256(datos).hexdigest()
    descripcion, _ = tipo_real(datos)
    adjunto = Adjunto(nombre=nombre, tipo_mime="application/octet-stream", tamano=len(datos), sha256=sha256,
                      contenido=datos)
    indicadores = sorted(_analizar_adjunto(adjunto), key=lambda i: -i.puntos)

    antivirus = getattr(ctx, "antivirus", None) or Antivirus()
    motores = antivirus.revisar(datos, sha256)
    if antivirus.abuse is None:
        motores.append(Hallazgo("MalwareBazaar", "no_disponible", "Conéctelo en Buzones → Inteligencia."))
    if antivirus.defender and not any(m.motor == DEFENDER for m in motores):
        motores.append(escanear_defender(datos))
    elif not antivirus.defender:
        motores.append(Hallazgo(DEFENDER, "no_disponible", "Este equipo no tiene Microsoft Defender."))

    intel = getattr(ctx, "intel", None)
    if intel is not None:
        detecciones = intel.archivo_malicioso(sha256)
        if detecciones is None:
            motores.append(Hallazgo("VirusTotal", "error", getattr(intel, "ultimo_error", "") or "Sin cupo ahora."))
        elif detecciones >= 2:
            motores.append(Hallazgo("VirusTotal", "amenaza", f"{detecciones} antivirus lo marcan como malware."))
        elif detecciones == 1:
            motores.append(Hallazgo("VirusTotal", "sospechoso", "1 antivirus lo marca (puede ser falso positivo)."))
        else:
            motores.append(Hallazgo("VirusTotal", "desconocido", "Ningún antivirus lo marca o no lo conocen."))
    else:
        motores.append(Hallazgo("VirusTotal", "no_disponible", "Conéctelo en Buzones → VirusTotal."))

    if any(m.estado == "amenaza" for m in motores) or any(i.severidad == "critica" for i in indicadores):
        veredicto = "peligroso"
        resumen = "Archivo peligroso."
        recomendacion = ("No lo abra ni lo reenvíe. Bórrelo y, si ya lo abrió, desconecte el equipo de la red "
                         "y avise al responsable de sistemas.")
    elif any(m.estado == "sospechoso" for m in motores) or any(i.puntos >= 20 for i in indicadores):
        veredicto = "sospechoso"
        resumen = "Archivo de riesgo: puede ejecutar código o esconder otro archivo."
        recomendacion = "Ábralo solo si confirmó por teléfono con quien lo envió que lo esperaba."
    else:
        veredicto = "sin_amenazas"
        resumen = "Ningún motor encontró amenazas."
        recomendacion = ("Ningún análisis garantiza al 100 %: si no esperaba este archivo, confirme con quien "
                         "lo envió antes de abrirlo.")
    return InformeArchivo(nombre=nombre, tamano=len(datos), sha256=sha256, tipo_real=descripcion or "no reconocido",
                          veredicto=veredicto, motores=motores, indicadores=[i.a_dict() for i in indicadores],
                          resumen=resumen, recomendacion=recomendacion)
