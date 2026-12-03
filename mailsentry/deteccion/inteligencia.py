"""Inteligencia de amenazas: listas públicas de phishing (feeds) y VirusTotal (opcional)."""

from __future__ import annotations

import base64
import json
import logging
import re
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from ..config import DIR_DATOS
from .datos import ACORTADORES, HOSTING_ABUSADO
from .dominios import dominio_registrable, es_subdominio_de, host_de_url

log = logging.getLogger(__name__)
DIR_FEEDS = DIR_DATOS / "feeds"
USER_AGENT = "MailSentry-Phishing-Detector/1.0"

# Plataformas compartidas: un feed puede listar una página concreta, pero nunca el host entero
PLATAFORMAS_COMPARTIDAS = {
    "google.com", "googleapis.com", "microsoft.com", "live.com", "sharepoint.com", "dropbox.com",
    "github.com", "githubusercontent.com", "amazonaws.com", "windows.net", "wetransfer.com",
    "forms.gle", "1drv.ms", "office.com", "linkedin.com", "facebook.com", "notion.site",
}


@dataclass
class Feeds:
    hosts: set[str] = field(default_factory=set)
    urls: set[str] = field(default_factory=set)

    def __len__(self) -> int:
        return len(self.urls) + len(self.hosts)

    def contiene(self, url: str) -> bool:
        if url.rstrip("/").lower() in self.urls:
            return True
        host = host_de_url(url)
        if not host or host not in self.hosts:
            return False
        if host in ACORTADORES or dominio_registrable(host) in PLATAFORMAS_COMPARTIDAS:
            return False
        return not any(host == h for h in HOSTING_ABUSADO)


_cache: tuple[tuple, Feeds] | None = None


def cargar_feeds(directorio: Path = DIR_FEEDS) -> Feeds:
    """Carga los archivos .txt de data/feeds (una URL o dominio por línea). Se cachea por fecha."""
    global _cache
    archivos = sorted(directorio.glob("*.txt")) if directorio.exists() else []
    firma = tuple((a.name, a.stat().st_mtime) for a in archivos)
    if _cache and _cache[0] == firma:
        return _cache[1]
    feeds = Feeds()
    for archivo in archivos:
        for linea in archivo.read_text(encoding="utf-8", errors="ignore").splitlines():
            linea = linea.strip()
            if not linea or linea.startswith("#"):
                continue
            if "://" in linea:
                feeds.urls.add(linea.rstrip("/").lower())
                host = host_de_url(linea)
            else:
                host = linea.lower()
            if host:
                feeds.hosts.add(host)
    _cache = (firma, feeds)
    return feeds


def actualizar_feeds(urls: list[str], directorio: Path = DIR_FEEDS) -> dict[str, str]:
    """Descarga las listas configuradas. Devuelve {url: resultado}."""
    directorio.mkdir(parents=True, exist_ok=True)
    resultados = {}
    for url in urls:
        nombre = re.sub(r"[^a-z0-9]+", "_", url.lower().split("://", 1)[-1]).strip("_")[:80] + ".txt"
        try:
            peticion = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(peticion, timeout=60) as respuesta:
                contenido = respuesta.read(50 * 1024 * 1024).decode("utf-8", errors="ignore")
            lineas = [l for l in contenido.splitlines() if l.strip() and not l.startswith("#")]
            (directorio / nombre).write_text("\n".join(lineas), encoding="utf-8")
            resultados[url] = f"{len(lineas)} entradas"
        except Exception as error:  # red caída, feed movido, etc.
            resultados[url] = f"error: {error}"
    return resultados


class VirusTotal:
    """Reputación de dominios, URLs y archivos en VirusTotal (API v3).

    La cuenta gratuita permite 4 consultas por minuto y 500 por día: al llegar al límite no se espera,
    simplemente se omite la consulta (el correo se analiza igual con el resto de capas).
    """

    BASE = "https://www.virustotal.com/api/v3"
    TTL = 24 * 3600
    TTL_FALLO = 300

    def __init__(self, api_key: str, *, por_minuto: int = 4, por_dia: int = 500) -> None:
        self.api_key = api_key
        self.por_minuto = por_minuto
        self.por_dia = por_dia
        self._cache: dict[str, tuple[float, int | None]] = {}
        self._recientes: list[float] = []
        self._dia = ""
        self._hoy = 0
        self._lock = threading.Lock()
        self.ultimo_error = ""

    def estado(self) -> dict:
        return {"consultas_hoy": self._hoy, "limite_dia": self.por_dia, "ultimo_error": self.ultimo_error}

    def _cupo(self) -> bool:
        """Reserva una consulta si hay cupo en el minuto y en el día."""
        with self._lock:
            ahora = time.time()
            dia = time.strftime("%Y-%m-%d")
            if dia != self._dia:
                self._dia, self._hoy = dia, 0
            self._recientes = [t for t in self._recientes if ahora - t < 60]
            if len(self._recientes) >= self.por_minuto or self._hoy >= self.por_dia:
                return False
            self._recientes.append(ahora)
            self._hoy += 1
            return True

    def _pedir(self, endpoint: str) -> dict:
        peticion = urllib.request.Request(
            f"{self.BASE}/{endpoint}", headers={"x-apikey": self.api_key, "User-Agent": USER_AGENT}
        )
        with urllib.request.urlopen(peticion, timeout=10) as respuesta:
            return json.loads(respuesta.read())

    def _consultar(self, endpoint: str, clave_cache: str) -> int | None:
        en_cache = self._cache.get(clave_cache)
        if en_cache and time.time() - en_cache[0] < (self.TTL if en_cache[1] is not None else self.TTL_FALLO):
            return en_cache[1]
        if not self._cupo():
            return None  # sin cupo: no se guarda en caché para consultarlo cuando vuelva a haber
        try:
            datos = self._pedir(endpoint)
            valor = int(datos["data"]["attributes"]["last_analysis_stats"].get("malicious", 0))
            self.ultimo_error = ""
        except urllib.error.HTTPError as error:
            valor = 0 if error.code == 404 else None  # 404 = VirusTotal no lo conoce
            if error.code == 401:
                self.ultimo_error = "La clave de VirusTotal no es válida."
            elif error.code == 429:
                self.ultimo_error = "Cuota de VirusTotal agotada por ahora."
            if valor is None:
                log.warning("VirusTotal: %s", self.ultimo_error or f"error HTTP {error.code}")
        except Exception as error:
            self.ultimo_error = f"VirusTotal no disponible: {error}"
            log.warning(self.ultimo_error)
            valor = None
        self._cache[clave_cache] = (time.time(), valor)
        return valor

    def probar(self) -> tuple[bool, str]:
        """Comprueba la clave con una consulta real (gasta 1 de la cuota)."""
        try:
            datos = self._pedir("domains/google.com")
            datos["data"]["attributes"]
        except urllib.error.HTTPError as error:
            if error.code in (401, 403):
                return False, "VirusTotal rechazó la clave. Cópiela de nuevo desde su perfil (API Key)."
            if error.code == 429:
                return True, "La clave es válida, pero la cuota de este minuto está agotada."
            return False, f"VirusTotal respondió con error {error.code}."
        except Exception as error:
            return False, f"No se pudo conectar con VirusTotal: {error}"
        return True, "VirusTotal conectado correctamente."

    def dominio_malicioso(self, dominio: str) -> int | None:
        """Número de motores que marcan el dominio como malicioso (None si no se pudo consultar)."""
        dom = dominio_registrable(dominio)
        if not dom:
            return None
        return self._consultar(f"domains/{dom}", f"dom:{dom}")

    def url_maliciosa(self, url: str) -> int | None:
        """Número de motores que marcan la URL como maliciosa.

        Por privacidad se envía sin parámetros, fragmento ni usuario: esas partes suelen llevar
        tokens de sesión o el correo de la persona que recibió el enlace.
        """
        url_limpia = url_para_compartir(url)
        if not url_limpia:
            return None
        url_id = base64.urlsafe_b64encode(url_limpia.encode("utf-8")).decode("ascii").rstrip("=")
        return self._consultar(f"urls/{url_id}", f"url:{url_limpia}")

    def archivo_malicioso(self, sha256: str) -> int | None:
        """Número de motores que marcan el archivo como malware. Solo se envía el hash, nunca el archivo."""
        h = sha256.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", h):
            return None
        return self._consultar(f"files/{h}", f"file:{h}")


def url_para_compartir(url: str) -> str:
    """URL sin datos personales (usuario, parámetros y fragmento) para consultar servicios externos."""
    try:
        partes = urlsplit(url.strip())
    except ValueError:
        return ""
    if partes.scheme.lower() not in ("http", "https") or not partes.hostname:
        return ""
    host = partes.hostname + (f":{partes.port}" if partes.port else "")
    return urlunsplit((partes.scheme.lower(), host, partes.path or "/", "", ""))


def es_plataforma_compartida(host: str) -> bool:
    return dominio_registrable(host) in PLATAFORMAS_COMPARTIDAS or any(es_subdominio_de(host, h) for h in HOSTING_ABUSADO)
