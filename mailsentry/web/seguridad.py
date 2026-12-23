"""Autenticación, roles, protección CSRF y límite de intentos de acceso."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import secrets
import socket
import threading
import time
from collections import defaultdict, deque
from functools import wraps
from urllib.parse import urlsplit

from flask import abort, current_app, g, redirect, request, session, url_for

from ..config import Config

ROLES = {"lector": 0, "analista": 1, "admin": 2}
NOMBRES_ROL = {"lector": "Lector", "analista": "Analista", "admin": "Administrador"}


def cfg() -> Config:
    """Configuración vigente: config.toml + lo configurado desde el panel (una lectura por petición)."""
    if "cfg" not in g:
        from .. import db

        base = current_app.extensions["mailsentry"]
        with db.sesion() as s:
            g.cfg = base.con_ajustes(db.leer_ajustes(s))
    return g.cfg


def token_csrf() -> str:
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(32)
    return session["_csrf"]


def verificar_csrf() -> None:
    cuerpo = request.get_json(silent=True) if request.is_json else None
    enviado = str(
        request.form.get("_csrf")
        or request.headers.get("X-CSRF-Token")
        or (cuerpo.get("_csrf") if isinstance(cuerpo, dict) else None)
        or ""
    )
    esperado = session.get("_csrf", "")
    if not esperado or not hmac.compare_digest(enviado.encode(), esperado.encode()):
        abort(400, "Token de seguridad inválido. Recargue la página e intente de nuevo.")


def tiene_rol(minimo: str) -> bool:
    usuario = g.get("usuario")
    return bool(usuario) and ROLES.get(usuario.rol, -1) >= ROLES[minimo]


def requiere_rol(minimo: str = "lector"):
    def decorador(vista):
        @wraps(vista)
        def envoltura(*args, **kwargs):
            if not g.get("usuario"):
                return redirect(url_for("auth.login", siguiente=request.full_path))
            if not tiene_rol(minimo):
                abort(403)
            return vista(*args, **kwargs)

        return envoltura

    return decorador


class LimitadorIntentos:
    """Cuenta eventos por clave (IP, usuario) en una ventana de tiempo y bloquea al pasar el máximo."""

    def __init__(self, maximo: int = 5, ventana: int = 300) -> None:
        self.maximo, self.ventana = maximo, ventana
        self._fallos: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def _limpiar(self, clave: str) -> deque:
        fallos = self._fallos[clave]
        while fallos and time.time() - fallos[0] > self.ventana:
            fallos.popleft()
        return fallos

    def bloqueado(self, clave: str) -> bool:
        with self._lock:
            bloqueado = len(self._limpiar(clave)) >= self.maximo
            if not self._fallos[clave]:
                self._fallos.pop(clave, None)  # no acumular claves vacías (memoria)
            return bloqueado

    def fallo(self, clave: str) -> None:
        with self._lock:
            self._limpiar(clave).append(time.time())

    def exito(self, clave: str) -> None:
        with self._lock:
            self._fallos.pop(clave, None)

    def consumir(self, clave: str) -> bool:
        """Registra un uso; False si ya se alcanzó el máximo (para limitar consultas costosas)."""
        with self._lock:
            usos = self._limpiar(clave)
            if len(usos) >= self.maximo:
                return False
            usos.append(time.time())
            return True


limitador = LimitadorIntentos()  # por IP: 5 fallos en 5 minutos
limitador_usuario = LimitadorIntentos(maximo=10, ventana=900)  # por cuenta: frena ataques desde muchas IP
limitador_api = LimitadorIntentos(maximo=20, ventana=300)  # tokens de API incorrectos por IP
limitador_asistente = LimitadorIntentos(maximo=30, ventana=300)  # consultas al asistente por usuario
# Conectar buzones: cada intento prueba una contraseña contra un servidor externo (Google, hosting, Microsoft)
limitador_buzones = LimitadorIntentos(maximo=8, ventana=600)
# Revisar archivos: cada uno ocupa a Defender y gasta cuota de VirusTotal/abuse.ch
limitador_archivos = LimitadorIntentos(maximo=20, ventana=600)
# Enlaces, teléfonos y correos: uso normal holgado, pero una cuenta no puede agotar la cuota de VirusTotal
limitador_consultas = LimitadorIntentos(maximo=60, ventana=300)
limitador_reportes = LimitadorIntentos(maximo=20, ventana=600)  # números reportados desde los celulares


def huella_sesion(password_hash: str) -> str:
    """Cambia cuando cambia la contraseña: invalida las sesiones abiertas en otros equipos."""
    return hashlib.sha256(password_hash.encode("utf-8")).hexdigest()[:16]


#: Cabeceras que agrega un proxy o túnel (Caddy, Nginx, IIS, Cloudflare): delatan que la visita no es de esta PC
CABECERAS_PROXY = ("X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-IP", "Forwarded",
                   "CF-Connecting-IP", "Via")


def es_visita_local() -> bool:
    """La petición la hizo un navegador de este mismo equipo, sin pasar por un proxy ni usar otro nombre."""
    if any(request.headers.get(c) for c in CABECERAS_PROXY):
        return False
    nombre = urlsplit(f"//{request.host}").hostname or ""
    try:
        return ipaddress.ip_address(request.remote_addr or "").is_loopback and (
            nombre == "localhost" or ipaddress.ip_address(nombre).is_loopback)
    except ValueError:
        return False


class ProxyDeConfianza:
    """Toma la IP real del visitante de X-Forwarded-For, solo si la conexión viene del proxy configurado.

    Sin esto, detrás de un proxy todos parecen venir de la misma IP: uno solo podría bloquear el ingreso de
    los demás y la bitácora no serviría para saber quién entró.
    """

    def __init__(self, app, proxies: set[str]) -> None:
        from werkzeug.middleware.proxy_fix import ProxyFix

        self.app, self.proxies = app, proxies
        self.con_proxy = ProxyFix(app, x_for=1, x_proto=1)

    def __call__(self, entorno, responder):
        ip = entorno.get("REMOTE_ADDR", "")
        confiable = ip in self.proxies or ip.startswith("127.") or ip == "::1"
        return (self.con_proxy if confiable else self.app)(entorno, responder)


def direccion_publica(url: str) -> bool:
    """True si la URL apunta a un servidor público (evita que el panel se use para atacar la red interna)."""
    try:
        host = urlsplit(url).hostname or ""
        direcciones = {info[4][0] for info in socket.getaddrinfo(host, None)}
    except (OSError, ValueError, UnicodeError):
        return False
    for d in direcciones:
        ip = ipaddress.ip_address(d.split("%", 1)[0])
        if not ip.is_global or ip.is_multicast:
            return False
    return bool(direcciones)
