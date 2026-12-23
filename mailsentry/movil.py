"""Vinculación de la app MailSentry Mobile (Android) con el servidor de la empresa.

1. En el panel, un usuario pulsa «Vincular celular»: se crea un token aleatorio de 256 bits.
2. El panel lo muestra UNA sola vez dentro de un código QR (mailsentry://vincular?s=…&t=…).
3. La app escanea el QR, guarda el token cifrado con el Android Keystore y lo envía en cada consulta.
4. El servidor guarda solo la huella SHA-256 del token; el administrador puede revocarlo cuando quiera.
"""

from __future__ import annotations

import hashlib
import ipaddress
import secrets
import socket
from urllib.parse import quote, urlsplit

from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from .db import Dispositivo, NumeroEmpresa, ReporteNumero
from .util import ahora

PREFIJO_TOKEN = "msm_"  # reconocible si alguien lo pega por error en un chat o en un repositorio


def huella(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def crear(s: Session, usuario_id: int, nombre: str) -> tuple[Dispositivo, str]:
    """Registra un celular y devuelve el token en claro (es la única vez que existe fuera del celular)."""
    token = PREFIJO_TOKEN + secrets.token_urlsafe(32)
    dispositivo = Dispositivo(nombre=(nombre.strip() or "Celular")[:120], usuario_id=usuario_id,
                              token_hash=huella(token))
    s.add(dispositivo)
    s.flush()
    return dispositivo, token


def buscar(s: Session, token: str) -> Dispositivo | None:
    if not token.startswith(PREFIJO_TOKEN) or len(token) > 100:
        return None
    dispositivo = s.scalar(select(Dispositivo).where(Dispositivo.token_hash == huella(token)))
    if dispositivo is None or not dispositivo.activo:
        return None
    if dispositivo.ultimo_uso is None or (ahora() - dispositivo.ultimo_uso).total_seconds() > 300:
        dispositivo.ultimo_uso = ahora()  # se anota cada 5 minutos como mucho
        s.commit()
    return dispositivo


def revocar_de_usuario(s: Session, usuario_id: int) -> int:
    """Desvincula todos los celulares de una cuenta (al cambiar su contraseña). Devuelve cuántos eran."""
    return s.execute(update(Dispositivo).where(Dispositivo.usuario_id == usuario_id, Dispositivo.activo.is_(True))
                     .values(activo=False)).rowcount


def ip_local() -> str:
    """IP de este equipo en la red de la oficina (la que puede alcanzar el celular por Wi-Fi)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("192.0.2.1", 9))  # no envía nada: solo elige la interfaz de salida
            return sock.getsockname()[0]
    except OSError:
        return ""


def es_local(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host in ("localhost", "")


def url_sugerida(url_actual: str, puerto: int) -> str:
    """Dirección con la que el celular llegará al servidor (no sirve 127.0.0.1, que es el propio celular)."""
    partes = urlsplit(url_actual)
    if partes.hostname and not es_local(partes.hostname):
        return f"{partes.scheme}://{partes.netloc}"
    ip = ip_local()
    return f"http://{ip}:{puerto}" if ip else ""


def enlace_vinculacion(servidor: str, token: str) -> str:
    return f"mailsentry://vincular?s={quote(servidor, safe='')}&t={quote(token, safe='')}"


#: Con cuántos reportes del equipo un número desconocido pasa a bloquearse (antes solo se silencia).
REPORTES_PARA_BLOQUEAR = 2


def normalizar_numero(numero: str, pais: str = "PE") -> str | None:
    """Número en formato internacional E.164 (+51987654321), o None si no es un teléfono válido."""
    try:
        import phonenumbers

        proto = phonenumbers.parse(str(numero or "").strip(), pais)
    except Exception:
        return None
    if not phonenumbers.is_possible_number(proto):
        return None
    return phonenumbers.format_number(proto, phonenumbers.PhoneNumberFormat.E164)


def numero_a_dict(n: NumeroEmpresa) -> dict:
    return {"numero": n.numero_e164, "tipo": n.tipo, "nombre": n.nombre, "reportes": n.reportes,
            "bloquear": n.tipo == "estafa" and n.reportes >= REPORTES_PARA_BLOQUEAR}


def guardar_numero(s: Session, numero: str, tipo: str, nombre: str, autor: str) -> NumeroEmpresa | None:
    """Alta o cambio desde el panel. Un número confiable deja de figurar como estafa y viceversa."""
    e164 = normalizar_numero(numero)
    if e164 is None or tipo not in ("confiable", "estafa"):
        return None
    n = s.scalar(select(NumeroEmpresa).where(NumeroEmpresa.numero_e164 == e164))
    if n is None:
        n = NumeroEmpresa(numero_e164=e164, tipo=tipo, reportes=0, creado_por=autor[:120])
        s.add(n)
    n.tipo = tipo
    if tipo == "confiable":
        olvidar_reportes(s, e164)
    n.nombre = nombre.strip()[:120]
    n.reportes = max(n.reportes, REPORTES_PARA_BLOQUEAR) if tipo == "estafa" else 0
    n.actualizado_en = ahora()
    s.flush()
    return n


def olvidar_reportes(s: Session, e164: str) -> None:
    s.execute(delete(ReporteNumero).where(ReporteNumero.numero_e164 == e164))


def reportar_numero(s: Session, numero: str, motivo: str, autor: str, reportante: str) -> NumeroEmpresa | None:
    """Un empleado reporta una llamada de estafa desde su celular. No pisa un número que la empresa marcó como confiable.

    reportante identifica a la persona: para bloquear un número a toda la empresa hacen falta personas distintas.
    """
    e164 = normalizar_numero(numero)
    if e164 is None:
        return None
    n = s.scalar(select(NumeroEmpresa).where(NumeroEmpresa.numero_e164 == e164))
    if n is None:
        n = NumeroEmpresa(numero_e164=e164, tipo="estafa", reportes=0, nombre=motivo.strip()[:120] or "Reportado por el equipo",
                          creado_por=autor[:120])
        s.add(n)
        olvidar_reportes(s, e164)
    if n.tipo == "estafa" and not s.scalar(select(ReporteNumero.id).where(
            ReporteNumero.numero_e164 == e164, ReporteNumero.reportante == reportante)):
        s.add(ReporteNumero(numero_e164=e164, reportante=reportante))
        n.reportes += 1
        n.actualizado_en = ahora()
    s.flush()
    return n


def directorio(s: Session) -> list[NumeroEmpresa]:
    return list(s.scalars(select(NumeroEmpresa).order_by(NumeroEmpresa.tipo, NumeroEmpresa.nombre)))


def buscar_numero(s: Session, numero: str) -> NumeroEmpresa | None:
    e164 = normalizar_numero(numero)
    return s.scalar(select(NumeroEmpresa).where(NumeroEmpresa.numero_e164 == e164)) if e164 else None


def qr_svg(texto: str) -> str:
    """Código QR como SVG en línea (sin scripts ni archivos externos, compatible con la CSP del panel)."""
    import segno

    return segno.make(texto, error="m").svg_inline(scale=5, dark="#111317", light="#ffffff", border=2)
