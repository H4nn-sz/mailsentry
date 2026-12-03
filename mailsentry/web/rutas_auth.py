"""Inicio de sesión y creación del primer administrador."""

from __future__ import annotations

from flask import Blueprint, flash, redirect, render_template, request, session, url_for
from sqlalchemy import func, select
from werkzeug.security import check_password_hash, generate_password_hash

from .. import db
from ..db import Usuario, registrar_evento
from ..util import ahora
import ipaddress
import os
from urllib.parse import urlsplit

from .seguridad import huella_sesion, limitador, limitador_usuario

bp = Blueprint("auth", __name__)
LARGO_MINIMO = 10
LARGO_MAXIMO = 256
# Contraseñas que aparecen primero en cualquier ataque de diccionario
COMUNES = {
    "1234567890", "12345678910", "0123456789", "contraseña", "contrasena", "contraseña1", "contrasena123",
    "password123", "password1234", "qwertyuiop", "administrador", "admin12345", "admin123456", "mailsentry",
    "mailsentry1", "mailsentry123", "1q2w3e4r5t", "aaaaaaaaaa", "abc1234567", "peru123456", "lima123456",
}
# Hash de referencia: un usuario inexistente tarda lo mismo que uno real (no se puede averiguar quién existe)
_HASH_FALSO = generate_password_hash("mailsentry-usuario-inexistente")


def validar_password(password: str, confirmacion: str) -> str | None:
    if len(password) < LARGO_MINIMO:
        return f"La contraseña debe tener al menos {LARGO_MINIMO} caracteres."
    if len(password) > LARGO_MAXIMO:
        return f"La contraseña no puede tener más de {LARGO_MAXIMO} caracteres."
    if password.lower() in COMUNES or len(set(password)) < 4:
        return "Esa contraseña es demasiado fácil de adivinar. Use una frase con palabras y números."
    if password != confirmacion:
        return "Las contraseñas no coinciden."
    return None


def _destino_seguro(siguiente: str | None) -> str:
    """Solo rutas internas: evita usar el login para redirigir a un sitio de phishing."""
    if siguiente and siguiente.startswith("/") and not siguiente.startswith(("//", "/\\")):
        partes = urlsplit(siguiente)
        if not partes.scheme and not partes.netloc and "\\" not in siguiente \
                and not any(ord(c) < 32 for c in siguiente):
            return siguiente
    return url_for("panel.inicio")


def _desde_este_equipo() -> bool:
    try:
        return ipaddress.ip_address(request.remote_addr or "").is_loopback
    except ValueError:
        return False


def _iniciar_sesion(usuario: Usuario) -> None:
    session.clear()
    session["uid"] = usuario.id
    session["pwv"] = huella_sesion(usuario.password_hash)
    session.permanent = True


@bp.route("/ingresar", methods=["GET", "POST"])
def login():
    with db.sesion() as s:
        if not s.scalar(select(func.count(Usuario.id))):
            return redirect(url_for("auth.configuracion_inicial"))
    if request.method == "POST":
        ip = request.remote_addr or "?"
        nombre = request.form.get("usuario", "").strip().lower()[:80]
        password = request.form.get("password", "")[:LARGO_MAXIMO]
        if limitador.bloqueado(ip) or limitador_usuario.bloqueado(nombre):
            flash("Demasiados intentos fallidos. Espere unos minutos e intente de nuevo.", "error")
            return render_template("login.html"), 429
        with db.sesion() as s:
            usuario = s.scalar(select(Usuario).where(Usuario.usuario == nombre))
            valido = check_password_hash(usuario.password_hash if usuario else _HASH_FALSO, password)
            if usuario and usuario.activo and valido:
                limitador.exito(ip)
                limitador_usuario.exito(nombre)
                usuario.ultimo_acceso = ahora()
                registrar_evento(s, usuario.usuario, "inicio_sesion", f"IP {ip}")
                s.commit()
                _iniciar_sesion(usuario)
                return redirect(_destino_seguro(request.args.get("siguiente")))
            limitador.fallo(ip)
            limitador_usuario.fallo(nombre)
            registrar_evento(s, nombre or "?", "inicio_sesion_fallido", f"IP {ip}")
            s.commit()
        flash("Usuario o contraseña incorrectos.", "error")
    return render_template("login.html")


@bp.post("/salir")
def salir():
    session.clear()
    return redirect(url_for("auth.login"))


@bp.route("/configuracion-inicial", methods=["GET", "POST"])
def configuracion_inicial():
    with db.sesion() as s:
        if s.scalar(select(func.count(Usuario.id))):
            return redirect(url_for("auth.login"))
        # Mientras no hay administrador, solo se puede crear desde el propio equipo: si el panel quedó
        # expuesto en la red, nadie más puede adelantarse y adueñarse de la instalación
        if not _desde_este_equipo() and os.environ.get("MAILSENTRY_SETUP_REMOTO") != "1":
            return render_template("error.html", codigo=403, mensaje=(
                "Por seguridad, el primer administrador se crea desde el mismo equipo donde corre MailSentry "
                "(http://127.0.0.1). Luego podrá ingresar desde otros equipos.")), 403
        if request.method == "POST":
            nombre = request.form.get("usuario", "").strip().lower()
            password = request.form.get("password", "")
            error = validar_password(password, request.form.get("confirmacion", ""))
            if not nombre or len(nombre) > 60 or not nombre.replace(".", "").replace("_", "").isalnum():
                error = "El usuario solo puede tener letras, números, puntos o guiones bajos."
            if error:
                flash(error, "error")
            else:
                usuario = Usuario(usuario=nombre, nombre=request.form.get("nombre", "").strip(), rol="admin",
                                  password_hash=generate_password_hash(password))
                s.add(usuario)
                registrar_evento(s, nombre, "usuario_creado", "Administrador inicial")
                s.commit()
                _iniciar_sesion(usuario)
                flash("Administrador creado. ¡Bienvenido a MailSentry!", "ok")
                return redirect(url_for("panel.bienvenida"))
    return render_template("setup.html")
