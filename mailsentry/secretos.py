"""Secretos cifrados en disco (contraseñas de correo, API keys, URL de la base de datos).

En Windows se usa DPAPI, el mismo cifrado con el que Windows guarda las contraseñas de Wi-Fi y de los
navegadores: la clave está atada a la cuenta de Windows que corre MailSentry. Si alguien copia el archivo
.env a otra PC (o lo lee otra cuenta), solo verá texto cifrado inservible. En otros sistemas el valor se
guarda tal cual y queda protegido por los permisos del archivo.
"""

from __future__ import annotations

import base64
import logging
import os
import re

log = logging.getLogger(__name__)

PREFIJO = "dpapi:"
_ENTROPIA = b"MailSentry/secretos/v1"
_RE_SECRETO = re.compile(r"PASS|SECRET|KEY|TOKEN|DB_URL|GRAPH|AUTH")
_CRYPTPROTECT_UI_FORBIDDEN = 0x1


class ErrorSecreto(Exception):
    """El secreto no se puede descifrar en esta cuenta de Windows."""


def es_secreto(nombre: str) -> bool:
    """Variables del .env que guardan credenciales (las demás son ajustes y quedan legibles)."""
    return bool(_RE_SECRETO.search(nombre))


def disponible() -> bool:
    return os.name == "nt"


def _dpapi(datos: bytes, cifrar: bool) -> bytes:
    import ctypes
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    def a_blob(b: bytes) -> tuple[Blob, ctypes.Array]:
        buf = ctypes.create_string_buffer(b, len(b))
        return Blob(len(b), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    funcion = crypt32.CryptProtectData if cifrar else crypt32.CryptUnprotectData
    funcion.argtypes = [ctypes.POINTER(Blob), wintypes.LPCWSTR if cifrar else ctypes.c_void_p,
                        ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(Blob)]
    funcion.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    entrada, _b1 = a_blob(datos)
    entropia, _b2 = a_blob(_ENTROPIA)
    salida = Blob()
    descripcion = "MailSentry" if cifrar else None
    if not funcion(ctypes.byref(entrada), descripcion, ctypes.byref(entropia), None, None,
                   _CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(salida)):
        raise ErrorSecreto(f"DPAPI falló (error {ctypes.get_last_error()}).")
    try:
        return ctypes.string_at(salida.pbData, salida.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(salida.pbData, ctypes.c_void_p))


def proteger(valor: str) -> str:
    """Cifra el valor (si se puede y aún no lo está). Nunca devuelve el texto plano en Windows."""
    if not valor or valor.startswith(PREFIJO) or not disponible():
        return valor
    return PREFIJO + base64.b64encode(_dpapi(valor.encode("utf-8"), True)).decode("ascii")


def revelar(valor: str) -> str:
    """Descifra un valor guardado con proteger(); los valores sin cifrar se devuelven igual."""
    if not valor.startswith(PREFIJO):
        return valor
    if not disponible():
        raise ErrorSecreto("Este secreto se cifró en Windows y solo puede leerse allí.")
    try:
        datos = base64.b64decode(valor[len(PREFIJO):], validate=True)
    except ValueError as error:
        raise ErrorSecreto("El secreto guardado está dañado.") from error
    return _dpapi(datos, False).decode("utf-8")
