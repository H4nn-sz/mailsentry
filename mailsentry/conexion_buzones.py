"""Conectar buzones sin editar archivos: detecta el proveedor, prueba la conexión y guarda config.toml + .env.

La persona escribe solo su correo. MailSentry reconoce el proveedor por el dominio (gmail.com, yahoo.com...)
o, si es un dominio propio, por sus registros MX (Google Workspace, Microsoft 365, Zoho o un hosting), le
muestra los pasos exactos de ese proveedor y busca solo el servidor IMAP correcto.

Lo usan la página Buzones, el asistente de bienvenida y el comando  main.py agregar-buzon.
La contraseña se guarda solo en .env (en esta PC); config.toml guarda el nombre de la variable.
"""

from __future__ import annotations

import imaplib
import json
import os
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .config import RAIZ, RUTA_CONFIG, Buzon

RE_EMAIL = re.compile(r"^[^@\s\"'\\]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
RE_GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
RE_SERVIDOR = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")


class ErrorConexion(Exception):
    pass


@dataclass
class Proveedor:
    clave: str  # gmail | google_workspace | yahoo | icloud | zoho | outlook | microsoft365 | hosting
    nombre: str
    tipo: str  # "imap" | "graph" | "no_disponible"
    servidores: list[str] = field(default_factory=list)  # en orden de prueba
    etiqueta_clave: str = "Contraseña de aplicación"
    ayuda_clave: str = ""
    pasos: list[dict] = field(default_factory=list)  # {"texto": ..., "enlace": ... | None}

    def a_dict(self) -> dict:
        return asdict(self)


def _paso(texto: str, enlace: str | None = None) -> dict:
    return {"texto": texto, "enlace": enlace}


_GOOGLE_PASOS = [
    _paso("Active la verificación en dos pasos de su cuenta de Google", "https://myaccount.google.com/signinoptions/twosv"),
    _paso("Cree una contraseña de aplicación con el nombre «MailSentry»", "https://myaccount.google.com/apppasswords"),
    _paso("Google le muestra 16 letras: cópielas y péguelas aquí (los espacios no importan)"),
]


def _gmail(nombre: str = "Gmail", empresa: bool = False) -> Proveedor:
    pasos = list(_GOOGLE_PASOS)
    if empresa:
        pasos.append(_paso("Si Google no le muestra la opción, pida al administrador de Google Workspace que "
                           "permita la verificación en dos pasos"))
    return Proveedor("google_workspace" if empresa else "gmail", nombre, "imap", ["imap.gmail.com"],
                     "Contraseña de aplicación (16 letras)", "No es su contraseña normal de Google.", pasos)


def _yahoo() -> Proveedor:
    return Proveedor("yahoo", "Yahoo Mail", "imap", ["imap.mail.yahoo.com"], "Contraseña de aplicación",
                     "No es su contraseña normal de Yahoo.", [
                         _paso("Entre a la seguridad de su cuenta de Yahoo", "https://login.yahoo.com/account/security"),
                         _paso("Pulse «Generar contraseña de app», escriba «MailSentry» y cópiela"),
                         _paso("Péguela aquí"),
                     ])


def _icloud() -> Proveedor:
    return Proveedor("icloud", "iCloud Mail", "imap", ["imap.mail.me.com"], "Contraseña específica de app",
                     "No es su contraseña normal de Apple.", [
                         _paso("Entre a su cuenta de Apple", "https://account.apple.com/account/manage"),
                         _paso("En «Contraseñas específicas de apps» cree una llamada «MailSentry»"),
                         _paso("Cópiela y péguela aquí"),
                     ])


def _zoho(empresa: bool) -> Proveedor:
    return Proveedor("zoho", "Zoho Mail", "imap", ["imappro.zoho.com", "imap.zoho.com"] if empresa else
                     ["imap.zoho.com", "imappro.zoho.com"], "Contraseña de aplicación", "", [
                         _paso("En Zoho Mail active IMAP: Configuración → Correo → POP/IMAP"),
                         _paso("Cree una contraseña de aplicación llamada «MailSentry»",
                               "https://accounts.zoho.com/home#security/app_password"),
                         _paso("Cópiela y péguela aquí"),
                     ])


def _outlook() -> Proveedor:
    return Proveedor("outlook", "Outlook.com / Hotmail", "no_disponible", pasos=[
        _paso("Microsoft ya no deja que otros programas lean Outlook.com o Hotmail con contraseña"),
        _paso("Puede analizar sus correos sospechosos uno por uno en la página «Analizar»"),
        _paso("O reenvíe su correo a un Gmail y conecte ese Gmail aquí"),
    ])


def _microsoft365() -> Proveedor:
    return Proveedor("microsoft365", "Microsoft 365 (correo de empresa en Outlook)", "graph",
                     etiqueta_clave="Secreto de la aplicación", pasos=[
                         _paso("Con una cuenta de administrador, entre a «Registros de aplicaciones» de Microsoft Entra",
                               "https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade"),
                         _paso("Pulse «Nuevo registro», nómbrela «MailSentry» y guárdela"),
                         _paso("En «Permisos de API» agregue Microsoft Graph → Permisos de aplicación → Mail.Read "
                               "y pulse «Conceder consentimiento de administrador»"),
                         _paso("En «Certificados y secretos» cree un secreto nuevo y copie su «Valor»"),
                         _paso("Copie también el «Id. de directorio (inquilino)» y el «Id. de aplicación (cliente)» "
                               "de la página «Información general» y péguelos aquí"),
                     ])


def _hosting(dominio: str, mx: list[str]) -> Proveedor:
    # Un MX de otra empresa (filtros antispam como everycloudtech) no es un servidor IMAP: no se le envía la clave
    servidores = [f"mail.{dominio}", f"imap.{dominio}"] + [h for h in mx[:2] if h.endswith("." + dominio)]
    vistos: list[str] = []
    for s in servidores:
        if s not in vistos and RE_SERVIDOR.match(s):
            vistos.append(s)
    return Proveedor("hosting", "Correo de hosting (cPanel, Webmail)", "imap", vistos, "Contraseña del correo",
                     "La misma con la que entra a su Webmail.", [
                         _paso("Use la contraseña con la que entra a su correo por Webmail (Roundcube, Horde...)"),
                         _paso("MailSentry busca solo el servidor de su hosting; si no lo encuentra, pida a su "
                               "proveedor de hosting el «servidor IMAP» y escríbalo en Opciones avanzadas"),
                     ])


DOMINIOS = {
    "gmail.com": lambda: _gmail(), "googlemail.com": lambda: _gmail(),
    "yahoo.com": _yahoo, "yahoo.es": _yahoo, "ymail.com": _yahoo, "rocketmail.com": _yahoo,
    "icloud.com": _icloud, "me.com": _icloud, "mac.com": _icloud,
    "zoho.com": lambda: _zoho(False), "zohomail.com": lambda: _zoho(False),
    "outlook.com": _outlook, "outlook.es": _outlook, "hotmail.com": _outlook, "hotmail.es": _outlook,
    "live.com": _outlook, "msn.com": _outlook,
}


_RESPALDO_DNS = ("1.1.1.1", "8.8.8.8")
_cache_mx: dict[str, list[str]] = {}


def registros_mx(dominio: str) -> list[str]:
    """Servidores de correo del dominio (registros MX), del más al menos preferido. [] si no se pudo consultar.

    Windows suele listar servidores DNS de adaptadores sin uso (VPN apagadas) que no responden: se
    consultan todos a la vez y gana el primero que contesta, con DNS públicos de respaldo.
    """
    if dominio in _cache_mx:
        return _cache_mx[dominio]
    try:
        import dns.resolver
    except ImportError:
        return []
    from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait

    try:
        servidores = list(dict.fromkeys(dns.resolver.Resolver().nameservers + list(_RESPALDO_DNS)))
    except Exception:  # noqa: BLE001 - sin configuración DNS legible
        servidores = list(_RESPALDO_DNS)

    def consultar(servidor: str) -> list[str]:
        r = dns.resolver.Resolver(configure=False)
        r.nameservers, r.timeout, r.lifetime = [servidor], 3.0, 3.0
        respuesta = r.resolve(dominio, "MX")
        return [str(x.exchange).rstrip(".").lower() for x in sorted(respuesta, key=lambda x: x.preference)]

    resultado: list[str] = []
    grupo = ThreadPoolExecutor(max_workers=len(servidores))
    pendientes = {grupo.submit(consultar, s) for s in servidores}
    try:
        while pendientes and not resultado:
            hechos, pendientes = wait(pendientes, timeout=4.0, return_when=FIRST_COMPLETED)
            if not hechos:
                break
            for tarea in hechos:
                if tarea.exception() is None and tarea.result():
                    resultado = tarea.result()
                    break
    finally:
        grupo.shutdown(wait=False, cancel_futures=True)  # no espera a los DNS que no responden
    _cache_mx[dominio] = resultado
    return resultado


def detectar(correo: str) -> Proveedor:
    """Reconoce el proveedor de un correo (sin enviar nada salvo una consulta DNS por el dominio)."""
    dominio = correo.rsplit("@", 1)[-1].strip().lower()
    if dominio in DOMINIOS:
        return DOMINIOS[dominio]()
    mx = registros_mx(dominio)
    texto = " ".join(mx)
    if "google.com" in texto or "googlemail.com" in texto:
        return _gmail("Google Workspace (correo de empresa en Google)", empresa=True)
    if "outlook.com" in texto or "office365" in texto:
        return _microsoft365()
    if "zoho" in texto:
        return _zoho(True)
    if "yahoodns" in texto:
        return _yahoo()
    return _hosting(dominio, mx)


def servidor_sugerido(correo: str) -> str:
    proveedor = detectar(correo)
    return proveedor.servidores[0] if proveedor.servidores else ""


def _explicar(mensaje: str, servidor: str) -> str:
    texto = mensaje.lower()
    if "application-specific password" in texto or "app password" in texto:
        return ("Google pide una contraseña de aplicación (16 letras), no su contraseña normal. "
                "Créela en myaccount.google.com/apppasswords.")
    if "authenticationfailed" in texto or "invalid credentials" in texto or "login failed" in texto \
            or "authentication failed" in texto or "incorrect" in texto:
        if "gmail" in servidor:
            return ("Correo o contraseña incorrectos. Use una contraseña de aplicación de Google (16 letras), "
                    "no su contraseña normal.")
        return "Correo o contraseña incorrectos. Revise que sea la contraseña del buzón (la del Webmail)."
    if "basicauthblocked" in texto or "logondenied" in texto:
        return "Microsoft no permite conectar este correo con contraseña. Use la opción de Microsoft 365."
    return f"El servidor rechazó la conexión: {mensaje[:200]}"


def probar(correo: str, clave: str, servidor: str, puerto: int = 993) -> None:
    try:
        with imaplib.IMAP4_SSL(servidor, puerto, ssl_context=ssl.create_default_context(), timeout=20) as m:
            m.login(correo, clave)
            m.select("INBOX", readonly=True)
    except imaplib.IMAP4.error as error:
        raise ErrorConexion(_explicar(str(error), servidor)) from error
    except ssl.SSLCertVerificationError as error:
        raise ErrorConexion(f"El certificado de seguridad de {servidor} no corresponde a ese nombre.") from error
    except OSError as error:
        raise ErrorConexion(f"No se pudo conectar con {servidor}: {error}") from error


def _responde(servidor: str, puerto: int = 993) -> bool:
    try:
        with socket.create_connection((servidor, puerto), timeout=5):
            return True
    except OSError:
        return False


def conectar_imap(correo: str, clave: str, servidor_manual: str = "") -> tuple[Proveedor, str]:
    """Prueba los servidores posibles y devuelve (proveedor, servidor que funcionó).

    La contraseña solo se envía por TLS verificado y a servidores del proveedor o del propio dominio.
    Si el servidor contesta que la contraseña es incorrecta, no se prueba en ningún otro.
    """
    proveedor = detectar(correo)
    if servidor_manual:
        if not RE_SERVIDOR.match(servidor_manual):
            raise ErrorConexion("El servidor escrito no es válido (ejemplo: mail.miempresa.com.pe).")
        candidatos = [servidor_manual]
    elif proveedor.tipo == "graph":
        raise ErrorConexion("Este correo es de Microsoft 365: use la opción «Microsoft 365» de abajo.")
    elif proveedor.tipo == "no_disponible":
        raise ErrorConexion(proveedor.pasos[0]["texto"] + ". " + proveedor.pasos[2]["texto"] + ".")
    else:
        candidatos = proveedor.servidores
    errores: list[str] = []
    for servidor in candidatos:
        if not _responde(servidor):
            errores.append(f"{servidor} no responde")
            continue
        try:
            probar(correo, clave, servidor)
            return proveedor, servidor
        except ErrorConexion as error:
            if "incorrectos" in str(error) or "contraseña de aplicación" in str(error):
                raise  # la contraseña está mal: no tiene sentido enviarla a otro servidor
            errores.append(str(error))
    if proveedor.clave == "hosting" and not servidor_manual:
        raise ErrorConexion("No se encontró el servidor de su correo (" + "; ".join(errores[:3]) + "). Pida a su "
                            "proveedor de hosting el «servidor IMAP» y escríbalo en Opciones avanzadas.")
    raise ErrorConexion(errores[-1] if errores else "No se pudo conectar.")


def _variable(prefijo: str, correo: str) -> str:
    return (prefijo + re.sub(r"[^A-Z0-9]+", "_", correo.upper()).strip("_"))[:64]


def _agregar_bloque(ruta_config: Path, correo: str, bloque: str) -> None:
    texto = ruta_config.read_text(encoding="utf-8") if ruta_config.exists() else ""
    if f'usuario = "{correo}"' not in texto:
        ruta_config.write_text(texto + bloque, encoding="utf-8")


def guardar(correo: str, clave: str, servidor: str, raiz: Path = RAIZ, ruta_config: Path = RUTA_CONFIG) -> Buzon:
    """Escribe la contraseña en .env y el buzón en config.toml (o actualiza la contraseña si ya existía)."""
    from .config import guardar_variable_env

    variable = _variable("MAILSENTRY_PASS_", correo)
    guardar_variable_env(variable, clave, raiz)
    _agregar_bloque(ruta_config, correo,
                    f'\n[[buzones]]\nnombre = "{correo}"\nconexion = "imap"\nservidor = "{servidor}"\npuerto = 993\n'
                    f'usuario = "{correo}"\npassword_env = "{variable}"\ncarpeta = "INBOX"\ncuarentena = ""\n'
                    'tipo = "entrada"\n')
    os.environ[variable] = clave  # disponible de inmediato, sin reiniciar
    return Buzon(nombre=correo, usuario=correo, conexion="imap", servidor=servidor, puerto=993, password_env=variable)


# ------------------------------------------------------------------ Microsoft 365 (Graph)

def probar_graph(correo: str, tenant_id: str, client_id: str, secreto: str) -> None:
    """Pide un token a Microsoft y lee la bandeja de entrada del buzón: confirma permisos y datos."""
    if not RE_GUID.match(tenant_id) or not RE_GUID.match(client_id):
        raise ErrorConexion("El Id. de directorio y el Id. de aplicación tienen la forma "
                            "00000000-0000-0000-0000-000000000000. Cópielos de «Información general».")
    if not secreto or len(secreto) > 200:
        raise ErrorConexion("Pegue el «Valor» del secreto (no su Id.).")
    cuerpo = urllib.parse.urlencode({
        "client_id": client_id, "client_secret": secreto, "grant_type": "client_credentials",
        "scope": "https://graph.microsoft.com/.default",
    }).encode()
    try:
        with urllib.request.urlopen(urllib.request.Request(
                f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token", data=cuerpo), timeout=20) as r:
            token = json.loads(r.read())["access_token"]
    except urllib.error.HTTPError as error:
        detalle = error.read().decode("utf-8", "replace")
        if "AADSTS7000215" in detalle:
            raise ErrorConexion("El secreto no es válido: copie el «Valor» del secreto, no su «Id. de secreto».") from error
        if "AADSTS700016" in detalle:
            raise ErrorConexion("No se encontró la aplicación: revise el Id. de aplicación (cliente).") from error
        if "AADSTS90002" in detalle or "AADSTS900023" in detalle:
            raise ErrorConexion("No se encontró el directorio: revise el Id. de directorio (inquilino).") from error
        raise ErrorConexion(f"Microsoft rechazó los datos (código {error.code}).") from error
    except (OSError, ValueError, KeyError) as error:
        raise ErrorConexion(f"No se pudo contactar con Microsoft: {error}") from error
    url = f"https://graph.microsoft.com/v1.0/users/{urllib.parse.quote(correo)}/mailFolders/inbox?$select=id"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"}),
                                    timeout=20):
            pass
    except urllib.error.HTTPError as error:
        if error.code == 403:
            raise ErrorConexion("Falta el permiso: agregue Mail.Read como «permiso de aplicación» y pulse "
                                "«Conceder consentimiento de administrador».") from error
        if error.code == 404:
            raise ErrorConexion(f"El buzón {correo} no existe en ese directorio de Microsoft 365.") from error
        raise ErrorConexion(f"Microsoft rechazó la lectura del buzón (código {error.code}).") from error
    except OSError as error:
        raise ErrorConexion(f"No se pudo contactar con Microsoft: {error}") from error


def guardar_graph(correo: str, tenant_id: str, client_id: str, secreto: str,
                  raiz: Path = RAIZ, ruta_config: Path = RUTA_CONFIG) -> Buzon:
    from .config import guardar_variable_env

    variable = _variable("MAILSENTRY_GRAPH_", correo)
    guardar_variable_env(variable, secreto, raiz)
    _agregar_bloque(ruta_config, correo,
                    f'\n[[buzones]]\nnombre = "{correo}"\nconexion = "graph"\nusuario = "{correo}"\n'
                    f'tenant_id = "{tenant_id}"\nclient_id = "{client_id}"\nsecret_env = "{variable}"\n'
                    'carpeta = "inbox"\ncuarentena = ""\ntipo = "entrada"\n')
    os.environ[variable] = secreto
    return Buzon(nombre=correo, usuario=correo, conexion="graph", tenant_id=tenant_id, client_id=client_id,
                 secret_env=variable, carpeta="inbox")
