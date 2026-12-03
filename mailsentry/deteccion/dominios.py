"""Análisis de dominios: dominio registrable, homógrafos y dominios parecidos (typosquatting)."""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from functools import lru_cache
from urllib.parse import parse_qs, unquote, urlsplit

from .datos import CORREO_GRATUITO, MARCAS, PALABRAS_CLAVE_DOMINIO, REDIRECTORES_LEGITIMOS, SUFIJOS_DOBLES

# Letras de otros alfabetos que se ven idénticas a las latinas
HOMOGLIFOS = {
    # Cirílico
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ј": "j",
    "ѕ": "s", "ԁ": "d", "ɡ": "g", "ӏ": "l", "һ": "h", "ԛ": "q", "ԝ": "w", "ꮃ": "w", "т": "t",
    "в": "b", "п": "n", "м": "m", "к": "k", "н": "h",
    # Griego
    "α": "a", "ο": "o", "ν": "v", "τ": "t", "ρ": "p", "κ": "k", "ι": "i", "ı": "i", "ɩ": "l",
    "ǀ": "l", "ε": "e", "υ": "u", "η": "n", "ω": "w",
}
# Sustituciones visuales de caracteres latinos (orden importa: secuencias primero)
SUSTITUCIONES = (
    ("rn", "m"), ("vv", "w"), ("cl", "d"), ("0", "o"), ("1", "l"), ("3", "e"), ("4", "a"),
    ("5", "s"), ("7", "t"), ("8", "b"), ("9", "g"), ("$", "s"), ("@", "a"), ("i", "l"),
)


def limpiar_host(host: str) -> str:
    host = (host or "").strip().lower().rstrip(".")
    if "@" in host:
        host = host.rsplit("@", 1)[1]
    if host.startswith("["):
        return host.strip("[]")
    if host.count(":") == 1:
        host = host.split(":", 1)[0]
    return host


def es_ip(host: str) -> bool:
    host = limpiar_host(host)
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        # IPs ofuscadas en decimal o hexadecimal (http://3232235777/)
        return bool(re.fullmatch(r"\d{8,10}|0x[0-9a-f]{6,8}", host))


@lru_cache(maxsize=4096)
def dominio_registrable(host: str) -> str:
    host = limpiar_host(host)
    if not host or es_ip(host):
        return host
    partes = host.split(".")
    if len(partes) >= 3 and ".".join(partes[-2:]) in SUFIJOS_DOBLES:
        return ".".join(partes[-3:])
    return ".".join(partes[-2:])


def etiqueta(dominio: str) -> str:
    """Nombre principal del dominio: 'viabcp' para 'www.viabcp.com'."""
    return dominio_registrable(dominio).split(".")[0]


def tld(host: str) -> str:
    return limpiar_host(host).rsplit(".", 1)[-1]


def subdominio(host: str) -> str:
    host = limpiar_host(host)
    reg = dominio_registrable(host)
    return host[: -len(reg)].rstrip(".") if host != reg else ""


def es_subdominio_de(host: str, dominio: str) -> bool:
    host, dominio = limpiar_host(host), limpiar_host(dominio)
    return bool(dominio) and (host == dominio or host.endswith("." + dominio))


def decodificar_punycode(host: str) -> str:
    host_limpio = limpiar_host(host)
    if not host_limpio:
        return ""
    if "xn--" not in host_limpio:
        return host_limpio
    try:
        return host_limpio.encode("ascii").decode("idna")
    except Exception:
        partes = []
        for parte in host_limpio.split("."):
            if parte.startswith("xn--"):
                try:
                    parte = parte[4:].encode("ascii").decode("punycode")
                except Exception:
                    pass
            partes.append(parte)
        return ".".join(partes)


def contiene_unicode_o_punycode(host: str) -> tuple[bool, str]:
    """Detecta si un host usa Punycode ('xn--') o caracteres no ASCII fuera del alfabeto latino estándar."""
    limpio = limpiar_host(host)
    if "xn--" in limpio:
        return True, "punycode"
    for c in limpio:
        if ord(c) > 127:
            return True, "no_ascii"
    return False, ""


def es_mezcla_alfabetos(texto: str) -> bool:
    """Detecta si se mezclan caracteres latinos estándar con caracteres de alfabetos foráneos confusables."""
    dec = decodificar_punycode(texto).lower()
    tiene_latino = any("a" <= c <= "z" for c in dec)
    tiene_confusable = any(c in HOMOGLIFOS for c in dec)
    return tiene_latino and tiene_confusable


def palabras_sospechosas_en_host(host: str) -> list[str]:
    """Extrae palabras clave de seguridad, verificación o señuelos encontradas en el dominio y subdominios."""
    host_dec = decodificar_punycode(host).lower()
    tokens = set(re.split(r"[-_.\d/]+", host_dec))
    return sorted(tokens & PALABRAS_CLAVE_DOMINIO)


def guiones_en_dominio(host: str) -> int:
    """Cuenta el número de guiones en la etiqueta del dominio registrable."""
    reg = dominio_registrable(host)
    return etiqueta(reg).count("-")


def esqueleto(texto: str) -> str:
    """Forma 'visual' de un nombre: dos dominios con el mismo esqueleto se ven iguales."""
    texto = decodificar_punycode(texto).lower()
    texto = "".join(HOMOGLIFOS.get(c, c) for c in texto)
    texto = unicodedata.normalize("NFKD", texto)
    texto = "".join(c for c in texto if not unicodedata.combining(c))
    for origen, destino in SUSTITUCIONES:
        texto = texto.replace(origen, destino)
    return texto


def levenshtein(a: str, b: str, tope: int = 3) -> int:
    if abs(len(a) - len(b)) > tope:
        return tope + 1
    anterior = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        actual = [i]
        for j, cb in enumerate(b, 1):
            actual.append(min(anterior[j] + 1, actual[j - 1] + 1, anterior[j - 1] + (ca != cb)))
        anterior = actual
    return anterior[-1]


def _variacion(a: str, b: str) -> bool:
    """Error tipográfico plausible. En nombres cortos solo se aceptan letras cambiadas
    (micros0ft, paypa1): quitar una letra produce palabras comunes (gmail -> mail)."""
    distancia = levenshtein(a, b)
    if len(b) <= 6:
        return distancia == 1 and len(a) == len(b)
    return distancia == 1 or (distancia == 2 and len(b) >= 9)


def tecnica_parecido(candidato: str, protegido: str, estricto: bool = False) -> str | None:
    """Indica cómo 'candidato' imita a 'protegido' (o None si no se parecen)."""
    reg_c, reg_p = dominio_registrable(candidato), dominio_registrable(protegido)
    if not reg_c or not reg_p or reg_c == reg_p or es_ip(reg_c):
        return None
    ec, ep = etiqueta(reg_c), etiqueta(reg_p)
    if len(ep) < 3:
        return None
    if ec == ep:
        return f"mismo nombre con otra terminación ({reg_c} en vez de {reg_p})"

    ec_dec = decodificar_punycode(ec)
    ec_esq = esqueleto(ec)
    ep_esq = esqueleto(ep)

    if ec_esq == ep_esq:
        return "usa caracteres visualmente idénticos (ataque homógrafo)"
    if ec.replace("-", "") == ep or ec_dec.replace("-", "") == ep:
        return "mismo nombre separado con guiones"
    if len(ep) >= 5 and (_variacion(ec, ep) or _variacion(ec_dec, ep) or _variacion(ec_esq, ep_esq)):
        dist = min(levenshtein(ec, ep), levenshtein(ec_dec, ep), levenshtein(ec_esq, ep_esq))
        return f"error tipográfico intencional ({dist} carácter(es) de diferencia)"

    fichas = [f for f in re.split(r"[-_.]+", ec) if f]
    fichas_dec = [f for f in re.split(r"[-_.]+", ec_dec) if f]
    todas_fichas = set(fichas) | set(fichas_dec)

    if len(todas_fichas) > 1:
        for ficha in todas_fichas:
            ficha_limpia = re.sub(r"\d+", "", ficha)
            if ficha == ep or ficha_limpia == ep:
                return "combina el nombre legítimo con otras palabras"
            if esqueleto(ficha) == ep_esq or esqueleto(ficha_limpia) == ep_esq:
                return "combina una imitación visual del nombre con otras palabras"
            if len(ep) >= 5 and len(ficha) >= len(ep) and (_variacion(ficha, ep) or _variacion(esqueleto(ficha), ep_esq)):
                return "combina una variación del nombre con otras palabras"

    if re.sub(r"\d+", "", ec) == ep or re.sub(r"\d+", "", ec_dec) == ep:
        return "agrega números al nombre legítimo"
    # "googleros", "amazonas", "discordia" contienen una marca pero son palabras comunes: solo cuenta
    # si lo que sobra es un señuelo (bcp-seguridad, googlelogin) o números
    if not estricto and len(ep) >= 6 and any(_marca_con_senuelo(e, ep) for e in (ec, ec_dec)):
        return "contiene el nombre legítimo dentro de otro dominio"
    return None


def buscar_parecido(host: str, protegidos: set[str] | list[str], estricto: bool = False) -> tuple[str, str] | None:
    """Devuelve (dominio_protegido, técnica) si el host imita alguno de los protegidos."""
    reg = dominio_registrable(host)
    if any(es_subdominio_de(host, p) for p in protegidos):
        return None
    for protegido in protegidos:
        tecnica = tecnica_parecido(reg, protegido, estricto)
        if tecnica:
            return protegido, tecnica
    return None


# ---------------------------------------------------------------- marcas

def dominio_de_marca(host: str, marca: str) -> bool:
    return any(es_subdominio_de(host, d) for d in MARCAS[marca]["dominios"])


def dominio_de_alguna_marca(host: str) -> str | None:
    for nombre, datos in MARCAS.items():
        if any(es_subdominio_de(host, d) for d in datos["dominios"]):
            return nombre
    return None


@lru_cache(maxsize=1)
def _patrones_marcas() -> list[tuple[str, re.Pattern, bool]]:
    resultado = []
    for nombre, datos in MARCAS.items():
        patron = re.compile(r"\b(?:" + "|".join(re.escape(p) for p in datos["patrones"]) + r")\b")
        resultado.append((nombre, patron, bool(datos.get("solo_remitente"))))
    return resultado


def marcas_en_texto(texto_normalizado: str, es_remitente: bool = False) -> list[str]:
    encontradas = []
    for nombre, patron, solo_remitente in _patrones_marcas():
        if solo_remitente and not es_remitente:
            continue
        if patron.search(texto_normalizado):
            encontradas.append(nombre)
    return encontradas


# Palabras que un atacante pega al nombre de una marca (además de las de PALABRAS_CLAVE_DOMINIO)
SENUELOS_MARCA = PALABRAS_CLAVE_DOMINIO | {
    "segura", "seguro", "acceso", "online", "enlinea", "linea", "portal", "web", "app", "movil", "cliente",
    "clientes", "pago", "pagos", "premio", "premios", "sorteo", "bono", "beneficio", "regalo", "reembolso",
    "devolucion", "envio", "entrega", "paquete", "aduana", "tracking", "soporte", "ayuda", "help", "service",
    "servicio", "servicios", "notificacion", "aviso", "alerta", "zona", "peru",
}
# Dominios de gobierno o fuerzas armadas: un atacante no puede registrarlos a su nombre
SUFIJOS_NO_REGISTRABLES = (".gob.pe", ".mil.pe", ".gob.mx", ".gob.ar", ".gob.cl", ".gov.co", ".gov", ".mil")


def _marca_con_senuelo(nombre: str, termino: str) -> bool:
    """True si el nombre es el término de una marca pegado a una palabra señuelo o a números."""
    if termino not in nombre or nombre == termino:
        return False
    resto = re.sub(r"[-_.]+", "", nombre.replace(termino, "", 1))
    return resto.isdigit() or any(p in resto for p in SENUELOS_MARCA)


def parecido_a_marca(host: str) -> tuple[str, str, str] | None:
    """Devuelve (marca, dominio_legítimo, técnica) si el host imita a una marca conocida."""
    if dominio_de_alguna_marca(host) or dominio_registrable(host) in CORREO_GRATUITO:
        return None
    reg = dominio_registrable(host)
    if not reg or es_ip(reg) or reg.endswith(SUFIJOS_NO_REGISTRABLES):
        return None

    # 1. Comparación con los dominios oficiales completos de cada marca
    for nombre, datos in MARCAS.items():
        for legitimo in datos["dominios"]:
            tecnica = tecnica_parecido(reg, legitimo)
            if tecnica:
                return nombre, legitimo, tecnica

    # 2. Comparación con términos y marcas registradas (tokens como 'steam', 'roblox')
    ec = etiqueta(reg)
    ec_dec = decodificar_punycode(ec)
    fichas_raw = [f for f in re.split(r"[-_.]+", ec) if f]
    fichas_dec = [f for f in re.split(r"[-_.]+", ec_dec) if f]
    todas_fichas = {f.lower() for f in (fichas_raw + fichas_dec)}

    for nombre, datos in MARCAS.items():
        if datos.get("solo_remitente"):
            continue
        terminos = datos.get("terminos")
        if not terminos:
            terminos = [p for p in datos["patrones"] if " " not in p and len(p) >= 4 and p not in CORREO_GRATUITO]

        for termino in terminos:
            t = termino.lower()
            if len(t) < 3 or t in ("mail", "post", "host", "info"):
                continue
            t_esq = esqueleto(t)
            legitimo_ref = datos["dominios"][0]

            # A. El término exacto aparece como token combinado con otras palabras (ej. steam-verify-account)
            if t in todas_fichas and len(todas_fichas) > 1:
                return nombre, legitimo_ref, f"combina el nombre de la marca ({t}) con otras palabras"

            # B. Una ficha imita visualmente (homógrafo) al término de la marca
            for f in todas_fichas:
                if len(f) >= 3 and esqueleto(f) == t_esq and f != t:
                    return nombre, legitimo_ref, f"combina una imitación visual de la marca ({t}) con otras palabras"
                if len(t) >= 5 and len(f) == len(t) and _variacion(f, t):
                    return nombre, legitimo_ref, f"combina una variación de la marca ({t}) con otras palabras"

            # C. El término de la marca está contenido en la etiqueta (al menos 5 letras)
            #    solo si lo que sobra es un señuelo o números: "steamlogin" sí, "steamboat" no
            if len(t) >= 5 and any(_marca_con_senuelo(e, t) for e in (ec, ec_dec)):
                return nombre, legitimo_ref, f"contiene el nombre de la marca ({t}) dentro de otro dominio"

    return None


def marca_en_subdominio_o_ruta(url_o_host: str) -> str | None:
    """Detecta 'viabcp.com.seguridad-web.xyz' o 'sitio.xyz/bcp/login' (marca fuera de su dominio)."""
    partes = urlsplit(url_o_host if "://" in url_o_host else f"http://{url_o_host}")
    host = limpiar_host(partes.hostname or "")
    if not host or dominio_de_alguna_marca(host):
        return None
    fichas_sub = set(re.split(r"[.\-_]+", subdominio(host)))
    fichas_ruta = {s.lower() for s in partes.path.split("/") if s}
    for nombre, datos in MARCAS.items():
        if datos.get("solo_remitente"):
            continue
        patrones = {p for p in datos["patrones"] if " " not in p and len(p) >= 3}
        etiquetas = {e for e in (etiqueta(d) for d in datos["dominios"]) if len(e) >= 4} | patrones
        if etiquetas & fichas_sub or patrones & fichas_ruta:
            return nombre
    return None


# ---------------------------------------------------------------- URLs

def host_de_url(url: str) -> str:
    try:
        return limpiar_host(urlsplit(url).hostname or "")
    except ValueError:
        return ""


def desenvolver(url: str) -> str:
    """Obtiene el destino real de enlaces reescritos por filtros (Safe Links, google.com/url)."""
    try:
        partes = urlsplit(url)
    except ValueError:
        return url
    host = limpiar_host(partes.hostname or "")
    consulta = parse_qs(partes.query)
    if host.endswith("safelinks.protection.outlook.com") and "url" in consulta:
        return unquote(consulta["url"][0])
    if host in ("www.google.com", "google.com") and partes.path == "/url":
        destino = consulta.get("q") or consulta.get("url")
        if destino:
            return unquote(destino[0])
    return url


def es_redirector_legitimo(host: str) -> bool:
    return any(es_subdominio_de(host, r) for r in REDIRECTORES_LEGITIMOS)
