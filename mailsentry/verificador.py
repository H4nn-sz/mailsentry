"""Verificador de enlaces (URL Scanner).

Permite a los usuarios y analistas evaluar enlaces sospechosos o imágenes con códigos QR
para saber si son seguros, sospechosos o phishing antes de hacer clic.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .deteccion.contexto import Contexto
from .deteccion.dominios import (
    buscar_parecido,
    contiene_unicode_o_punycode,
    desenvolver,
    dominio_de_alguna_marca,
    dominio_registrable,
    es_mezcla_alfabetos,
    guiones_en_dominio,
    host_de_url,
    marca_en_subdominio_o_ruta,
    palabras_sospechosas_en_host,
    parecido_a_marca,
    tld,
)
from .deteccion.enlaces import detectar_senales_tecnicas_url
from .deteccion.inteligencia import es_plataforma_compartida
from .deteccion.modelos import Indicador
from .deteccion.qr import extraer_urls_qr
from .deteccion.qr import PYZBAR_DISPONIBLE
from .util import desarmar_url

RE_URL = re.compile(r"(?:https?://|www\.)[^\s<>\"'()\[\]{}]+", re.IGNORECASE)


@dataclass
class ResultadoVerificacion:
    url_original: str
    url_normalizada: str
    host: str
    dominio_registrable: str
    puntaje: int
    veredicto: str  # legitimo | sospechoso | phishing
    nivel: str      # bajo | medio | alto | critico
    categoria: str  # suplantacion_marca | credenciales | malware | otro | ninguna
    marca: str | None
    es_propio: bool
    es_oficial: bool
    indicadores: list[dict] = field(default_factory=list)
    resumen: str = ""
    recomendacion: str = ""
    origen_qr: bool = False
    intel_vt: dict | None = None
    qr_disponible: bool = True

    def a_dict(self) -> dict:
        return {
            "url_original": self.url_original,
            "url_normalizada": self.url_normalizada,
            "host": self.host,
            "dominio_registrable": self.dominio_registrable,
            "puntaje": self.puntaje,
            "veredicto": self.veredicto,
            "nivel": self.nivel,
            "categoria": self.categoria,
            "marca": self.marca,
            "es_propio": self.es_propio,
            "es_oficial": self.es_oficial,
            "indicadores": self.indicadores,
            "resumen": self.resumen,
            "recomendacion": self.recomendacion,
            "origen_qr": self.origen_qr,
            "intel_vt": self.intel_vt,
            "qr_disponible": self.qr_disponible,
        }


def extraer_urls_de_texto(texto: str) -> list[str]:
    """Busca todas las URLs contenidas en un texto libre."""
    urls = []
    vistos = set()
    for m in RE_URL.finditer(texto):
        u = m.group(0).rstrip(".,;:!?»”")
        if u.lower().startswith("www."):
            u = "https://" + u
        if u not in vistos:
            vistos.add(u)
            urls.append(u)
    return urls


def normalizar_url(entrada: str) -> str:
    """Asegura esquema y limpia espacios."""
    url = entrada.strip()
    if not url:
        return ""
    if not url.lower().startswith(("http://", "https://")):
        url = "https://" + url
    return url


def verificar_enlace(
    entrada: str | bytes,
    ctx: Contexto | None = None,
    *,
    es_qr: bool = False,
) -> ResultadoVerificacion:
    """Analiza una URL (o imagen QR) y determina su nivel de seguridad."""
    origen_qr = es_qr
    url_texto = ""

    # Si se recibió imagen en bytes, decodificar el QR
    if isinstance(entrada, bytes):
        urls_qr = extraer_urls_qr(entrada)
        if not urls_qr:
            return ResultadoVerificacion(
                url_original="[Imagen sin código QR detectable]",
                url_normalizada="",
                host="",
                dominio_registrable="",
                puntaje=0,
                veredicto="legitimo",
                nivel="bajo",
                categoria="ninguna",
                marca=None,
                es_propio=False,
                es_oficial=False,
                indicadores=[
                    {"codigo": "QR_NO_DETECTADO", "titulo": "No se detectó código QR",
                     "detalle": "La imagen no contiene un código QR válido o legible.", "puntos": 0, "severidad": "info"}
                ],
                resumen="No se detectó ningún código QR en la imagen proporcionada.",
                recomendacion="Si la imagen contiene un QR, asegúrese de que esté enfocada y completa.",
                origen_qr=True,
                qr_disponible=PYZBAR_DISPONIBLE,
            )
        # Una imagen puede traer varios QR (uno inofensivo como señuelo): se informa el peor
        return max(
            (verificar_enlace(u, ctx, es_qr=True) for u in urls_qr[:5]),
            key=lambda r: r.puntaje,
        )
    else:
        url_texto = str(entrada).strip()

    if url_texto.lower().startswith("data:"):
        url = url_texto[:100]
        ind = Indicador("URL_DATOS", "Página incrustada en enlace (data:)", "El enlace contiene código embebido.", 70, "critica", {"credenciales": 1.0})
        return ResultadoVerificacion(url_texto, url, "", "", 70, "phishing", "alto", "credenciales", None,
            False, False, [ind.a_dict()], "Enlace de alto riesgo con código incrustado.", "No lo abra.", origen_qr)

    ctx = ctx or Contexto()
    url_original = url_texto
    url_limpia = normalizar_url(url_texto)
    url = desenvolver(url_limpia)

    try:
        partes_validacion = urlsplit(url)
        host_validacion = host_de_url(url)
    except (ValueError, UnicodeError):
        host_validacion = ""
        partes_validacion = None
    if not partes_validacion or partes_validacion.scheme.lower() not in ("http", "https") or not host_validacion:
        return ResultadoVerificacion(url_texto, url, "", "", 0, "sospechoso", "medio", "otro", None,
            False, False, [{"codigo":"URL_INVALIDA", "titulo":"Enlace no válido", "detalle":"No se pudo validar el destino web.", "puntos":0, "severidad":"media"}],
            "No se pudo validar el enlace.", "No lo abra; compruebe que sea una URL http o https válida.", origen_qr)

    partes = partes_validacion

    host = host_de_url(url)
    dom_reg = dominio_registrable(host) if host else ""
    es_propio = bool(host and ctx.es_propio(host))
    marca_oficial = dominio_de_alguna_marca(host) if host else None
    es_oficial = marca_oficial is not None or es_propio

    indicadores: list[Indicador] = []
    marca_detectada: str | None = None
    visible = desarmar_url(url)[:90]

    if origen_qr:
        indicadores.append(Indicador(
            "URL_QR", "Enlace extraído de código QR",
            "El enlace proviene de una imagen con código QR (posible ataque de quishing).",
            15, "media", {"credenciales": 0.5}
        ))

    # 1. Feeds y listas administradas
    if ctx.feeds is not None and ctx.feeds.contiene(url):
        indicadores.append(Indicador(
            "URL_LISTA_NEGRA", "Enlace reportado en listas globales de phishing",
            f"Aparece en bases de amenazas activas conocidas: {visible}",
            65, "critica", {"credenciales": 0.7, "malware": 0.3}
        ))
    if host and ctx.bloqueado(host):
        indicadores.append(Indicador(
            "LISTA_BLOQUEADA", "Dominio en la lista de bloqueo de la empresa",
            f"{host} fue bloqueado explícitamente por el administrador.",
            100, "critica", {"otro": 1.0}
        ))
    elif host and ctx.permitido(host):
        indicadores.append(Indicador(
            "LISTA_PERMITIDA", "Dominio en la lista de confianza de la empresa",
            f"{host} está registrado como sitio de confianza.",
            -40, "info"
        ))

    # 2. Marca oficial o dominio propio
    if es_propio:
        indicadores.append(Indicador(
            "DOMINIO_PROPIO", "Dominio propio de la empresa",
            f"{host} pertenece a la infraestructura oficial de su organización.",
            -25, "info"
        ))
    elif marca_oficial:
        marca_detectada = marca_oficial
        indicadores.append(Indicador(
            "MARCA_OFICIAL", f"Dominio oficial verificado de {marca_oficial}",
            f"{host} corresponde a los dominios legítimos registrados para {marca_oficial}.",
            -30, "info"
        ))

    # 3. Detección de palabras clave y estructura engañosa en el dominio
    kws_host = palabras_sospechosas_en_host(host) if host and not es_oficial else []
    guiones = guiones_en_dominio(host) if host and not es_oficial else 0

    if kws_host and not es_oficial:
        if len(kws_host) >= 2:
            indicadores.append(Indicador(
                "URL_PALABRAS_CLAVE_DOMINIO", "Múltiples términos de seguridad/acceso en el dominio",
                f"El dominio incluye los términos sensibles: {', '.join(kws_host)}.",
                25, "alta", {"credenciales": 0.8, "otro": 0.2}
            ))
        else:
            indicadores.append(Indicador(
                "URL_PALABRA_CLAVE_DOMINIO", "Término de seguridad o señuelo en el dominio",
                f"El dominio incluye la palabra clave «{kws_host[0]}» habitual en campañas fraudulentas.",
                15, "media", {"credenciales": 0.7, "otro": 0.3}
            ))

    if guiones >= 2 and not es_oficial:
        indicadores.append(Indicador(
            "URL_EXCESO_GUIONES", "Estructura con múltiples guiones en el dominio",
            f"El dominio contiene {guiones} guiones para encadenar nombres y simular sitios oficiales.",
            15, "media", {"suplantacion_marca": 0.5, "credenciales": 0.5}
        ))

    # 4. Detección de imitación de marcas, homógrafos y typosquatting (solo si no es el oficial)
    if not es_oficial and host:
        propio_parecido = buscar_parecido(host, ctx.dominios_propios)
        if propio_parecido:
            indicadores.append(Indicador(
                "URL_SIMILAR_PROPIO", "Dominio que imita al de la empresa",
                f"{desarmar_url(host)} imita a {propio_parecido[0]}: {propio_parecido[1]}.",
                55, "critica", {"bec": 0.6, "credenciales": 0.4}
            ))
        else:
            marca_parecida = parecido_a_marca(host)
            if marca_parecida:
                nombre_marca, dom_legitimo, tecnica = marca_parecida
                marca_detectada = nombre_marca
                if "homógrafo" in tecnica.lower():
                    indicadores.append(Indicador(
                        "URL_HOMOGRAFO_MARCA", f"Ataque homógrafo imitando a {nombre_marca}",
                        f"{desarmar_url(host)} utiliza caracteres visualmente idénticos para imitar a {dom_legitimo}.",
                        65, "critica", {"suplantacion_marca": 0.8, "credenciales": 0.2},
                        marca=nombre_marca
                    ))
                else:
                    indicadores.append(Indicador(
                        "URL_SIMILAR_MARCA", f"Dominio que imita a {nombre_marca}",
                        f"{desarmar_url(host)} imita a {dom_legitimo}: {tecnica}.",
                        45, "critica", {"suplantacion_marca": 0.7, "credenciales": 0.3},
                        marca=nombre_marca
                    ))

                # Si imita una marca Y además usa palabras clave sospechosas (ej. steam + security, steam + gift)
                if kws_host:
                    indicadores.append(Indicador(
                        "URL_MARCA_CON_PALABRAS_CLAVE", f"Marca {nombre_marca} asociada a términos sospechosos",
                        f"Asocia el nombre de {nombre_marca} con «{', '.join(kws_host)}» fuera de sus dominios oficiales.",
                        20, "alta", {"suplantacion_marca": 0.6, "credenciales": 0.4},
                        marca=nombre_marca
                    ))
            else:
                en_ruta = marca_en_subdominio_o_ruta(url)
                if en_ruta:
                    marca_detectada = en_ruta
                    indicadores.append(Indicador(
                        "URL_MARCA_FUERA_DE_DOMINIO", f"Nombre de {en_ruta} en dominio ajeno",
                        f"«{en_ruta}» aparece en el subdominio o la ruta de {visible}, pero el dominio real es {dom_reg}.",
                        35, "alta", {"suplantacion_marca": 0.6, "credenciales": 0.4},
                        marca=en_ruta
                    ))

    # 5. Detección de Unicode, Punycode y confusables en el dominio
    if host and not es_oficial:
        tiene_unicode, tipo_unicode = contiene_unicode_o_punycode(host)
        mezcla_alfabetos = es_mezcla_alfabetos(host)

        if tiene_unicode:
            if tipo_unicode == "punycode":
                indicadores.append(Indicador(
                    "URL_PUNYCODE", "Dominio con codificación internacional (punycode)",
                    f"{host} usa codificación punycode ('xn--') que simula caracteres latinos.",
                    35, "alta", {"suplantacion_marca": 0.6, "credenciales": 0.4}
                ))
            else:
                indicadores.append(Indicador(
                    "URL_UNICODE_HOMOGRAFO", "Dominio con caracteres no latinos (posible homógrafo)",
                    f"{host} contiene caracteres fuera del alfabeto latino estándar para inducir a error visual.",
                    35, "alta", {"suplantacion_marca": 0.7, "credenciales": 0.3}
                ))
        if mezcla_alfabetos:
            indicadores.append(Indicador(
                "URL_MEZCLA_ALFABETOS", "Mezcla de alfabetos en el dominio (ataque confusable)",
                "El dominio combina caracteres latinos con alfabetos foráneos (cirílico/griego) para engañar visualmente.",
                30, "alta", {"suplantacion_marca": 0.8, "credenciales": 0.2}
            ))

    # 6. Estructura técnica sospechosa adicional (reutiliza helper central de enlaces.py)
    if host and not es_oficial:
        senales_tec = detectar_senales_tecnicas_url(partes, host, ignorar_hosting_en_recurso=False)
        for cod in senales_tec:
            if cod == "URL_PUNYCODE":
                continue  # ya evaluado en la sección Unicode/Punycode
            if cod == "URL_IP":
                indicadores.append(Indicador(
                    "URL_IP", "Enlace directo a una dirección IP",
                    f"{host}: los sitios corporativos usan nombres de dominio, no IPs numéricas.",
                    30, "alta", {"credenciales": 0.5, "malware": 0.5},
                ))
                from ipaddress import ip_address
                try:
                    if not ip_address(host).is_global:
                        indicadores.append(Indicador(
                            "URL_IP_PRIVADA", "Destino IP privado o no público",
                            f"La dirección {host} apunta a una IP privada, local o reservada y no a un sitio web público verificable.",
                            25, "alta", {"otro": 0.8, "credenciales": 0.2},
                        ))
                except ValueError:
                    pass
            elif cod == "URL_ARROBA":
                indicadores.append(Indicador(
                    "URL_ARROBA", "Enlace con '@' para engañar sobre el destino",
                    "Se usa '@' para que el navegador ignore la parte previa e ingrese a otra web.",
                    30, "alta", {"credenciales": 1.0},
                ))
            elif cod == "URL_ACORTADA":
                indicadores.append(Indicador(
                    "URL_ACORTADA", "Enlace acortado que oculta el destino real",
                    f"{host} oculta a dónde llevará el enlace al hacer clic.",
                    12, "media", {"credenciales": 0.5, "malware": 0.5},
                ))
            elif cod == "URL_HOSTING_GRATUITO":
                indicadores.append(Indicador(
                    "URL_HOSTING_GRATUITO", "Página alojada en servicio gratuito",
                    f"{host} está en una plataforma gratuita frecuentemente abusada para phishing.",
                    20, "media", {"credenciales": 0.8},
                ))
            elif cod == "URL_TLD":
                ext = tld(host)
                indicadores.append(Indicador(
                    "URL_TLD", f"Extensión de dominio de alto riesgo (.{ext})",
                    f"Las extensiones .{ext} son muy baratas y comunes en campañas de fraude.",
                    12, "baja", {"credenciales": 0.5},
                ))
            elif cod == "URL_PUERTO" and partes:
                indicadores.append(Indicador(
                    "URL_PUERTO", "Puerto no estándar",
                    f"Se conecta al puerto {partes.port}: inusual en sitios bancarios o comerciales.",
                    15, "media", {"malware": 0.5},
                ))
            elif cod == "URL_SUBDOMINIOS":
                indicadores.append(Indicador(
                    "URL_SUBDOMINIOS", "Exceso de subdominios",
                    f"{host} contiene múltiples niveles para simular dominios legítimos.",
                    10, "baja", {"credenciales": 0.5},
                ))
            elif cod == "URL_RUTA_SOSPECHOSA":
                indicadores.append(Indicador(
                    "URL_RUTA_SOSPECHOSA", "Ruta típica de captura de datos",
                    f"La dirección contiene palabras como login, verify o secure: {visible}",
                    10, "baja", {"credenciales": 0.8},
                ))
            elif cod == "URL_HTTP_LOGIN":
                indicadores.append(Indicador(
                    "URL_HTTP_LOGIN", "Acceso sin cifrado seguro (http)",
                    "No usa HTTPS para proteger la información que se transmita.",
                    15, "alta", {"credenciales": 1.0},
                ))

    # 5. Inteligencia externa (VirusTotal)
    intel_vt = None
    if ctx.intel is not None and host and not es_oficial:
        try:
            fn_url = getattr(ctx.intel, "url_maliciosa", None)
            det_url = fn_url(url) if callable(fn_url) else None
            det_dom = ctx.intel.dominio_malicioso(dom_reg or host)
            detecciones = max(det_url or 0, det_dom or 0)
            if det_url is not None or det_dom is not None:
                intel_vt = {
                    "proveedor": "VirusTotal",
                    "detecciones": detecciones,
                    "dominio": dom_reg or host,
                    "estado": "consultado",
                }
            if detecciones >= 2:
                if not any(i.codigo == "INTEL_VIRUSTOTAL" for i in indicadores):
                    indicadores.append(Indicador(
                        "INTEL_VIRUSTOTAL", f"Reportado en VirusTotal ({detecciones} motores)",
                        f"{dom_reg or host} fue identificado como malicioso en la base global de VirusTotal.",
                        45, "critica", {"malware": 0.5, "credenciales": 0.5}
                    ))
        except Exception:
            pass

    # 6. URLhaus (abuse.ch): enlaces que reparten malware
    abuse = getattr(ctx.antivirus, "abuse", None)
    if abuse is not None and host and not es_oficial:
        hallazgo = abuse.url(url)
        if hallazgo is not None and hallazgo.estado == "amenaza":
            indicadores.append(Indicador(
                "INTEL_URLHAUS", "Enlace que reparte malware (URLhaus)",
                f"{hallazgo.detalle}. Fuente: base pública URLhaus de abuse.ch.",
                55, "critica", {"malware": 1.0}
            ))

    # Cálculo del puntaje final
    puntos_totales = sum(i.puntos for i in indicadores)
    tiene_critica = any(i.severidad == "critica" and i.puntos > 0 for i in indicadores)
    bloqueado = any(i.codigo == "LISTA_BLOQUEADA" for i in indicadores)

    if bloqueado:
        puntaje = 100
    elif es_oficial and not tiene_critica:
        puntaje = max(0, min(20, puntos_totales))
    elif tiene_critica:
        puntaje = max(65, min(100, puntos_totales))
    else:
        puntaje = max(0, min(100, puntos_totales))

    if puntaje >= ctx.umbral_phishing:
        veredicto = "phishing"
        nivel = "critico" if puntaje >= ctx.umbral_critico else "alto"
    elif puntaje >= ctx.umbral_sospechoso:
        veredicto = "sospechoso"
        nivel = "medio"
    else:
        veredicto = "legitimo"
        nivel = "bajo"

    # Categoría predominante
    if veredicto == "legitimo":
        categoria = "ninguna"
    elif marca_detectada and not es_oficial:
        categoria = "suplantacion_marca"
    elif any("credenciales" in i.categorias for i in indicadores):
        categoria = "credenciales"
    elif any("malware" in i.categorias for i in indicadores):
        categoria = "malware"
    else:
        categoria = "otro"

    # Redacción del resumen y recomendación según el nivel calibrado
    if veredicto == "phishing":
        if marca_detectada and not es_oficial:
            resumen = f"RIESGO ALTO: Posible suplantación de identidad de {marca_detectada} ({dom_reg or host})."
            recomendacion = f"No ingrese contraseñas, credenciales ni datos bancarios. El sitio oficial de {marca_detectada} es diferente."
        elif any(i.codigo == "URL_LISTA_NEGRA" for i in indicadores):
            resumen = "RIESGO ALTO: Enlace reportado en bases globales de phishing activo."
            recomendacion = "No abra este enlace. Se trata de un sitio fraudulento confirmado."
        elif any(i.codigo in ("URL_HOMOGRAFO_MARCA", "URL_UNICODE_HOMOGRAFO", "URL_MEZCLA_ALFABETOS") for i in indicadores):
            resumen = f"RIESGO ALTO: Ataque homógrafo por suplantación visual de caracteres ({dom_reg or host})."
            recomendacion = "El enlace utiliza caracteres de otros alfabetos para engañar a la vista. No interactúe con él."
        else:
            resumen = f"RIESGO ALTO: Múltiples indicadores críticos de fraude detectados ({visible})."
            recomendacion = "Evite abrir el enlace o descargar archivos provenientes de esta dirección."
    elif veredicto == "sospechoso":
        if marca_detectada and not es_oficial:
            resumen = f"RIESGO MEDIO: Menciona o imita a {marca_detectada} con patrones no estándar."
            recomendacion = f"Verifique la legitimidad por canales oficiales de {marca_detectada} antes de continuar."
        elif any(i.codigo in ("URL_PALABRAS_CLAVE_DOMINIO", "URL_PALABRA_CLAVE_DOMINIO") for i in indicadores):
            resumen = "RIESGO MEDIO: El enlace combina términos de seguridad o credenciales en un dominio no verificado."
            recomendacion = "Proceda con cautela. No introduzca información sensible sin validar la autenticidad del remitente."
        elif origen_qr:
            resumen = "RIESGO MEDIO: Enlace extraído de código QR con características que requieren precaución."
            recomendacion = "Revise el dominio de destino antes de ingresar credenciales."
        else:
            resumen = "RIESGO MEDIO: Patrones sospechosos detectados con evidencia preliminar."
            recomendacion = "Proceda con cautela si no reconoce quién le envió el enlace o el motivo del mensaje."
    else:
        if marca_oficial and es_plataforma_compartida(host) and partes.path.strip("/"):
            resumen = f"Plataforma de {marca_oficial} con contenido publicado por terceros."
            recomendacion = "El dominio es legítimo, pero cualquiera puede publicar formularios o archivos en él. No ingrese contraseñas ni datos bancarios sin confirmar quién lo envió."
        elif marca_oficial:
            resumen = f"Sitio oficial verificado de {marca_oficial}."
            recomendacion = f"El enlace pertenece a los dominios y servidores oficiales legítimos de {marca_oficial}."
        elif es_propio:
            resumen = "Dominio corporativo oficial de su organización."
            recomendacion = "El enlace corresponde a la infraestructura registrada de su propia empresa."
        else:
            resumen = "Sin indicadores detectados (No garantiza seguridad absoluta)."
            recomendacion = "No se encontraron patrones conocidos de fraude ni reportes en listas públicas. Esta comprobación es técnica y no garantiza que el sitio sea completamente seguro. Si el remitente es desconocido o sospechoso, no ingrese credenciales."

    indicadores.sort(key=lambda i: (-i.puntos, i.codigo))

    return ResultadoVerificacion(
        url_original=url_original,
        url_normalizada=url,
        host=host,
        dominio_registrable=dom_reg,
        puntaje=puntaje,
        veredicto=veredicto,
        nivel=nivel,
        categoria=categoria,
        marca=marca_detectada,
        es_propio=es_propio,
        es_oficial=es_oficial,
        indicadores=[i.a_dict() for i in indicadores],
        resumen=resumen,
        recomendacion=recomendacion,
        origen_qr=origen_qr,
        intel_vt=intel_vt,
        qr_disponible=PYZBAR_DISPONIBLE,
    )
