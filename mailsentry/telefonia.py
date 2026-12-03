"""Inspección de números telefónicos, prefijos internacionales y detección de estafas telefónicas (Wangiri).

Permite analizar números desconocidos para identificar el país de origen, operador,
tipo de línea (fijo, móvil, tarifa especial) y evaluar el riesgo de fraude o llamadas de extorsión.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from . import paises

try:
    import phonenumbers
    from phonenumbers import PhoneNumberType, carrier, geocoder
    PHONENUMBERS_DISPONIBLE = True
except (ImportError, Exception):
    PHONENUMBERS_DISPONIBLE = False

# Prefijos telefónicos internacionales de altísima incidencia en estafas Wangiri (llamadas perdidas de cobro)
PREFIJOS_WANGIRI = {
    247: ("Isla Ascensión", "Estafas clásicas de llamada perdida con tarificación por satélite."),
    269: ("Comoras", "Cobro internacional elevado por llamada devuelta."),
    232: ("Sierra Leona", "Frecuente en campañas automatizadas de llamadas fantasma."),
    216: ("Túnez", "Campañas repetitivas de llamada de un solo timbre."),
    222: ("Mauritania", "Campañas de timbrado masivo internacional."),
    225: ("Costa de Marfil", "Estafas de llamada perdida y contactos de extorsión por mensajería."),
    234: ("Nigeria", "Suplantación de soporte técnico, herencias y secuestro de cuentas de WhatsApp."),
    237: ("Camerún", "Estafas de contacto falso para empleo o préstamos fantasma."),
    375: ("Bielorrusia", "Campañas de timbrado rápido para inducir llamada devuelta."),
    678: ("Vanuatu", "Tarificación satelital internacional abusiva."),
    881: ("Sistema Satelital Global", "Red satelital con cobro extremo por minuto al devolver la llamada."),
    882: ("Red Internacional Satelital", "Red satelital no asignada a un país: costo por minuto abusivo."),
}

# Prefijos extranjeros comúnmente usados en estafas de ofertas falsas por WhatsApp en Latinoamérica
PREFIJOS_ESTAFAS_WHATSAPP = {
    1: ("Estados Unidos / Canadá", "Muy usado en ofertas de trabajo falsas ('gana S/ 300 diarios dando likes a videos')."),
    44: ("Reino Unido", "Usado para hacerse pasar por reclutadores internacionales de Amazon, TikTok o Shein."),
    91: ("India", "Call centers de soporte falso y mensajería no solicitada de inversiones."),
    92: ("Pakistán", "Mensajes masivos de captación para estafas piramidales."),
    27: ("Sudáfrica", "Mensajes de empleo falso o paquetes supuestamente retenidos."),
    62: ("Indonesia", "Mensajes automatizados de WhatsApp simulando bancos o comercios."),
}

NOMBRES_TIPO = {
    0: "Línea fija",
    1: "Línea móvil",
    2: "Línea fija o móvil",
    3: "Número gratuito (Toll Free)",
    4: "Tarificación especial / Cobro revertido (Premium)",
    5: "Servicio compartido",
    6: "Voz sobre IP (VoIP / Número virtual)",
    7: "Buscapersonas (Pager)",
    8: "UAN (Número de acceso universal)",
    9: "Voicemail",
    -1: "Desconocido",
}


def bandera_emoji(codigo_iso: str) -> str:
    """Convierte un código ISO de 2 letras en su emoji de bandera."""
    if not codigo_iso or len(codigo_iso) != 2:
        return "🌐"
    return "".join(chr(127397 + ord(c.upper())) for c in codigo_iso)


@dataclass
class ResultadoTelefono:
    numero_original: str
    numero_e164: str
    formato_internacional: str
    formato_nacional: str
    codigo_pais: int
    pais_codigo: str
    pais_nombre: str
    bandera: str
    region: str
    operador: str
    tipo_linea: str
    es_valido: bool
    es_posible: bool
    es_internacional: bool
    es_wangiri: bool
    puntaje: int  # 0 a 100
    veredicto: str  # seguro | sospechoso | peligroso
    nivel: str      # bajo | medio | alto | critico
    resumen: str
    explicacion_prefijo: str
    recomendacion: str
    indicadores: list[dict] = field(default_factory=list)

    def a_dict(self) -> dict:
        return {
            "numero_original": self.numero_original,
            "numero_e164": self.numero_e164,
            "formato_internacional": self.formato_internacional,
            "formato_nacional": self.formato_nacional,
            "codigo_pais": self.codigo_pais,
            "pais_codigo": self.pais_codigo,
            "pais_nombre": self.pais_nombre,
            "bandera": self.bandera,
            "region": self.region,
            "operador": self.operador,
            "tipo_linea": self.tipo_linea,
            "es_valido": self.es_valido,
            "es_posible": self.es_posible,
            "es_internacional": self.es_internacional,
            "es_wangiri": self.es_wangiri,
            "puntaje": self.puntaje,
            "veredicto": self.veredicto,
            "nivel": self.nivel,
            "resumen": self.resumen,
            "explicacion_prefijo": self.explicacion_prefijo,
            "recomendacion": self.recomendacion,
            "indicadores": self.indicadores,
        }


def es_posible_numero_telefono(texto: str) -> bool:
    """Verifica si un texto parece un número telefónico antes de procesarlo."""
    limpio = re.sub(r"[\s\-\(\)\.]+", "", texto.strip())
    if not limpio:
        return False
    if limpio.startswith("+") and limpio[1:].isdigit() and len(limpio[1:]) >= 7:
        return True
    if limpio.isdigit() and len(limpio) >= 7 and len(limpio) <= 15:
        return True
    return False


def inspeccionar_telefono(
    numero_texto: str,
    pais_predeterminado: str = "PE",
) -> ResultadoTelefono:
    """Inspecciona un número telefónico, identifica su país y evalúa patrones de fraude."""
    texto_limpio = str(numero_texto or "").strip()
    indicadores: list[dict] = []
    
    if not PHONENUMBERS_DISPONIBLE:
        # Fallback si no está instalada la librería
        return ResultadoTelefono(
            numero_original=texto_limpio,
            numero_e164=texto_limpio,
            formato_internacional=texto_limpio,
            formato_nacional=texto_limpio,
            codigo_pais=51,
            pais_codigo="PE",
            pais_nombre="Perú",
            bandera="🇵🇪",
            region="",
            operador="",
            tipo_linea="No disponible (librería phonenumbers requerida)",
            es_valido=True,
            es_posible=True,
            es_internacional=False,
            es_wangiri=False,
            puntaje=0,
            veredicto="seguro",
            nivel="bajo",
            resumen="Inspección básica: instale phonenumbers para análisis completo.",
            explicacion_prefijo="",
            recomendacion="Consulte con precaución.",
            indicadores=[],
        )

    try:
        # Si no tiene '+', asumir el país local (por defecto Perú 'PE')
        objeto_num = phonenumbers.parse(texto_limpio, pais_predeterminado)
    except phonenumbers.NumberParseException as error:
        return ResultadoTelefono(
            numero_original=texto_limpio,
            numero_e164="",
            formato_internacional="",
            formato_nacional="",
            codigo_pais=0,
            pais_codigo="",
            pais_nombre="Número no válido",
            bandera="⚠️",
            region="",
            operador="",
            tipo_linea="Inválido",
            es_valido=False,
            es_posible=False,
            es_internacional=False,
            es_wangiri=False,
            puntaje=50,
            veredicto="sospechoso",
            nivel="medio",
            resumen="El formato del número no corresponde a ningún estándar telefónico válido.",
            explicacion_prefijo="Asegúrese de incluir el código internacional o el número completo.",
            recomendacion="No conteste ni devuelva llamadas a números con formatos deformados.",
            indicadores=[{"codigo": "NUM_INVALIDO", "titulo": "Número no reconocible",
                          "detalle": str(error), "puntos": 30, "severidad": "media"}],
        )

    es_valido = phonenumbers.is_valid_number(objeto_num)
    es_posible = phonenumbers.is_possible_number(objeto_num)
    codigo_pais = objeto_num.country_code
    pais_codigo = phonenumbers.region_code_for_number(objeto_num) or ""
    
    # Nombre del país en español
    nombre_p = paises.nombre(pais_codigo) if pais_codigo else ""
    if not nombre_p or nombre_p == pais_codigo or (pais_codigo and pais_codigo not in paises.PAISES):
        desc = geocoder.description_for_number(objeto_num, "es")
        nombre_p = desc or (f"+{codigo_pais}" if codigo_pais else "Desconocido")
    pais_nombre = nombre_p
        
    bandera = bandera_emoji(pais_codigo)
    region = geocoder.description_for_number(objeto_num, "es") or ""
    operador = carrier.name_for_number(objeto_num, "es") or ""
    
    tipo_num = phonenumbers.number_type(objeto_num)
    tipo_linea = NOMBRES_TIPO.get(int(tipo_num), "Desconocido")
    
    formato_e164 = phonenumbers.format_number(objeto_num, phonenumbers.PhoneNumberFormat.E164)
    formato_internacional = phonenumbers.format_number(objeto_num, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
    formato_nacional = phonenumbers.format_number(objeto_num, phonenumbers.PhoneNumberFormat.NATIONAL)
    
    es_internacional = (pais_codigo != pais_predeterminado)
    puntos = 0
    es_wangiri = False

    # 1. Validación técnica
    if not es_valido:
        puntos += 35
        indicadores.append({
            "codigo": "TEL_NUMERO_INVALIDO",
            "titulo": "Número no asignado o inválido",
            "detalle": "El número tiene una longitud o estructura que no corresponde a los rangos activos de su país.",
            "puntos": 35,
            "severidad": "alta",
        })

    # 2. Detección de Estafas Wangiri (Llamadas fantasma con tarificación satelital o abusiva)
    if codigo_pais in PREFIJOS_WANGIRI:
        pais_w, desc_w = PREFIJOS_WANGIRI[codigo_pais]
        puntos += 60
        es_wangiri = True
        indicadores.append({
            "codigo": "TEL_WANGIRI_ALTO_RIESGO",
            "titulo": f"Prefijo de alto riesgo de estafa (+{codigo_pais} {pais_w})",
            "detalle": desc_w,
            "puntos": 60,
            "severidad": "critica",
        })

    # 3. Detección de Tarificación especial (Premium Rate)
    if tipo_num == PhoneNumberType.PREMIUM_RATE:
        puntos += 60
        indicadores.append({
            "codigo": "TEL_TARIFA_PREMIUM",
            "titulo": "Número de cobro revertido / Tarificación especial",
            "detalle": "Devolver una llamada a este número genera un cobro por minuto sumamente costoso en su recibo telefónico.",
            "puntos": 60,
            "severidad": "critica",
        })

    # 4. Números virtuales / VoIP
    if tipo_num == PhoneNumberType.VOIP:
        puntos += 20
        indicadores.append({
            "codigo": "TEL_VOIP_VIRTUAL",
            "titulo": "Línea Voz sobre IP (VoIP / Número virtual)",
            "detalle": "Es un número virtual por internet, frecuentemente usado por centros de llamadas no regulados o identidades anónimas.",
            "puntos": 20,
            "severidad": "media",
        })

    # 5. Prefijos internacionales comunes en estafas por WhatsApp
    if es_internacional and codigo_pais in PREFIJOS_ESTAFAS_WHATSAPP:
        pais_a, aviso_a = PREFIJOS_ESTAFAS_WHATSAPP[codigo_pais]
        puntos += 25
        indicadores.append({
            "codigo": "TEL_PREFIJO_EXTRANJERO_SOSPECHOSO",
            "titulo": f"Llamada o mensaje desde +{codigo_pais} ({pais_a})",
            "detalle": aviso_a,
            "puntos": 25,
            "severidad": "media",
        })

    # 6. Llamada internacional desconocida
    if es_internacional and not indicadores:
        puntos += 15
        indicadores.append({
            "codigo": "TEL_INTERNACIONAL",
            "titulo": f"Llamada internacional desde {pais_nombre}",
            "detalle": f"Proviene del extranjero (+{codigo_pais}). Si no espera llamadas de {pais_nombre}, proceda con cautela.",
            "puntos": 15,
            "severidad": "baja",
        })

    # Veredicto y nivel
    puntaje = max(0, min(100, puntos))
    if puntaje >= 65:
        veredicto = "peligroso"
        nivel = "critico" if puntaje >= 80 else "alto"
    elif puntaje >= 30:
        veredicto = "sospechoso"
        nivel = "medio"
    else:
        veredicto = "seguro"
        nivel = "bajo"

    # Explicación del prefijo en lenguaje humano
    if codigo_pais == 1:
        explicacion_prefijo = (
            "El prefijo +1 corresponde a Estados Unidos o Canadá. Ningún banco ni institución pública "
            "peruana llamará desde un número con prefijo +1. Si dicen ser del BCP, BBVA, Interbank o la Policía, "
            "es una suplantación de identidad."
        )
    elif codigo_pais == 51:
        explicacion_prefijo = (
            f"El prefijo +51 corresponde a Perú. Es una línea nacional ({tipo_linea.lower()}"
            f"{f', operador {operador}' if operador else ''}{f', región {region}' if region else ''})."
        )
    elif es_wangiri:
        explicacion_prefijo = (
            f"El prefijo +{codigo_pais} ({pais_nombre}) es utilizado frecuentemente para la estafa del Wangiri: "
            "te llaman una sola vez y cuelgan para que devuelvas la llamada por curiosidad, momento en que te cobran "
            "una tarifa internacional exorbitante."
        )
    elif es_internacional:
        explicacion_prefijo = (
            f"El código +{codigo_pais} pertenece a {pais_nombre}. Salvo que tengas familiares, clientes o negocios "
            f"en {pais_nombre}, no hay motivo para que una empresa local se comunique desde este país."
        )
    else:
        explicacion_prefijo = f"Código telefónico +{codigo_pais} ({pais_nombre})."

    # Recomendación
    if veredicto == "peligroso":
        resumen = f"ALERTA: Número clasificado como de alto riesgo ({pais_nombre})."
        recomendacion = "No conteste, no devuelva llamadas y no comparta ningún código de verificación ni dinero."
    elif veredicto == "sospechoso":
        resumen = f"ATENCIÓN: Línea internacional o inusual ({pais_nombre})."
        recomendacion = "Si le escriben por WhatsApp ofreciendo empleo, premios o préstamos, bloquee el número."
    else:
        resumen = f"Formato válido ({pais_nombre} · {tipo_linea})."
        recomendacion = "El número presenta una estructura legal y coherente en su país."

    return ResultadoTelefono(
        numero_original=texto_limpio,
        numero_e164=formato_e164,
        formato_internacional=formato_internacional,
        formato_nacional=formato_nacional,
        codigo_pais=codigo_pais,
        pais_codigo=pais_codigo,
        pais_nombre=pais_nombre,
        bandera=bandera,
        region=region,
        operador=operador,
        tipo_linea=tipo_linea,
        es_valido=es_valido,
        es_posible=es_posible,
        es_internacional=es_internacional,
        es_wangiri=es_wangiri,
        puntaje=puntaje,
        veredicto=veredicto,
        nivel=nivel,
        resumen=resumen,
        explicacion_prefijo=explicacion_prefijo,
        recomendacion=recomendacion,
        indicadores=indicadores,
    )
