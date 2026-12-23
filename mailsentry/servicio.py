"""Servicio central: analiza un correo, lo guarda y dispara alertas.

Lo usan todas las entradas (buzones IMAP/Graph, carga manual, CLI y API),
así que el comportamiento es idéntico venga de donde venga el correo.
"""

from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.exc import InterfaceError, OperationalError
from sqlalchemy.orm import Session

from . import alertas, db, geoip, ia_worker, origen
from .config import Config
from .db import Correo, Empleado, ReglaLista
from .deteccion import Contexto, Persona, analizar
from .deteccion.dominios import dominio_registrable
from .deteccion.inteligencia import VirusTotal, cargar_feeds
from .deteccion.memoria import buscar_campana_similar
from .deteccion.ml import modelo_cacheado, texto_para_modelo
from .deteccion.modelos import Indicador, Resultado
from .deteccion import semantica
from .parser import CorreoParseado, parsear
from .util import ahora, recortar

log = logging.getLogger(__name__)
_virustotal: dict[str, VirusTotal] = {}


@dataclass
class Procesado:
    correo: Correo
    nuevo: bool
    resultado: Resultado | None = None


def cliente_virustotal(config: Config) -> VirusTotal | None:
    """Cliente compartido (la cuota y la caché se cuentan para toda la instalación)."""
    clave = config.virustotal_key
    if not clave:
        return None
    if clave not in _virustotal:
        _virustotal.clear()  # si cambió la clave, la anterior ya no se usa
        _virustotal[clave] = VirusTotal(clave)
    return _virustotal[clave]


def antivirus_de(config: Config):
    """Defender (si está en el equipo) + MalwareBazaar (si la empresa conectó su Auth-Key de abuse.ch)."""
    from .antivirus import Antivirus, cliente_abuse

    av = Antivirus(defender=config.defender, abuse=cliente_abuse(config.abuse_key))
    return av if av.defender or av.abuse is not None else None


def construir_contexto(s: Session, config: Config) -> Contexto:
    propios = set(config.dominios_propios)
    permitidos, bloqueados = set(), set()
    for regla in s.scalars(select(ReglaLista)):
        {"propio": propios, "permitido": permitidos, "bloqueado": bloqueados}.get(regla.tipo, set()).add(regla.valor)

    vips, empleados = [], []
    for e in s.scalars(select(Empleado).where(Empleado.nombre != "")):
        (vips if e.es_vip else empleados).append(Persona(e.nombre, e.email, e.cargo))

    conocidos = {
        dominio_registrable(d)
        for d in s.scalars(select(Correo.remitente_dominio).where(Correo.veredicto == "legitimo").distinct())
        if d
    }
    return Contexto(
        dominios_propios=propios,
        vips=vips,
        empleados=empleados,
        permitidos=permitidos,
        bloqueados=bloqueados,
        dominios_conocidos=conocidos,
        feeds=cargar_feeds(),
        modelo=modelo_cacheado(config.ruta_modelo) if config.peso_ml > 0 else None,
        intel=cliente_virustotal(config),
        antivirus=antivirus_de(config),
        umbral_sospechoso=config.umbral_sospechoso,
        umbral_phishing=config.umbral_phishing,
        umbral_critico=config.umbral_critico,
        peso_ml=config.peso_ml,
    )


def _aplicar_resultado(correo: Correo, parseado: CorreoParseado, resultado: Resultado) -> None:
    correo.puntaje = resultado.puntaje
    correo.puntaje_heuristico = resultado.puntaje_heuristico
    correo.prob_ml = resultado.prob_ml
    correo.veredicto = resultado.veredicto
    correo.nivel_riesgo = resultado.nivel
    correo.categoria = resultado.categoria
    correo.marca_suplantada = resultado.marca
    correo.indicadores = [i.a_dict() for i in resultado.indicadores]
    correo.analizado_en = ahora()
    correo.texto = texto_para_modelo(parseado)


def _aplicar_origen(correo: Correo, parseado: CorreoParseado, config: Config) -> None:
    """IP y país del servidor que entregó el correo (ver origen.py: qué se puede y qué no se puede saber)."""
    datos = origen.determinar(parseado, permitir_documentacion=config.geoip_demo)
    base = geoip.cargar(config.ruta_geoip)
    correo.ip_origen = datos.ip
    correo.metodo_origen = datos.metodo or None
    correo.servidor_origen = datos.servidor or None
    correo.proveedor_origen = datos.proveedor
    correo.pais_origen = base.pais(datos.ip) if base and datos.ip else None


def _fecha_confiable(fecha):
    """La cabecera Date la escribe el remitente: si dice venir del futuro, se usa la hora de llegada."""
    actual = ahora()
    if fecha is None or fecha > actual + timedelta(minutes=10):
        return actual
    return fecha


def _registrar_empleados(s: Session, parseado: CorreoParseado, ctx: Contexto, resultado: Resultado,
                         aprender_nombres: bool) -> None:
    """Da de alta al personal automáticamente.

    - Los destinatarios internos (para estadísticas por persona y área).
    - El nombre de quien escribe desde un correo interno auténtico: así MailSentry aprende quién es
      quién y puede detectar cuando alguien externo usa ese nombre, sin configuración manual. Solo con
      correos recibidos en un buzón: uno subido a mano o por la API lo puede haber escrito cualquiera.
    """
    for direccion in {*parseado.destinatarios, *parseado.cc}:
        if ctx.es_propio(direccion.rsplit("@", 1)[-1]) and not s.scalar(
            select(Empleado.id).where(Empleado.email == direccion)
        ):
            s.add(Empleado(email=direccion))
            s.flush()

    nombre = parseado.remitente_nombre.strip()
    if (aprender_nombres and parseado.autenticado and nombre and "@" not in nombre and ctx.es_propio(parseado.remitente_dominio)
            and resultado.veredicto == "legitimo"):
        empleado = s.scalar(select(Empleado).where(Empleado.email == parseado.remitente_email))
        if empleado is None:
            s.add(Empleado(email=parseado.remitente_email, nombre=nombre[:200]))
        elif not empleado.nombre:
            empleado.nombre = nombre[:200]
        s.flush()


def procesar(
    crudo: bytes,
    config: Config,
    *,
    fuente: str = "carga",
    buzon: str | None = None,
    reportado_por: str | None = None,
    ctx: Contexto | None = None,
    alertar: bool = True,
    recibido_en=None,
) -> Procesado:
    """Analiza y guarda un correo. Si ya existía (misma huella), devuelve el registro previo."""
    huella = hashlib.sha256(crudo).hexdigest()
    with db.sesion() as s:
        existente = s.scalar(select(Correo).where(Correo.huella == huella))
        if existente:
            return Procesado(existente, False)

        parseado = parsear(crudo)
        ctx = ctx or construir_contexto(s, config)
        resultado = analizar(parseado, ctx)
        destinatarios = parseado.destinatarios + parseado.cc
        internos = [d for d in destinatarios if ctx.es_propio(d.rsplit("@", 1)[-1])]

        correo = Correo(
            huella=huella,
            message_id=parseado.message_id or None,
            fuente=fuente,
            buzon=buzon,
            reportado_por=reportado_por,
            recibido_en=recibido_en or _fecha_confiable(parseado.fecha),
            remitente_nombre=recortar(parseado.remitente_nombre, 300),
            remitente_email=parseado.remitente_email[:320],
            remitente_dominio=parseado.remitente_dominio[:255],
            responder_a=parseado.responder_a[:320],
            destinatarios=", ".join(destinatarios)[:5000],
            destinatario_principal=(internos or destinatarios or [""])[0][:320],
            asunto=parseado.asunto,
            resumen=recortar(parseado.cuerpo, 4000),
            urls=[{"url": e.url[:2000], "texto": e.texto[:200], "origen": e.origen} for e in parseado.enlaces[:100]],
            adjuntos=[{"nombre": a.nombre, "tipo": a.tipo_mime, "tamano": a.tamano, "sha256": a.sha256}
                      for a in parseado.adjuntos],
            autenticacion=parseado.autenticacion,
            original=db.comprimir(crudo) if config.guardar_original else None,
            estado="nuevo",
        )
        _aplicar_resultado(correo, parseado, resultado)
        _aplicar_origen(correo, parseado, config)

        _aplicar_memoria(s, correo, resultado, config)

        s.add(correo)
        _registrar_empleados(s, parseado, ctx, resultado,
                             aprender_nombres=fuente in ("imap", "graph", "demo") and not reportado_por)
        s.commit()

    log.info("Analizado: %s | %s | %s", correo.remitente_email, recortar(correo.asunto, 60), resultado.resumen())
    if alertar and resultado.es_amenaza:
        alertas.notificar(correo, config)
    if config.peso_ml > 0:
        ia_worker.encolar_enriquecimiento(correo.id, correo.puntaje)
    return Procesado(correo, True, resultado)


def _aplicar_memoria(s: Session, correo: Correo, resultado: Resultado, config: Config) -> None:
    """Capa 2: guarda el embedding y suma la señal de campaña similar a un phishing confirmado."""
    if config.peso_ml <= 0:
        return
    vec = semantica.codificar(correo.texto)
    if vec is None:
        return
    correo.vector_embedding = semantica.vector_a_bytes(vec)
    similar = buscar_campana_similar(s, vec, huella_actual=correo.huella)
    if not similar:
        return
    sim_pct = round(similar["similitud"] * 100)
    resultado.indicadores.append(Indicador(
        "IA_CAMPANA_SIMILAR",
        f"Similitud semántica con ataque previo ({sim_pct}%)",
        f"Coincide {sim_pct}% en redacción e intención con el correo confirmado "
        f"#{similar['correo_id']} ({similar['asunto'][:80]}).",
        15,
        "alta",
        {"bec": 0.5, "suplantacion_marca": 0.5},
        marca=similar["marca"],
    ))
    resultado.indicadores.sort(key=lambda i: (-i.puntos, i.codigo))
    puntaje = min(100, correo.puntaje + 15)
    correo.puntaje = resultado.puntaje = puntaje
    if puntaje >= config.umbral_phishing:
        correo.veredicto = resultado.veredicto = "phishing"
        correo.nivel_riesgo = resultado.nivel = "critico" if puntaje >= config.umbral_critico else "alto"
    elif puntaje >= config.umbral_sospechoso:
        if correo.veredicto == "legitimo":
            correo.veredicto = resultado.veredicto = "sospechoso"
        if correo.nivel_riesgo == "bajo":
            correo.nivel_riesgo = resultado.nivel = "medio"
    if correo.veredicto != "legitimo" and correo.categoria == "ninguna":
        correo.categoria = resultado.categoria = "suplantacion_marca" if similar["marca"] else "otro"
        correo.marca_suplantada = resultado.marca = similar["marca"]
    correo.indicadores = [i.a_dict() for i in resultado.indicadores]


def procesar_aislado(crudo: bytes, config: Config, **opciones) -> Procesado:
    """Como procesar(), pero un correo que no se puede analizar no detiene a los demás.

    Se guarda como «sospechoso» para que una persona lo vea: suele estar malformado a propósito. Si lo que falla
    es la base de datos, el error sí se propaga: el correo no es el problema y se reintentará.
    """
    try:
        return procesar(crudo, config, **opciones)
    except (OperationalError, InterfaceError):
        raise
    except Exception as error:
        log.exception("Correo que no se pudo analizar: se marca para revisión manual")
        return _guardar_ilegible(crudo, config, error, fuente=opciones.get("fuente", "carga"),
                                 buzon=opciones.get("buzon"), reportado_por=opciones.get("reportado_por"))


def _guardar_ilegible(crudo: bytes, config: Config, error: Exception, *, fuente: str, buzon: str | None,
                      reportado_por: str | None) -> Procesado:
    huella = hashlib.sha256(crudo).hexdigest()
    aviso = Indicador("CORREO_ILEGIBLE", "No se pudo analizar este correo",
                      "Está malformado y ninguna capa pudo revisarlo completo, algo que se hace a propósito para "
                      f"esquivar filtros. No abra sus enlaces ni adjuntos ({type(error).__name__}).",
                      max(50, config.umbral_sospechoso), "alta", {"otro": 1.0})
    with db.sesion() as s:
        existente = s.scalar(select(Correo).where(Correo.huella == huella))
        if existente:
            return Procesado(existente, False)
        correo = Correo(
            huella=huella, fuente=fuente, buzon=buzon, recibido_en=ahora(),
            reportado_por=(reportado_por or "").encode("utf-8", "replace").decode("utf-8")[:320] or None,
            remitente_nombre="", remitente_email="", remitente_dominio="", responder_a="", destinatarios="",
            destinatario_principal="", asunto="(correo ilegible)", resumen="", texto="", urls=[], adjuntos=[],
            autenticacion={}, indicadores=[aviso.a_dict()], puntaje=aviso.puntos, puntaje_heuristico=aviso.puntos,
            veredicto="sospechoso", nivel_riesgo="medio", categoria="otro", analizado_en=ahora(),
            original=db.comprimir(crudo) if config.guardar_original else None, estado="nuevo",
        )
        s.add(correo)
        s.commit()
    return Procesado(correo, True)


def procesar_desde_buzon(crudo: bytes, config: Config, *, buzon, ctx: Contexto | None, fuente: str) -> list[Procesado]:
    """En buzones de 'reportes' se analiza el correo reenviado como adjunto, no el reenvío."""
    if buzon.tipo == "reportes":
        try:
            externo = parsear(crudo)
        except Exception:
            externo = None  # se guarda abajo como ilegible
        if externo and externo.mensajes_adjuntos:
            return [
                procesar_aislado(interno, config, fuente=fuente, buzon=buzon.nombre, ctx=ctx,
                         reportado_por=externo.remitente_email)
                for interno in externo.mensajes_adjuntos
            ]
    return [procesar_aislado(crudo, config, fuente=fuente, buzon=buzon.nombre, ctx=ctx)]


def reanalizar(s: Session, correo: Correo, config: Config, ctx: Contexto | None = None) -> Resultado | None:
    """Vuelve a analizar un correo guardado (útil tras actualizar listas, directivos o el modelo de IA)."""
    crudo = correo.original_bytes()
    if not crudo:
        return None
    parseado = parsear(crudo)
    resultado = analizar(parseado, ctx or construir_contexto(s, config))
    _aplicar_resultado(correo, parseado, resultado)
    _aplicar_origen(correo, parseado, config)
    _aplicar_memoria(s, correo, resultado, config)
    return resultado


def reanalizar_todo(config: Config) -> int:
    with db.sesion() as s:
        ctx = construir_contexto(s, config)
        total = 0
        for correo in s.scalars(select(Correo).where(Correo.original.is_not(None))):
            try:
                total += bool(reanalizar(s, correo, config, ctx))
            except (OperationalError, InterfaceError):
                raise
            except Exception:  # un correo malformado no impide reanalizar el resto
                log.exception("No se pudo reanalizar el correo #%s", correo.id)
        s.commit()
    return total


def datos_entrenamiento(s: Session, implicitos: bool = True) -> tuple[list[str], list[int]]:
    """Datos para la IA.

    - Correos con etiqueta confirmada por un analista (la 'verdad').
    - Opcionalmente, correos claramente legítimos (puntaje <= 10) que nadie reportó en más de
      7 días, como ejemplos negativos implícitos (hasta 3 por cada phishing confirmado).
    """
    filas = s.execute(select(Correo.texto, Correo.etiqueta).where(Correo.etiqueta.is_not(None))).all()
    textos = [t for t, _ in filas]
    etiquetas = [1 if e == "phishing" else 0 for _, e in filas]
    if implicitos:
        positivos = sum(etiquetas)
        cupo = max(0, positivos * 3 - (len(etiquetas) - positivos))
        if cupo:
            limite = ahora() - timedelta(days=7)
            extra = s.scalars(
                select(Correo.texto)
                .where(Correo.etiqueta.is_(None), Correo.veredicto == "legitimo", Correo.puntaje <= 10,
                       Correo.recibido_en < limite)
                .order_by(Correo.recibido_en.desc())
                .limit(cupo)
            ).all()
            textos += list(extra)
            etiquetas += [0] * len(extra)
    return textos, etiquetas


def conteo_etiquetas(s: Session) -> dict[str, int]:
    filas = s.execute(select(Correo.etiqueta, func.count()).where(Correo.etiqueta.is_not(None)).group_by(Correo.etiqueta))
    return {etiqueta: total for etiqueta, total in filas}
