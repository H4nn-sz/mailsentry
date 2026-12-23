"""API REST para integrar MailSentry con otros sistemas y con la app MailSentry Mobile.

Autenticación: cabecera  Authorization: Bearer <token>. Vale el token de integración (variable de entorno
configurada en [api]) o el token de un celular vinculado desde el panel (sección Celulares).
"""

from __future__ import annotations

import base64
import binascii
import hmac
from datetime import timedelta

from flask import Blueprint, abort, g, jsonify, request
from sqlalchemy import select

from .. import __version__, db, estadisticas, movil, servicio
from ..db import Correo, Usuario
from ..deteccion.modelos import CATEGORIAS
from ..util import ahora
from .seguridad import (ROLES, cfg, limitador_api, limitador_archivos, limitador_asistente, limitador_consultas,
                        limitador_reportes)

bp = Blueprint("api", __name__, url_prefix="/api/v1")


@bp.before_request
def _autenticar():
    ip = request.remote_addr or "?"
    enviado = request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
    g.api_dispositivo = None
    g.api_usuario = g.api_cuenta = "api"
    g.api_rol = "admin"  # el token de integración lo define quien administra el servidor
    if enviado.startswith(movil.PREFIJO_TOKEN):
        with db.sesion() as s:
            dispositivo = movil.buscar(s, enviado)
            usuario = s.get(Usuario, dispositivo.usuario_id) if dispositivo else None
            if dispositivo and usuario and usuario.activo:
                g.api_dispositivo = {"id": dispositivo.id, "nombre": dispositivo.nombre}
                g.api_usuario = f"{usuario.usuario} (celular {dispositivo.nombre})"[:80]
                g.api_cuenta, g.api_rol = f"usuario:{usuario.id}", usuario.rol
                return None  # antes del límite de abajo: los fallos de otro equipo de la red no lo afectan
    if limitador_api.bloqueado(ip):
        return jsonify(error="demasiados intentos, espere unos minutos"), 429
    token = cfg().api_token
    if enviado and token and hmac.compare_digest(enviado.encode(), token.encode()):
        return None
    limitador_api.fallo(ip)
    abort(401)


def _consulta_limitada(limitador=limitador_consultas):
    """Respuesta 429 si un celular consulta demasiado (protege el servidor y la cuota de VirusTotal)."""
    if g.api_dispositivo and not limitador.consumir(g.api_cuenta):
        return jsonify(error="Hizo muchas consultas seguidas. Espere unos minutos."), 429
    return None


def _registrar(accion: str, detalle: str) -> None:
    with db.sesion() as s:
        db.registrar_evento(s, g.api_usuario, accion, detalle)
        s.commit()


@bp.errorhandler(401)
def _no_autorizado(_e):
    return jsonify(error="no autorizado"), 401


@bp.errorhandler(404)
def _no_existe(_e):
    return jsonify(error="no encontrado"), 404


def _correo_json(c: Correo) -> dict:
    return {
        "id": c.id,
        "recibido_en": c.recibido_en.isoformat() + "Z",
        "remitente": c.remitente_email,
        "destinatario": c.destinatario_principal,
        "asunto": c.asunto,
        "veredicto": c.veredicto_efectivo,
        "puntaje": c.puntaje,
        "nivel_riesgo": c.nivel_riesgo,
        "categoria": c.categoria,
        "categoria_txt": CATEGORIAS.get(c.categoria, c.categoria),
        "marca_suplantada": c.marca_suplantada,
        "estado": c.estado,
        "indicadores": [{k: i[k] for k in ("codigo", "titulo", "detalle", "puntos", "severidad")}
                        for i in c.indicadores if i.get("puntos")],
    }


@bp.post("/analizar")
def analizar():
    """Recibe un correo crudo (cuerpo message/rfc822) o JSON {"eml_base64": "...", "buzon": "..."}."""
    if ROLES.get(g.api_rol, -1) < ROLES["analista"]:  # el mismo permiso que pide el panel
        return jsonify(error="Su usuario no tiene permiso para analizar correos."), 403
    if limite := _consulta_limitada():
        return limite
    if request.is_json:
        datos = request.get_json(silent=True)
        datos = datos if isinstance(datos, dict) else {}
        try:
            crudo = base64.b64decode(datos.get("eml_base64", ""), validate=True)
        except (binascii.Error, ValueError, TypeError):
            return jsonify(error="eml_base64 inválido"), 400
        buzon = str(datos.get("buzon") or "API")[:120]
    else:
        crudo = request.get_data()
        buzon = (request.args.get("buzon") or "API")[:120]
    if not crudo:
        return jsonify(error="correo vacío"), 400
    p = servicio.procesar_aislado(crudo, cfg(), fuente="api", buzon=buzon)
    return jsonify(nuevo=p.nuevo, correo=_correo_json(p.correo)), 201 if p.nuevo else 200


@bp.get("/correos/<int:correo_id>")
def correo(correo_id: int):
    with db.sesion() as s:
        c = s.get(Correo, correo_id) or abort(404)
        return jsonify(_correo_json(c))


@bp.get("/estadisticas")
def estadisticas_api():
    periodo = request.args.get("periodo", "30d")
    with db.sesion() as s:
        return jsonify(estadisticas.calcular(s, cfg(), periodo, request.args.get("buzon") or None))


@bp.post("/verificar")
def verificar():
    """Verifica si una URL o código QR es seguro o malicioso."""
    if limite := _consulta_limitada():
        return limite
    url = ""
    es_qr = False
    datos_crudos = None

    if request.is_json:
        payload = request.get_json(silent=True)
        payload = payload if isinstance(payload, dict) else {}
        url = str(payload.get("url") or "").strip()
        if not url and payload.get("qr_base64"):
            try:
                datos_crudos = base64.b64decode(payload["qr_base64"], validate=True)
                if len(datos_crudos) > 5 * 1024 * 1024:
                    return jsonify(error="La imagen QR supera el límite de 5 MB"), 413
                es_qr = True
            except Exception:
                return jsonify(error="qr_base64 inválido"), 400
    else:
        url = request.form.get("url") or request.args.get("url") or ""
        if "archivo" in request.files:
            datos_crudos = request.files["archivo"].read(5 * 1024 * 1024 + 1)
            if len(datos_crudos) > 5 * 1024 * 1024:
                return jsonify(error="La imagen QR supera el límite de 5 MB"), 413
            es_qr = True

    if not url and not datos_crudos:
        return jsonify(error="Debe proporcionar 'url' o archivo/qr_base64"), 400

    from ..verificador import verificar_enlace

    with db.sesion() as s:
        ctx = servicio.construir_contexto(s, cfg())

    res = verificar_enlace(datos_crudos if es_qr else url, ctx=ctx, es_qr=es_qr)
    return jsonify(res.a_dict()), 200


@bp.post("/verificar-telefono")
def verificar_telefono():
    """Inspecciona un número telefónico para identificar país, operador y riesgos (Wangiri)."""
    if limite := _consulta_limitada():
        return limite
    numero = ""
    if request.is_json:
        payload = request.get_json(silent=True)
        payload = payload if isinstance(payload, dict) else {}
        numero = str(payload.get("numero") or payload.get("telefono") or "").strip()
    else:
        numero = (request.form.get("numero") or request.form.get("telefono") or request.args.get("numero") or "").strip()

    if not numero:
        return jsonify(error="Debe proporcionar 'numero' o 'telefono'"), 400

    from ..telefonia import inspeccionar_telefono

    datos = inspeccionar_telefono(numero).a_dict()
    with db.sesion() as s:
        propio = movil.buscar_numero(s, numero)
        datos["empresa"] = movil.numero_a_dict(propio) if propio else None
    if propio and propio.tipo == "confiable":
        datos.update(veredicto="seguro", nivel="bajo", puntaje=0,
                     resumen=f"Número registrado por su empresa: {propio.nombre}.",
                     recomendacion="Es un número conocido de su empresa.")
    elif propio and propio.tipo == "estafa":
        datos.update(veredicto="peligroso", nivel="critico", puntaje=max(int(datos.get("puntaje") or 0), 90),
                     resumen=f"Reportado como estafa por su empresa ({propio.reportes} reporte(s)): {propio.nombre}.",
                     recomendacion="No conteste ni devuelva la llamada, y no entregue datos ni códigos.")
    return jsonify(datos), 200


@bp.get("/telefonos")
def telefonos():
    """Directorio telefónico de la empresa: la app lo guarda para identificar llamadas aunque no haya conexión."""
    with db.sesion() as s:
        return jsonify(numeros=[movil.numero_a_dict(n) for n in movil.directorio(s)])


@bp.post("/telefonos/reportar")
def reportar_telefono():
    if limite := _consulta_limitada(limitador_reportes):
        return limite
    payload = request.get_json(silent=True)
    payload = payload if isinstance(payload, dict) else {}
    with db.sesion() as s:
        n = movil.reportar_numero(s, str(payload.get("numero") or ""), str(payload.get("motivo") or ""), g.api_usuario,
                                  reportante=g.api_cuenta)
        if n is None:
            return jsonify(error="Número de teléfono no válido"), 400
        datos = movil.numero_a_dict(n)
        s.commit()
    _registrar("telefono_reportado", datos["numero"])
    return jsonify(datos), 200


# ------------------------------------------------------------------ app MailSentry Mobile

@bp.get("/yo")
def yo():
    """Datos para la pantalla de inicio de la app: empresa, celular y motores disponibles."""
    from .. import antivirus as av, llm

    c = cfg()
    return jsonify(
        empresa=c.empresa_nombre,
        version=__version__,
        usuario=g.api_usuario,
        dispositivo=g.api_dispositivo,
        motores={
            "defender": c.defender and av.ruta_defender() is not None,
            "malwarebazaar": bool(c.abuse_key),
            "virustotal": bool(c.virustotal_key),
            "ia_local": llm.modelo_para("rapido") is not None,
        },
        buzones=len([b for b in c.buzones if b.activo]),
    )


@bp.get("/amenazas")
def amenazas():
    """Correos sospechosos y de phishing más recientes (lo que se muestra en la app)."""
    try:
        dias = max(1, min(365, int(request.args.get("dias", 30))))
        limite = max(1, min(100, int(request.args.get("limite", 40))))
    except ValueError:
        return jsonify(error="parámetros no válidos"), 400
    with db.sesion() as s:
        correos = s.scalars(
            select(Correo).where(Correo.recibido_en >= ahora() - timedelta(days=dias),
                                 Correo.veredicto != "legitimo")
            .order_by(Correo.recibido_en.desc()).limit(limite)
        ).all()
        return jsonify(correos=[{
            "id": c.id, "recibido_en": c.recibido_en.isoformat() + "Z", "remitente": c.remitente_email,
            "asunto": c.asunto[:200], "veredicto": c.veredicto_efectivo, "puntaje": c.puntaje,
            "nivel_riesgo": c.nivel_riesgo, "categoria_txt": CATEGORIAS.get(c.categoria, c.categoria),
            "marca_suplantada": c.marca_suplantada,
        } for c in correos])


@bp.post("/antivirus")
def antivirus():
    """Revisa un archivo enviado desde el celular (campo multipart «archivo»). No se guarda."""
    from .. import antivirus as av

    archivo = request.files.get("archivo")
    if not archivo or not archivo.filename:
        return jsonify(error="Envíe el archivo en el campo «archivo»."), 400
    if not limitador_archivos.consumir(f"av-api:{g.api_usuario}"):
        return jsonify(error="Revisó muchos archivos seguidos. Espere unos minutos."), 429
    datos = archivo.read(av.TAMANO_MAXIMO + 1)
    if len(datos) > av.TAMANO_MAXIMO:
        return jsonify(error="El archivo supera los 32 MB."), 413
    if not datos:
        return jsonify(error="El archivo está vacío."), 400
    with db.sesion() as s:
        ctx = servicio.construir_contexto(s, cfg())
    informe = av.analizar_archivo(archivo.filename, datos, ctx)
    _registrar("antivirus_archivo", f"{informe.veredicto} · {informe.sha256[:16]} · {informe.nombre[:80]}")
    return jsonify(informe.a_dict())


@bp.post("/asistente")
def asistente():
    """Pregunta al asistente: {"pregunta": "...", "correo_id": 12?, "ia": true?, "modo": "rapido"}."""
    from .. import asistente as asis, llm
    from .rutas_panel import _estadisticas_para_asistente

    datos = request.get_json(silent=True)
    datos = datos if isinstance(datos, dict) else {}
    pregunta = str(datos.get("pregunta") or "").strip()[:1000]
    if not pregunta:
        return jsonify(error="Escriba su pregunta."), 400
    if not limitador_asistente.consumir(f"api:{g.api_usuario}"):
        return jsonify(error="Hizo muchas preguntas seguidas. Espere unos minutos."), 429
    historial = [h for h in (datos.get("historial") or []) if isinstance(h, dict)][-asis.MAX_HISTORIAL:]
    with db.sesion() as s:
        hechos = None
        if datos.get("correo_id") not in (None, ""):
            try:
                c = s.get(Correo, int(datos["correo_id"]))
            except (TypeError, ValueError):
                c = None
            if c is None:
                return jsonify(error="El correo no existe."), 404
            hechos = asis.hechos_de_correo(c)
        extra = None if hechos else _estadisticas_para_asistente(s)
    modo = "profundo" if datos.get("modo") == "profundo" else "rapido"
    try:
        respuesta = asis.responder(pregunta, hechos, historial=historial, usar_ia=bool(datos.get("ia", True)),
                                   extra=extra, modo=modo)
    except llm.Ocupado:
        return jsonify(error="Ya hay un análisis profundo en curso. Use el modo rápido."), 503
    _registrar("consulta_asistente", pregunta[:150])
    return jsonify({**respuesta.a_dict(), "modo": modo})
