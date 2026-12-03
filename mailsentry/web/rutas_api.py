"""API REST para integrar MailSentry con otros sistemas (pasarelas de correo, SIEM, scripts).

Autenticación: cabecera  Authorization: Bearer <token>  (variable de entorno configurada en [api]).
"""

from __future__ import annotations

import base64
import binascii
import hmac

from flask import Blueprint, abort, jsonify, request

from .. import db, estadisticas, servicio
from ..db import Correo
from ..deteccion.modelos import CATEGORIAS
from .seguridad import cfg, limitador_api

bp = Blueprint("api", __name__, url_prefix="/api/v1")


@bp.before_request
def _autenticar():
    token = cfg().api_token
    if not token:
        abort(404)
    ip = request.remote_addr or "?"
    if limitador_api.bloqueado(ip):
        return jsonify(error="demasiados intentos, espere unos minutos"), 429
    enviado = request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
    if not enviado or not hmac.compare_digest(enviado.encode(), token.encode()):
        limitador_api.fallo(ip)
        abort(401)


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
    if request.is_json:
        datos = request.get_json(silent=True) or {}
        try:
            crudo = base64.b64decode(datos.get("eml_base64", ""), validate=True)
        except (binascii.Error, ValueError):
            return jsonify(error="eml_base64 inválido"), 400
        buzon = datos.get("buzon") or "API"
    else:
        crudo = request.get_data()
        buzon = request.args.get("buzon") or "API"
    if not crudo:
        return jsonify(error="correo vacío"), 400
    p = servicio.procesar(crudo, cfg(), fuente="api", buzon=buzon)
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

    res = inspeccionar_telefono(numero)
    return jsonify(res.a_dict()), 200
