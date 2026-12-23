"""Vistas del panel: tablero, correos, análisis manual, personal, listas, buzones, IA, reporte y usuarios."""

from __future__ import annotations

import csv
import io
import re
import threading
from datetime import timedelta

from flask import (Blueprint, Response, abort, current_app, flash, g, jsonify, redirect, render_template, request,
                   session, url_for)
from sqlalchemy import and_, delete, func, or_, select
from werkzeug.security import generate_password_hash

from .. import db, estadisticas, servicio
from ..config import describir_url_bd
from ..db import Correo, Empleado, Evento, ReglaLista, Usuario, registrar_evento
from ..deteccion import ml
from ..deteccion.datos import CORREO_GRATUITO
from ..deteccion.modelos import CATEGORIAS, ESTADOS, NIVELES
from ..ingesta import imap, vigilante
from ..util import a_local, ahora, desarmar_texto, zona
from .rutas_auth import validar_password
from .seguridad import (ROLES, cfg, direccion_publica, limitador_archivos, limitador_asistente, limitador_buzones,
                        limitador_consultas, requiere_rol, tiene_rol)

bp = Blueprint("panel", __name__)
POR_PAGINA = 50


def _usuario() -> str:
    return g.usuario.usuario if g.get("usuario") else "sistema"


def cfg_es_propio(dominio: str) -> bool:
    return any(dominio == d or dominio.endswith("." + d) for d in cfg().dominios_propios)


# ------------------------------------------------------------------ tablero

@bp.get("/")
@requiere_rol("lector")
def inicio():
    periodo = request.args.get("periodo", "30d")
    if periodo not in estadisticas.PERIODOS:
        periodo = "30d"
    buzon = request.args.get("buzon") or None
    with db.sesion() as s:
        datos = estadisticas.calcular(s, cfg(), periodo, buzon)
        buzones = sorted(b for b in s.scalars(select(Correo.buzon).distinct()) if b)
        hay_correos = bool(s.scalar(select(func.count(Correo.id))))
        sin_directivos = not s.scalar(select(func.count(Empleado.id)).where(Empleado.es_vip.is_(True)))
        pendiente_configurar = not db.leer_ajustes(s).get("configurado") and not cfg().geoip_demo
    # La animación de entrada se muestra una vez por inicio de sesión (o con ?intro=1 para verla de nuevo)
    mostrar_intro = not session.get("intro_vista") or request.args.get("intro") == "1"
    session["intro_vista"] = True
    return render_template("panel.html", datos=datos, periodos=estadisticas.PERIODOS, buzones=buzones,
                           buzon=buzon, hay_correos=hay_correos, sin_directivos=sin_directivos,
                           mostrar_intro=mostrar_intro, pendiente_configurar=pendiente_configurar)


# ------------------------------------------------------------------ asistente de bienvenida

CIUDADES = {  # ubicación de la empresa: destino de los arcos del globo
    "Lima": (-12.046, -77.043), "Arequipa": (-16.409, -71.537), "Trujillo": (-8.112, -79.029),
    "Chiclayo": (-6.771, -79.841), "Piura": (-5.194, -80.632), "Cusco": (-13.532, -71.967),
    "Iquitos": (-3.749, -73.253), "Huancayo": (-12.065, -75.204), "Tacna": (-18.006, -70.246),
    "Ica": (-14.068, -75.729), "Puno": (-15.840, -70.022), "Chimbote": (-9.075, -78.594),
    "Bogotá": (4.711, -74.072), "Quito": (-0.180, -78.467), "Santiago": (-33.449, -70.669),
    "Ciudad de México": (19.433, -99.133), "Buenos Aires": (-34.604, -58.382), "Madrid": (40.417, -3.704),
}


@bp.route("/bienvenida", methods=["GET", "POST"])
@requiere_rol("admin")
def bienvenida():
    paso = request.args.get("paso", 1, type=int)
    with db.sesion() as s:
        ajustes = db.leer_ajustes(s)
        if request.method == "POST":
            if paso == 1:
                nombre = request.form.get("empresa", "").strip()[:150]
                dominios = {d.strip().lower().removeprefix("@") for d in request.form.get("dominios", "").replace(",", "\n").splitlines()}
                dominios = {d for d in dominios if "." in d and " " not in d}
                # Un dominio gratuito (gmail.com, outlook.com...) como "propio" haría que todo Gmail pareciera interno
                gratuitos = sorted(d for d in dominios if d in CORREO_GRATUITO)
                dominios -= set(gratuitos)
                if not nombre:
                    flash("Ingrese el nombre de la empresa (o su nombre, si es una cuenta personal).", "error")
                    return redirect(url_for("panel.bienvenida", paso=1))
                if gratuitos:
                    flash(f"No se registró {', '.join(gratuitos)}: es un correo gratuito y lo usan millones de personas. "
                          "Solo registre dominios propios de su empresa. Si usa un Gmail personal, deje el campo vacío.",
                          "alerta")
                db.guardar_ajuste(s, "empresa_nombre", nombre)
                ciudad = request.form.get("ciudad", "Lima")
                db.guardar_ajuste(s, "ciudad", ciudad)
                db.guardar_ajuste(s, "ubicacion", list(CIUDADES.get(ciudad, CIUDADES["Lima"])))
                s.execute(delete(ReglaLista).where(ReglaLista.tipo == "propio"))
                for d in sorted(dominios):
                    s.add(ReglaLista(tipo="propio", valor=d, nota="Asistente de bienvenida", creado_por=_usuario()))
                registrar_evento(s, _usuario(), "asistente_empresa", f"{nombre}: {', '.join(sorted(dominios))}")
                s.commit()
                return redirect(url_for("panel.bienvenida", paso=2))
            if paso == 2:
                nombres, correos, cargos = (request.form.getlist(k) for k in ("nombre", "email", "cargo"))
                agregados = 0
                for nombre, email, cargo in zip(nombres, correos, cargos):
                    nombre, email = nombre.strip(), email.strip().lower()
                    if not nombre or "@" not in email:
                        continue
                    e = s.scalar(select(Empleado).where(Empleado.email == email)) or Empleado(email=email)
                    e.nombre, e.cargo, e.es_vip = nombre[:200], cargo.strip()[:120], True
                    e.departamento = e.departamento if e.departamento not in ("", "Sin asignar") else "Gerencia"
                    s.add(e)
                    agregados += 1
                registrar_evento(s, _usuario(), "asistente_directivos", f"{agregados} directivo(s)")
                s.commit()
                return redirect(url_for("panel.bienvenida", paso=3))
            if paso == 3:
                db.guardar_ajuste(s, "configurado", True)
                s.commit()
                flash("¡Listo! MailSentry ya protege a su empresa. Analice un correo o conecte sus buzones.", "ok")
                return redirect(url_for("panel.inicio"))
        dominios = [r.valor for r in s.scalars(select(ReglaLista).where(ReglaLista.tipo == "propio"))]
        directivos = s.scalars(select(Empleado).where(Empleado.es_vip.is_(True))).all()
    return render_template("bienvenida.html", paso=max(1, min(3, paso)), ajustes=ajustes, ciudades=CIUDADES,
                           dominios=dominios or cfg().dominios_propios, directivos=directivos,
                           buzones=cfg().buzones)


# ------------------------------------------------------------------ correos

def _filtros_correos(args) -> tuple[list, dict]:
    condiciones = []
    valores = {k: (args.get(k) or "").strip() for k in
               ("q", "veredicto", "categoria", "estado", "nivel", "periodo", "destinatario", "dominio",
                "departamento", "marca", "buzon", "pais", "proveedor")}
    sin_etiqueta = Correo.etiqueta.is_(None)
    veredicto = valores["veredicto"]
    if veredicto == "phishing":
        condiciones.append(or_(Correo.etiqueta == "phishing", and_(sin_etiqueta, Correo.veredicto == "phishing")))
    elif veredicto == "sospechoso":
        condiciones.append(and_(sin_etiqueta, Correo.veredicto == "sospechoso"))
    elif veredicto == "legitimo":
        condiciones.append(or_(Correo.etiqueta == "legitimo", and_(sin_etiqueta, Correo.veredicto == "legitimo")))
    elif veredicto == "amenazas":
        condiciones.append(or_(Correo.etiqueta == "phishing",
                               and_(sin_etiqueta, Correo.veredicto.in_(("phishing", "sospechoso")))))
    for campo, columna in (("categoria", Correo.categoria), ("estado", Correo.estado),
                           ("nivel", Correo.nivel_riesgo), ("destinatario", Correo.destinatario_principal),
                           ("dominio", Correo.remitente_dominio), ("marca", Correo.marca_suplantada),
                           ("buzon", Correo.buzon), ("proveedor", Correo.proveedor_origen)):
        if valores[campo]:
            condiciones.append(columna == valores[campo])
    if valores["pais"]:  # el globo solo cuenta envíos directos (sin proveedor intermedio)
        condiciones += [Correo.pais_origen == valores["pais"].upper(), Correo.proveedor_origen.is_(None)]
    if valores["departamento"]:
        emails = select(Empleado.email).where(Empleado.departamento == valores["departamento"])
        condiciones.append(Correo.destinatario_principal.in_(emails))
    if valores["periodo"] in estadisticas.PERIODOS:
        desde, _ = estadisticas.rango(valores["periodo"])
        if desde:
            condiciones.append(Correo.recibido_en > desde)
    if valores["q"]:
        patron = f"%{valores['q']}%"
        condiciones.append(or_(Correo.asunto.ilike(patron), Correo.remitente_email.ilike(patron),
                               Correo.remitente_nombre.ilike(patron), Correo.destinatario_principal.ilike(patron)))
    return condiciones, valores


@bp.get("/correos")
@requiere_rol("lector")
def correos():
    condiciones, filtros = _filtros_correos(request.args)
    pagina = max(1, request.args.get("pagina", 1, type=int))
    with db.sesion() as s:
        total = s.scalar(select(func.count(Correo.id)).where(*condiciones))
        filas = s.scalars(
            select(Correo).where(*condiciones).order_by(Correo.recibido_en.desc())
            .offset((pagina - 1) * POR_PAGINA).limit(POR_PAGINA)
        ).all()
        departamentos = sorted(set(s.scalars(select(Empleado.departamento).distinct())))
        buzones = sorted(b for b in s.scalars(select(Correo.buzon).distinct()) if b)
    paginas = max(1, -(-total // POR_PAGINA))
    consulta = {k: v for k, v in filtros.items() if v}
    return render_template("correos.html", correos=filas, total=total, pagina=pagina, paginas=paginas,
                           filtros=filtros, consulta=consulta, departamentos=departamentos, buzones=buzones,
                           periodos=estadisticas.PERIODOS)


def _celda_segura(valor):
    """Evita la inyección de fórmulas: Excel ejecuta celdas que empiezan con = + - @ (asuntos de atacantes)."""
    if isinstance(valor, str) and valor[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + valor
    return valor


@bp.get("/correos/exportar.csv")
@requiere_rol("lector")
def exportar_csv():
    condiciones, _ = _filtros_correos(request.args)
    tz = zona(cfg().zona_horaria)
    salida = io.StringIO()
    escritor = csv.writer(salida, delimiter=";")
    escritor.writerow(["id", "recibido", "buzon", "remitente", "email_remitente", "dominio", "destinatario", "asunto",
                       "veredicto", "riesgo", "puntaje", "categoria", "marca_suplantada", "estado", "etiqueta"])
    with db.sesion() as s:
        for c in s.scalars(select(Correo).where(*condiciones).order_by(Correo.recibido_en.desc())):
            escritor.writerow([_celda_segura(v) for v in [
                c.id, a_local(c.recibido_en, tz).strftime("%Y-%m-%d %H:%M"), c.buzon or "", c.remitente_nombre,
                c.remitente_email, c.remitente_dominio, c.destinatario_principal, c.asunto, c.veredicto_efectivo,
                NIVELES.get(c.nivel_riesgo, ""), c.puntaje, CATEGORIAS.get(c.categoria, ""), c.marca_suplantada or "",
                ESTADOS.get(c.estado, c.estado), c.etiqueta or "",
            ]])
    nombre = f"mailsentry-correos-{ahora():%Y%m%d}.csv"
    return Response("﻿" + salida.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename={nombre}"})


@bp.get("/correos/<int:correo_id>")
@requiere_rol("lector")
def correo(correo_id: int):
    with db.sesion() as s:
        c = s.get(Correo, correo_id) or abort(404)
        empleado = s.scalar(select(Empleado).where(Empleado.email == c.destinatario_principal))
        mismo_dominio = s.scalar(select(func.count(Correo.id)).where(Correo.remitente_dominio == c.remitente_dominio,
                                                                      Correo.id != c.id))
        reglas = s.scalars(select(ReglaLista).where(
            ReglaLista.valor.in_((c.remitente_email, c.remitente_dominio)))).all()
        tiene_original = s.scalar(select(Correo.original.is_not(None)).where(Correo.id == c.id))
    from .. import llm

    return render_template("correo.html", c=c, empleado=empleado, ia=llm.estado(), mismo_dominio=mismo_dominio, reglas=reglas,
                           cuerpo=desarmar_texto(c.resumen), tiene_original=tiene_original,
                           dominio_compartido=c.remitente_dominio in CORREO_GRATUITO or cfg_es_propio(c.remitente_dominio),
                           umbrales=(cfg().umbral_sospechoso, cfg().umbral_phishing, cfg().umbral_critico))


@bp.post("/correos/<int:correo_id>/revisar")
@requiere_rol("analista")
def revisar(correo_id: int):
    accion = request.form.get("accion", "")
    with db.sesion() as s:
        c = s.get(Correo, correo_id) or abort(404)
        if accion == "confirmar":
            c.etiqueta, c.estado = "phishing", "confirmado"
            from ..deteccion.memoria import indexar_correo

            indexar_correo(c)
        elif accion == "falso_positivo":
            c.etiqueta, c.estado = "legitimo", "falso_positivo"
        elif accion == "en_revision":
            c.estado = "en_revision"
        elif accion == "resuelto":
            c.estado = "resuelto"
            if c.etiqueta is None and c.veredicto == "legitimo":
                c.etiqueta = "legitimo"
        elif accion == "reabrir":
            c.etiqueta, c.estado = None, "nuevo"
        elif accion != "notas":
            abort(400)
        if "notas" in request.form:
            c.notas = request.form.get("notas", "")[:5000]
        c.revisado_por, c.revisado_en = _usuario(), ahora()
        registrar_evento(s, _usuario(), f"correo_{accion}", f"#{c.id} {c.asunto[:120]}")
        s.commit()
    flash("Cambios guardados.", "ok")
    return redirect(url_for("panel.correo", correo_id=correo_id))


@bp.post("/correos/<int:correo_id>/lista")
@requiere_rol("analista")
def agregar_a_lista(correo_id: int):
    tipo = request.form.get("tipo")
    alcance = request.form.get("alcance", "email")
    if tipo not in ("permitido", "bloqueado"):
        abort(400)
    with db.sesion() as s:
        c = s.get(Correo, correo_id) or abort(404)
        valor = c.remitente_email if alcance == "email" else c.remitente_dominio
        if not valor:
            abort(400)
        if alcance != "email" and (valor in CORREO_GRATUITO or cfg_es_propio(valor)):
            flash(f"No se puede incluir el dominio completo {valor} (afectaría a todos sus usuarios). "
                  "Use la dirección concreta.", "error")
            return redirect(url_for("panel.correo", correo_id=correo_id))
        s.execute(delete(ReglaLista).where(ReglaLista.valor == valor,
                                           ReglaLista.tipo.in_(("permitido", "bloqueado"))))
        s.add(ReglaLista(tipo=tipo, valor=valor, nota=f"Desde el correo #{c.id}", creado_por=_usuario()))
        registrar_evento(s, _usuario(), f"lista_{tipo}", valor)
        s.commit()
    flash(f"{valor} agregado a la lista de {'confianza' if tipo == 'permitido' else 'bloqueo'}. "
          "Se aplicará a los próximos correos (o use «Reanalizar»).", "ok")
    return redirect(url_for("panel.correo", correo_id=correo_id))


@bp.post("/correos/<int:correo_id>/reanalizar")
@requiere_rol("analista")
def reanalizar(correo_id: int):
    with db.sesion() as s:
        c = s.get(Correo, correo_id) or abort(404)
        resultado = servicio.reanalizar(s, c, cfg())
        if resultado is None:
            flash("Este correo no tiene el original guardado; no se puede reanalizar.", "error")
        else:
            registrar_evento(s, _usuario(), "correo_reanalizado", f"#{c.id}")
            s.commit()
            flash(f"Reanalizado: {resultado.resumen()}", "ok")
    return redirect(url_for("panel.correo", correo_id=correo_id))


@bp.get("/correos/<int:correo_id>/original.eml")
@requiere_rol("admin")
def original(correo_id: int):
    with db.sesion() as s:
        c = s.get(Correo, correo_id) or abort(404)
        datos = c.original_bytes() or abort(404)
        registrar_evento(s, _usuario(), "original_descargado", f"#{c.id}")
        s.commit()
    return Response(datos, mimetype="application/octet-stream",
                    headers={"Content-Disposition": f"attachment; filename=evidencia-correo-{correo_id}.eml"})


# ------------------------------------------------------------------ análisis manual

@bp.route("/analizar", methods=["GET", "POST"])
@requiere_rol("analista")
def analizar():
    resultados = []
    if request.method == "POST":
        crudos = [(a.filename or "correo.eml", a.read()) for a in request.files.getlist("archivos") if a.filename]
        texto = request.form.get("fuente", "").strip()
        if texto:
            crudos.append(("código fuente pegado", texto.replace("\r\n", "\n").encode("utf-8")))
        if not crudos:
            flash("Suba al menos un archivo .eml o pegue el código fuente del correo.", "error")
        for nombre, crudo in crudos:
            if not crudo:
                continue
            p = servicio.procesar_aislado(crudo, cfg(), fuente="carga", buzon="Carga manual", alertar=False)
            resultados.append({"archivo": nombre, "correo": p.correo, "nuevo": p.nuevo})
        if resultados:
            with db.sesion() as s:
                registrar_evento(s, _usuario(), "analisis_manual", f"{len(resultados)} correo(s)")
                s.commit()
        if len(resultados) == 1:
            return redirect(url_for("panel.correo", correo_id=resultados[0]["correo"].id))
    return render_template("analizar.html", resultados=resultados)


# ------------------------------------------------------------------ verificador de enlaces, QR y teléfonos

@bp.route("/verificar-link", methods=["GET", "POST"])
@requiere_rol("lector")
def verificar_link():
    resultado = None
    resultado_tel = None
    texto_ingresado = ""

    from ..telefonia import es_posible_numero_telefono, inspeccionar_telefono
    from ..verificador import extraer_urls_de_texto, verificar_enlace

    if (param_get := request.args.get("url") or request.args.get("text")) or request.method == "POST":
        if not limitador_consultas.consumir(f"usuario:{g.usuario.id}"):
            flash("Hizo muchas consultas seguidas. Espere unos minutos.", "error")
            return render_template("verificar_link.html", resultado=None, resultado_tel=None,
                                   texto_ingresado=param_get or request.form.get("url", "")), 429

    # Petición GET con parámetros (ej. desde el Web Share Target de un celular o enlace directo)
    param_texto = (request.args.get("url") or request.args.get("text") or "").strip()
    if request.method == "GET" and param_texto:
        # Si el cliente HTTP envió un '+' sin codificar en query string (ej. "?text=+234..."),
        # WSGI lo decodifica como espacio. Recuperamos el prefijo '+' si estaba en la URL cruda.
        raw_qs = request.query_string.decode("utf-8", errors="ignore")
        if ("url=+" in raw_qs or "text=+" in raw_qs) and not param_texto.startswith("+"):
            param_texto = "+" + param_texto.lstrip()
        texto_ingresado = param_texto
        with db.sesion() as s:
            ctx = servicio.construir_contexto(s, cfg())
        if es_posible_numero_telefono(param_texto) and not param_texto.lower().startswith(("http://", "https://")) and "." not in param_texto:
            resultado_tel = inspeccionar_telefono(param_texto)
        else:
            urls = extraer_urls_de_texto(param_texto)
            resultado = verificar_enlace(urls[0] if urls else param_texto, ctx=ctx)

    elif request.method == "POST":
        archivo_qr = request.files.get("archivo_qr")
        texto = request.form.get("url", "").strip()
        tipo_forzado = request.form.get("tipo", "auto")
        texto_ingresado = texto

        with db.sesion() as s:
            ctx = servicio.construir_contexto(s, cfg())

        if archivo_qr and archivo_qr.filename:
            datos_img = archivo_qr.read(current_app.config["MAX_QR_CONTENT_LENGTH"] + 1)
            if len(datos_img) > current_app.config["MAX_QR_CONTENT_LENGTH"]:
                flash("La imagen QR supera el límite de 5 MB.", "error")
                return render_template("verificar_link.html", resultado=None, resultado_tel=None, texto_ingresado=texto_ingresado)
            resultado = verificar_enlace(datos_img, ctx=ctx, es_qr=True)
            with db.sesion() as s:
                registrar_evento(s, _usuario(), "verificar_qr", archivo_qr.filename[:120])
                s.commit()
        elif texto:
            es_tel = tipo_forzado == "telefono" or (
                tipo_forzado == "auto"
                and es_posible_numero_telefono(texto)
                and not texto.lower().startswith(("http://", "https://"))
                and ("/" not in texto)
            )
            if es_tel:
                resultado_tel = inspeccionar_telefono(texto)
                with db.sesion() as s:
                    registrar_evento(s, _usuario(), "verificar_telefono", texto[:60])
                    s.commit()
            else:
                urls = extraer_urls_de_texto(texto)
                url_a_verificar = urls[0] if urls else texto
                resultado = verificar_enlace(url_a_verificar, ctx=ctx)
                with db.sesion() as s:
                    registrar_evento(s, _usuario(), "verificar_link", url_a_verificar[:120])
                    s.commit()
        else:
            flash("Ingrese una dirección web, un número telefónico o seleccione una imagen con código QR.", "error")

    return render_template(
        "verificar_link.html",
        resultado=resultado,
        resultado_tel=resultado_tel,
        texto_ingresado=texto_ingresado,
    )


# ------------------------------------------------------------------ antivirus de archivos

@bp.route("/antivirus", methods=["GET", "POST"])
@requiere_rol("lector")
def antivirus():
    """Revisa un archivo (de WhatsApp, una USB, una descarga) con Defender, MalwareBazaar, VirusTotal y el
    análisis propio. El archivo solo vive en memoria y en una copia temporal que se borra al terminar."""
    from .. import antivirus as av

    informe = None
    if request.method == "POST":
        archivo = request.files.get("archivo")
        if not archivo or not archivo.filename:
            flash("Elija el archivo que quiere revisar.", "error")
        elif not limitador_archivos.consumir(f"av:{_usuario()}"):
            flash("Revisó muchos archivos seguidos. Espere unos minutos y vuelva a intentarlo.", "error")
        else:
            datos = archivo.read(av.TAMANO_MAXIMO + 1)
            if len(datos) > av.TAMANO_MAXIMO:
                flash("El archivo supera los 32 MB que se pueden revisar aquí.", "error")
            elif not datos:
                flash("El archivo está vacío.", "error")
            else:
                with db.sesion() as s:
                    ctx = servicio.construir_contexto(s, cfg())
                informe = av.analizar_archivo(archivo.filename, datos, ctx)
                with db.sesion() as s:
                    registrar_evento(s, _usuario(), "antivirus_archivo",
                                     f"{informe.veredicto} · {informe.sha256[:16]} · {informe.nombre[:80]}")
                    s.commit()
    return render_template("antivirus.html", informe=informe, defender=av.estado_defender(),
                           tiene_defender=av.ruta_defender() is not None,
                           vt=cfg().virustotal_key != "", abuse=cfg().abuse_key != "")


# ------------------------------------------------------------------ celulares (app MailSentry Mobile)

def _datos_celulares() -> dict:
    from .. import movil
    from ..db import Dispositivo, Usuario

    with db.sesion() as s:
        consulta = select(Dispositivo, Usuario.usuario).join(Usuario, Usuario.id == Dispositivo.usuario_id)
        if not tiene_rol("admin"):
            consulta = consulta.where(Dispositivo.usuario_id == g.usuario.id)
        filas = s.execute(consulta.where(Dispositivo.activo.is_(True)).order_by(Dispositivo.creado_en.desc())).all()
        dispositivos = [{"id": d.id, "nombre": d.nombre, "usuario": u, "creado_en": d.creado_en,
                         "ultimo_uso": d.ultimo_uso} for d, u in filas]
        numeros = [{"id": n.id, **movil.numero_a_dict(n), "creado_por": n.creado_por, "actualizado_en": n.actualizado_en}
                   for n in movil.directorio(s)]
    return {"dispositivos": dispositivos, "servidor": movil.url_sugerida(request.host_url, cfg().puerto),
            "solo_este_equipo": movil.es_local(cfg().host), "numeros": numeros,
            "reportes_para_bloquear": movil.REPORTES_PARA_BLOQUEAR}


@bp.get("/celulares")
@requiere_rol("lector")
def celulares():
    return render_template("celulares.html", vinculo=None, **_datos_celulares())


@bp.post("/celulares/vincular")
@requiere_rol("lector")
def vincular_celular():
    """Crea el token del celular y lo muestra una sola vez dentro de un QR."""
    from .. import movil

    servidor = request.form.get("servidor", "").strip().rstrip("/")[:200]
    if not re.fullmatch(r"https?://[A-Za-z0-9.\-]+(:\d{1,5})?", servidor):
        flash("Escriba la dirección del servidor como http://192.168.1.20:8050 o https://seguridad.miempresa.pe", "error")
        return redirect(url_for("panel.celulares"))
    with db.sesion() as s:
        dispositivo, token = movil.crear(s, g.usuario.id, request.form.get("nombre", ""))
        registrar_evento(s, _usuario(), "celular_vinculado", dispositivo.nombre)
        s.commit()
        nombre = dispositivo.nombre
    enlace = movil.enlace_vinculacion(servidor, token)
    return render_template("celulares.html", vinculo={"nombre": nombre, "qr": movil.qr_svg(enlace),
                                                      "servidor": servidor, "token": token},
                           **_datos_celulares())


@bp.post("/celulares/<int:dispositivo_id>/revocar")
@requiere_rol("lector")
def revocar_celular(dispositivo_id: int):
    from ..db import Dispositivo

    with db.sesion() as s:
        d = s.get(Dispositivo, dispositivo_id)
        if d is None or (d.usuario_id != g.usuario.id and not tiene_rol("admin")):
            abort(404)
        d.activo = False
        registrar_evento(s, _usuario(), "celular_revocado", d.nombre)
        s.commit()
    flash("Celular desvinculado: ya no puede consultar MailSentry.", "ok")
    return redirect(url_for("panel.celulares"))


@bp.post("/celulares/numeros")
@requiere_rol("analista")
def guardar_numero_empresa():
    """Directorio telefónico de la empresa: números confiables (con nombre) o de estafa, para todos los celulares."""
    from .. import movil

    with db.sesion() as s:
        n = movil.guardar_numero(s, request.form.get("numero", ""), request.form.get("tipo", ""),
                                 request.form.get("nombre", ""), _usuario())
        if n is None:
            flash("Escriba un número válido, por ejemplo +51 987 654 321 o 01 311 9898.", "error")
            return redirect(url_for("panel.celulares") + "#directorio")
        registrar_evento(s, _usuario(), "numero_empresa", f"{n.tipo} {n.numero_e164}")
        s.commit()
        flash(f"Guardado: {n.numero_e164}. Los celulares lo reciben la próxima vez que abran la app.", "ok")
    return redirect(url_for("panel.celulares") + "#directorio")


@bp.post("/celulares/numeros/<int:numero_id>/quitar")
@requiere_rol("analista")
def quitar_numero_empresa(numero_id: int):
    from .. import movil
    from ..db import NumeroEmpresa

    with db.sesion() as s:
        n = s.get(NumeroEmpresa, numero_id)
        if n is None:
            abort(404)
        registrar_evento(s, _usuario(), "numero_empresa_quitado", n.numero_e164)
        movil.olvidar_reportes(s, n.numero_e164)
        s.delete(n)
        s.commit()
    flash("Número quitado del directorio.", "ok")
    return redirect(url_for("panel.celulares") + "#directorio")


# ------------------------------------------------------------------ asistente de consultas (IA)

@bp.get("/asistente")
@requiere_rol("lector")
def asistente():
    from .. import llm

    ia = llm.estado(refrescar=True)
    return render_template("asistente.html", ia=ia, ia_instalacion=_estado_instalacion_ia(ia))


def _estado_instalacion_ia(ia: dict) -> dict:
    from .. import llm

    progreso = llm.progreso_instalacion()
    return {**progreso, "modelo": progreso.get("modelo") or llm.MODELO_RECOMENDADO,
            "ollama": ia["disponible"] or llm.ollama_en_marcha()}


@bp.post("/ia/instalar")
@requiere_rol("admin")
def instalar_ia():
    from .. import llm

    if not llm.ollama_en_marcha():
        flash("Primero instale Ollama y ábralo; luego vuelva a pulsar «Instalar IA».", "error")
    elif llm.instalar_modelo():
        with db.sesion() as s:
            registrar_evento(s, _usuario(), "ia_instalada", llm.MODELO_RECOMENDADO)
            s.commit()
        flash("Descargando la IA (unos 2.5 GB). Puede seguir usando MailSentry mientras tanto.", "ok")
    return redirect(request.referrer if _destino_seguro_interno(request.referrer) else url_for("panel.asistente"))


@bp.get("/ia/progreso")
@requiere_rol("lector")
def progreso_ia():
    from .. import llm

    return jsonify(llm.progreso_instalacion())


def _destino_seguro_interno(url: str | None) -> bool:
    from urllib.parse import urlparse

    if not url:
        return False
    destino = urlparse(url)
    return destino.netloc in ("", request.host) and destino.path.startswith("/")


def _estadisticas_para_asistente(s) -> dict:
    desde = ahora() - timedelta(days=90)
    amenazas = s.execute(
        select(Correo.categoria, func.count()).where(Correo.recibido_en >= desde, Correo.veredicto != "legitimo")
        .group_by(Correo.categoria)
    ).all()
    marcas = s.execute(
        select(Correo.marca_suplantada, func.count()).where(Correo.recibido_en >= desde,
                                                            Correo.marca_suplantada.is_not(None))
        .group_by(Correo.marca_suplantada).order_by(func.count().desc()).limit(3)
    ).all()
    return {
        "periodo": "últimos 90 días",
        "correos_analizados": s.scalar(select(func.count(Correo.id)).where(Correo.recibido_en >= desde)) or 0,
        "amenazas_por_tipo": {CATEGORIAS.get(c, c): n for c, n in amenazas},
        "marcas_mas_imitadas": {m: n for m, n in marcas},
    }


@bp.post("/asistente/preguntar")
@requiere_rol("lector")
def asistente_preguntar():
    """Responde una consulta. motor=reglas es inmediato; motor=ia usa el modelo local (puede tardar)."""
    from .. import asistente as asis

    datos = request.get_json(silent=True)
    datos = datos if isinstance(datos, dict) else {}
    pregunta = str(datos.get("pregunta") or "").strip()
    if not pregunta:
        return jsonify(error="Escriba su pregunta."), 400
    if datos.get("motor") != "ia" and not limitador_asistente.consumir(str(g.usuario.id)):
        return jsonify(error="Hizo muchas preguntas seguidas. Espere unos minutos."), 429
    historial = [h for h in (datos.get("historial") or []) if isinstance(h, dict)][-asis.MAX_HISTORIAL:]
    correo_id = datos.get("correo_id")
    with db.sesion() as s:
        hechos = None
        if correo_id not in (None, ""):
            try:
                c = s.get(Correo, int(correo_id))
            except (TypeError, ValueError):
                c = None
            if c is None:
                return jsonify(error="El correo no existe."), 404
            hechos = asis.hechos_de_correo(c)
        extra = None if hechos else _estadisticas_para_asistente(s)
        if datos.get("motor") != "ia":
            registrar_evento(s, _usuario(), "consulta_asistente",
                             (f"Correo #{correo_id}: " if hechos else "") + pregunta[:150])
            s.commit()
    from .. import llm

    modo = "profundo" if datos.get("modo") == "profundo" else "rapido"
    try:
        respuesta = asis.responder(pregunta, hechos, historial=historial, usar_ia=datos.get("motor") == "ia",
                                   extra=extra, modo=modo)
    except llm.Ocupado:
        return jsonify(error="Ya hay un análisis profundo en curso. Espere a que termine o use el modo rápido."), 503
    if datos.get("motor") == "ia" and respuesta.fuente != "ia" and not respuesta.avisos:
        if llm.modelo_para(modo) is None:
            return jsonify(sin_ia=True, modo=modo)  # no hay IA local: la página deja de pedirla
        # Hay IA pero no respondió dentro del límite: vale la respuesta del análisis ya mostrada
        return jsonify(a_tiempo=False, modo=modo,
                       aviso=f"La IA local no alcanzó a responder en {llm.limite_segundos():.0f} segundos; "
                             "la respuesta de arriba es la del análisis de MailSentry.")
    return jsonify({**respuesta.a_dict(), "modo": modo})


# ------------------------------------------------------------------ personal

@bp.get("/personal")
@requiere_rol("lector")
def personal():
    desde = ahora() - timedelta(days=90)
    with db.sesion() as s:
        empleados = s.scalars(select(Empleado).order_by(Empleado.departamento, Empleado.nombre)).all()
        conteos = dict(s.execute(
            select(Correo.destinatario_principal, func.count(Correo.id))
            .where(Correo.recibido_en > desde,
                   or_(Correo.etiqueta == "phishing",
                       and_(Correo.etiqueta.is_(None), Correo.veredicto.in_(("phishing", "sospechoso")))))
            .group_by(Correo.destinatario_principal)
        ).all())
    departamentos = sorted({e.departamento for e in empleados})
    return render_template("personal.html", empleados=empleados, conteos=conteos, departamentos=departamentos)


@bp.post("/personal")
@requiere_rol("analista")
def guardar_empleado():
    email = request.form.get("email", "").strip().lower()
    if "@" not in email:
        flash("Ingrese un correo válido.", "error")
        return redirect(url_for("panel.personal"))
    with db.sesion() as s:
        e = s.get(Empleado, request.form.get("id", type=int)) if request.form.get("id") else None
        if e is None:
            e = s.scalar(select(Empleado).where(Empleado.email == email)) or Empleado(email=email)
            s.add(e)
        e.email = email
        e.nombre = request.form.get("nombre", "").strip()[:200]
        e.departamento = request.form.get("departamento", "").strip()[:120] or "Sin asignar"
        e.cargo = request.form.get("cargo", "").strip()[:120]
        e.es_vip = request.form.get("es_vip") == "1"
        registrar_evento(s, _usuario(), "personal_guardado", email)
        s.commit()
    flash(f"Datos de {email} guardados.", "ok")
    return redirect(url_for("panel.personal"))


@bp.get("/personal/plantilla.csv")
@requiere_rol("lector")
def plantilla_personal():
    from ..importar import PLANTILLA

    return Response("﻿" + PLANTILLA, mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=plantilla-personal-mailsentry.csv"})


@bp.post("/personal/importar")
@requiere_rol("analista")
def importar_personal():
    from ..importar import leer

    volver = url_for("panel.bienvenida", paso=2) if request.form.get("volver") == "bienvenida" else url_for("panel.personal")
    archivo = request.files.get("archivo")
    if archivo and archivo.filename:
        resultado = leer(archivo.filename, archivo.read())
    else:
        resultado = leer(texto=request.form.get("texto", ""))
    if not resultado.personas:
        flash("No se encontró ninguna persona con correo válido. Use la plantilla: nombre, correo, cargo, área, directivo.",
              "error")
        return redirect(volver)
    nuevos = actualizados = 0
    with db.sesion() as s:
        for p in resultado.personas:
            e = s.scalar(select(Empleado).where(Empleado.email == p.email))
            if e is None:
                e = Empleado(email=p.email)
                s.add(e)
                nuevos += 1
            else:
                actualizados += 1
            e.nombre = p.nombre or e.nombre
            e.cargo = p.cargo or e.cargo
            e.departamento = p.departamento or (e.departamento if e.departamento else "Sin asignar")
            e.es_vip = p.es_vip or e.es_vip
        registrar_evento(s, _usuario(), "personal_importado", f"{nuevos} nuevos, {actualizados} actualizados")
        s.commit()
    directivos = sum(1 for p in resultado.personas if p.es_vip)
    mensaje = (f"Importación lista: {nuevos} persona(s) nueva(s), {actualizados} actualizada(s), "
               f"{directivos} directivo(s).")
    if resultado.omitidas:
        mensaje += f" Se omitieron {len(resultado.omitidas)}: " + "; ".join(resultado.omitidas[:3])
        mensaje += "…" if len(resultado.omitidas) > 3 else ""
    flash(mensaje, "alerta" if resultado.omitidas else "ok")
    return redirect(volver)


@bp.post("/personal/<int:empleado_id>/eliminar")
@requiere_rol("analista")
def eliminar_empleado(empleado_id: int):
    with db.sesion() as s:
        e = s.get(Empleado, empleado_id) or abort(404)
        registrar_evento(s, _usuario(), "personal_eliminado", e.email)
        s.delete(e)
        s.commit()
    flash("Registro eliminado.", "ok")
    return redirect(url_for("panel.personal"))


# ------------------------------------------------------------------ listas

@bp.get("/listas")
@requiere_rol("lector")
def listas():
    with db.sesion() as s:
        reglas = s.scalars(select(ReglaLista).order_by(ReglaLista.tipo, ReglaLista.valor)).all()
    return render_template("listas.html", reglas=reglas, dominios_config=cfg().dominios_propios)


@bp.post("/listas")
@requiere_rol("analista")
def agregar_regla():
    tipo = request.form.get("tipo")
    valor = request.form.get("valor", "").strip().lower().removeprefix("http://").removeprefix("https://").strip("/")
    if tipo not in ("propio", "permitido", "bloqueado") or not valor or " " in valor or "." not in valor:
        flash("Ingrese un dominio (empresa.com) o un correo (persona@empresa.com) válido.", "error")
        return redirect(url_for("panel.listas"))
    with db.sesion() as s:
        if s.scalar(select(ReglaLista.id).where(ReglaLista.tipo == tipo, ReglaLista.valor == valor)):
            flash("Ese valor ya está en la lista.", "error")
        else:
            s.add(ReglaLista(tipo=tipo, valor=valor, nota=request.form.get("nota", "")[:300], creado_por=_usuario()))
            registrar_evento(s, _usuario(), f"lista_{tipo}", valor)
            s.commit()
            flash(f"{valor} agregado.", "ok")
    return redirect(url_for("panel.listas"))


@bp.post("/listas/<int:regla_id>/eliminar")
@requiere_rol("analista")
def eliminar_regla(regla_id: int):
    with db.sesion() as s:
        r = s.get(ReglaLista, regla_id) or abort(404)
        registrar_evento(s, _usuario(), f"lista_{r.tipo}_eliminado", r.valor)
        s.delete(r)
        s.commit()
    flash("Eliminado de la lista.", "ok")
    return redirect(url_for("panel.listas"))


# ------------------------------------------------------------------ buzones

@bp.get("/buzones")
@requiere_rol("lector")
def buzones():
    return render_template("buzones.html", buzones=cfg().buzones, estados=imap.estados(),
                           intervalo=cfg().intervalo_buzones, webhook_url=cfg().webhook_url,
                           alerta_nivel=cfg().alerta_nivel_minimo,
                           vt=_estado_virustotal(), abuse=_estado_abuse(),
                           bd_actual=("Local (en este equipo)" if cfg().db_url.startswith("sqlite")
                                      else "Supabase / PostgreSQL · " + describir_url_bd(cfg().db_url).split("@")[-1].split("?")[0]))


def _estado_virustotal() -> dict | None:
    cliente = servicio.cliente_virustotal(cfg())
    if cliente is None:
        return None
    clave = cliente.api_key
    return {**cliente.estado(), "clave": _enmascarar(clave)}


def _enmascarar(clave: str) -> str:
    """Solo los 4 últimos caracteres: suficiente para reconocerla, inútil para usarla."""
    return f"terminada en …{clave[-4:]}" if len(clave) > 16 else "configurada"


def _estado_abuse() -> dict | None:
    from ..antivirus import cliente_abuse

    cliente = cliente_abuse(cfg().abuse_key)
    return {**cliente.estado(), "clave": _enmascarar(cliente.clave)} if cliente else None


@bp.post("/virustotal/conectar")
@requiere_rol("admin")
def conectar_virustotal():
    """Prueba la API key de VirusTotal y la guarda solo en este equipo (.env)."""
    from ..config import guardar_variable_env
    from ..deteccion.inteligencia import VirusTotal

    clave = re.sub(r"\s+", "", request.form.get("clave", ""))[:200]  # pegada con espacios o saltos de línea
    if not re.fullmatch(r"[0-9a-fA-F]{64}", clave):
        flash("La API key de VirusTotal tiene 64 caracteres (letras a-f y números). Cópiela completa.", "error")
        return redirect(url_for("panel.buzones"))
    ok, mensaje = VirusTotal(clave).probar()
    if not ok:
        flash(mensaje, "error")
        return redirect(url_for("panel.buzones"))
    guardar_variable_env(cfg().virustotal_env or "VT_API_KEY", clave)
    with db.sesion() as s:
        registrar_evento(s, _usuario(), "virustotal_config", "API key conectada")
        s.commit()
    flash(mensaje + " Desde ahora se consultan los dominios, enlaces y adjuntos de los correos dudosos.", "ok")
    return redirect(url_for("panel.buzones"))


@bp.post("/virustotal/quitar")
@requiere_rol("admin")
def quitar_virustotal():
    from ..config import guardar_variable_env

    guardar_variable_env(cfg().virustotal_env or "VT_API_KEY", "")
    with db.sesion() as s:
        registrar_evento(s, _usuario(), "virustotal_config", "API key quitada")
        s.commit()
    flash("VirusTotal desconectado.", "ok")
    return redirect(url_for("panel.buzones"))


@bp.post("/abusech/conectar")
@requiere_rol("admin")
def conectar_abusech():
    """Prueba la Auth-Key de abuse.ch (MalwareBazaar y URLhaus) y la guarda cifrada en este equipo."""
    from ..antivirus import AbuseCh
    from ..config import guardar_variable_env

    clave = re.sub(r"\s+", "", request.form.get("clave", ""))[:200]
    if not re.fullmatch(r"[A-Za-z0-9]{20,100}", clave):
        flash("La Auth-Key de abuse.ch son letras y números (unos 48). Cópiela completa desde auth.abuse.ch.", "error")
        return redirect(url_for("panel.buzones"))
    ok, mensaje = AbuseCh(clave).probar()
    if not ok:
        flash(mensaje, "error")
        return redirect(url_for("panel.buzones"))
    guardar_variable_env(cfg().abuse_env or "ABUSECH_AUTH_KEY", clave)
    with db.sesion() as s:
        registrar_evento(s, _usuario(), "abusech_config", "Auth-Key conectada")
        s.commit()
    flash(mensaje + " Desde ahora se revisan los adjuntos y enlaces contra sus bases de malware.", "ok")
    return redirect(url_for("panel.buzones"))


@bp.post("/abusech/quitar")
@requiere_rol("admin")
def quitar_abusech():
    from ..config import guardar_variable_env

    guardar_variable_env(cfg().abuse_env or "ABUSECH_AUTH_KEY", "")
    with db.sesion() as s:
        registrar_evento(s, _usuario(), "abusech_config", "Auth-Key quitada")
        s.commit()
    flash("abuse.ch desconectado.", "ok")
    return redirect(url_for("panel.buzones"))


@bp.post("/basedatos/conectar")
@requiere_rol("admin")
def conectar_base_datos():
    """Conecta Supabase (u otro PostgreSQL): prueba, guarda en .env y, si se pide, copia los datos de este equipo."""
    from .. import config as configuracion
    from ..migracion import copiar, guardar_en_env, preparar_url, verificar

    try:
        url, region = preparar_url(request.form.get("uri", ""), request.form.get("clave", ""))
    except ValueError as error:
        flash(str(error), "error")
        return redirect(url_for("panel.buzones"))
    try:
        info = verificar(url)
    except Exception as error:
        flash("No se pudo conectar: " + str(error).splitlines()[0][:200] +
              " Revise la contraseña y que haya copiado la URI del «Session pooler».", "error")
        return redirect(url_for("panel.buzones"))

    mensaje = f"Base de datos conectada ({info['version']}, {info['latencia_ms']} ms)."
    destino_vacio = not any(info["tablas"].get(t) for t in ("correos", "usuarios"))
    actual = cfg().db_url
    if request.form.get("copiar") and actual.startswith("sqlite") and destino_vacio:
        try:
            total = sum(copiar(actual, url, al_avanzar=lambda *_: None).values())
            mensaje += f" Se copiaron {total} registros de este equipo."
        except Exception as error:
            flash("La base se conectó, pero no se pudieron copiar los datos: " + str(error)[:200], "error")
            return redirect(url_for("panel.buzones"))
    elif request.form.get("copiar") and not destino_vacio:
        mensaje += " La base ya tenía datos, así que no copié nada para no mezclarlos."
    guardar_en_env(url, configuracion.RAIZ)
    if region and region != "sa-east-1":
        mensaje += f" Aviso: el proyecto está en {region}, no en São Paulo; cada pantalla tardará más."
    with db.sesion() as s:
        registrar_evento(s, _usuario(), "base_datos_config", f"Región {region or 'otra'}")
        s.commit()
    flash(mensaje + " Cierre MailSentry (ícono junto al reloj → Salir) y ábralo de nuevo para usarla.", "ok")
    return redirect(url_for("panel.buzones"))


@bp.post("/alertas/guardar")
@requiere_rol("admin")
def guardar_alertas():
    url = request.form.get("webhook_url", "").strip()
    nivel = request.form.get("nivel", "alto")
    local = re.match(r"^http://(localhost|127\.0\.0\.1)(:\d{1,5})?/", url) is not None
    if url and (len(url) > 2000 or not (url.startswith("https://") or local)):
        flash("La dirección debe empezar con https:// (copie la «Production URL» del nodo Webhook de n8n).", "error")
        return redirect(url_for("panel.buzones"))
    if url and not local and not direccion_publica(url):
        flash("La dirección no apunta a un servidor público de internet. Por seguridad no se permiten "
              "direcciones de la red interna.", "error")
        return redirect(url_for("panel.buzones"))
    with db.sesion() as s:
        db.guardar_ajuste(s, "webhook_url", url)
        db.guardar_ajuste(s, "alerta_nivel_minimo", nivel if nivel in ("medio", "alto", "critico") else "alto")
        registrar_evento(s, _usuario(), "alertas_config", "Webhook " + ("configurado" if url else "quitado"))
        s.commit()
    flash("Alertas guardadas." if url else "Alertas desactivadas.", "ok")
    return redirect(url_for("panel.buzones"))


@bp.post("/alertas/probar")
@requiere_rol("admin")
def probar_alertas():
    from .. import alertas

    ok, mensaje = alertas.enviar_prueba(cfg())
    flash(mensaje, "ok" if ok else "error")
    return redirect(url_for("panel.buzones"))


def _destino_conexion():
    if request.form.get("volver") == "bienvenida":
        return redirect(url_for("panel.bienvenida", paso=3))
    return redirect(url_for("panel.buzones"))


@bp.get("/buzones/detectar")
@requiere_rol("admin")
def detectar_proveedor():
    """Proveedor del correo y sus pasos, para que el formulario muestre solo lo que hace falta."""
    from ..conexion_buzones import RE_EMAIL, detectar

    correo = request.args.get("correo", "").strip().lower()[:254]
    if not RE_EMAIL.match(correo):
        return jsonify(error="Correo no válido."), 400
    return jsonify(detectar(correo).a_dict())


def _activar_buzon(buzon, detalle: str) -> None:
    from flask import current_app

    base = current_app.extensions["mailsentry"]  # configuración viva: el buzón se vigila sin reiniciar
    base.buzones[:] = [b for b in base.buzones if b.usuario != buzon.usuario] + [buzon]
    with db.sesion() as s:
        registrar_evento(s, _usuario(), "buzon_conectado", detalle)
        s.commit()
    vigilante.iniciar_en_segundo_plano(base)
    flash(f"¡{buzon.usuario} conectado! Se están analizando los correos de los últimos "
          f"{cfg().historial_inicial_dias} días; en unos minutos aparecerán en el panel.", "ok")


@bp.post("/buzones/conectar")
@requiere_rol("admin")
def conectar_buzon():
    from ..conexion_buzones import RE_EMAIL, ErrorConexion, conectar_imap, guardar

    correo = request.form.get("correo", "").strip().lower()[:254]
    clave = request.form.get("clave", "").strip()
    if " " in clave and len(clave.replace(" ", "")) == 16:
        clave = clave.replace(" ", "")  # contraseña de aplicación de Google copiada con espacios
    servidor = request.form.get("servidor", "").strip().lower()
    if not RE_EMAIL.match(correo) or not clave or len(clave) > 256:
        flash("Ingrese un correo válido y su contraseña.", "error")
        return _destino_conexion()
    if limitador_buzones.bloqueado(f"buzon:{_usuario()}"):
        flash("Demasiados intentos seguidos. Espere unos minutos.", "error")
        return _destino_conexion()
    try:
        proveedor, servidor = conectar_imap(correo, clave, servidor)
    except ErrorConexion as error:
        limitador_buzones.fallo(f"buzon:{_usuario()}")
        flash(str(error), "error")
        return _destino_conexion()
    _activar_buzon(guardar(correo, clave, servidor), f"{correo} ({proveedor.nombre}, {servidor})")
    return _destino_conexion()


@bp.post("/buzones/conectar-microsoft")
@requiere_rol("admin")
def conectar_microsoft():
    from ..conexion_buzones import RE_EMAIL, ErrorConexion, guardar_graph, probar_graph

    correo = request.form.get("correo", "").strip().lower()[:254]
    tenant = request.form.get("tenant_id", "").strip()
    cliente = request.form.get("client_id", "").strip()
    secreto = request.form.get("secreto", "").strip()
    if not RE_EMAIL.match(correo):
        flash("Ingrese un correo válido.", "error")
        return _destino_conexion()
    if limitador_buzones.bloqueado(f"buzon:{_usuario()}"):
        flash("Demasiados intentos seguidos. Espere unos minutos.", "error")
        return _destino_conexion()
    try:
        probar_graph(correo, tenant, cliente, secreto)
    except ErrorConexion as error:
        limitador_buzones.fallo(f"buzon:{_usuario()}")
        flash(str(error), "error")
        return _destino_conexion()
    _activar_buzon(guardar_graph(correo, tenant, cliente, secreto), f"{correo} (Microsoft 365)")
    return _destino_conexion()


@bp.post("/buzones/revisar")
@requiere_rol("admin")
def revisar_buzones():
    if not cfg().buzones:
        flash("No hay buzones configurados en config.toml.", "error")
    else:
        threading.Thread(target=vigilante.revisar_todos, args=(cfg(),), daemon=True).start()
        flash("Revisión iniciada en segundo plano. Actualice la página en unos segundos.", "ok")
    return redirect(url_for("panel.buzones"))


# ------------------------------------------------------------------ inteligencia artificial

@bp.get("/modelo")
@requiere_rol("lector")
def modelo():
    with db.sesion() as s:
        conteo = servicio.conteo_etiquetas(s)
        textos, etiquetas = servicio.datos_entrenamiento(s)
        dudosos = s.scalars(
            select(Correo)
            .where(Correo.etiqueta.is_(None), Correo.prob_ml.is_not(None), Correo.prob_ml.between(0.35, 0.65))
            .order_by(func.abs(Correo.prob_ml - 0.5), Correo.recibido_en.desc())
            .limit(10)
        ).all()
    from .. import llm
    from ..deteccion import semantica

    return render_template("modelo.html", disponible=ml.SKLEARN_DISPONIBLE, info=ml.info_modelo(cfg().ruta_modelo),
                           ia_local=(ia := llm.estado()), ia_instalacion=_estado_instalacion_ia(ia),
                           semantica_lista=semantica.modelo_descargado(),
                           semantica_instalada=semantica.FASTEMBED_DISPONIBLE, descargando=semantica.descargando(),
                           conteo=conteo, minimo=ml.MINIMO_POR_CLASE, muestras=len(textos),
                           positivos=sum(etiquetas), peso=cfg().peso_ml, dudosos=dudosos)


@bp.post("/modelo/descargar-semantica")
@requiere_rol("admin")
def descargar_semantica():
    from ..deteccion import semantica

    if semantica.descargar_en_segundo_plano():
        flash("Descargando el modelo de IA semántica (unos 220 MB). Tarda uno o dos minutos; "
              "actualice esta página para ver el estado.", "ok")
    elif semantica.modelo_descargado():
        flash("El modelo de IA semántica ya está instalado.", "ok")
    else:
        flash("No se pudo iniciar la descarga (falta la librería fastembed o ya se está descargando).", "error")
    return redirect(url_for("panel.modelo"))


@bp.post("/modelo/entrenar")
@requiere_rol("admin")
def entrenar():
    with db.sesion() as s:
        textos, etiquetas = servicio.datos_entrenamiento(s)
    try:
        meta = ml.entrenar(textos, etiquetas, cfg().ruta_modelo)
    except (ValueError, RuntimeError) as error:
        flash(str(error), "error")
        return redirect(url_for("panel.modelo"))
    with db.sesion() as s:
        registrar_evento(s, _usuario(), "modelo_entrenado", f"{meta['muestras']} muestras, F1 {meta['f1']}")
        s.commit()
    flash(f"Modelo entrenado con {meta['muestras']} correos (F1 = {meta['f1']:.0%}).", "ok")
    return redirect(url_for("panel.modelo"))


@bp.post("/modelo/reanalizar")
@requiere_rol("admin")
def reanalizar_todo():
    total = servicio.reanalizar_todo(cfg())
    with db.sesion() as s:
        registrar_evento(s, _usuario(), "reanalisis_total", f"{total} correos")
        s.commit()
    flash(f"Se reanalizaron {total} correos con las reglas, listas y modelo actuales.", "ok")
    return redirect(url_for("panel.modelo"))


# ------------------------------------------------------------------ reporte ejecutivo

@bp.get("/reporte")
@requiere_rol("lector")
def reporte():
    periodo = request.args.get("periodo", "30d")
    if periodo not in estadisticas.PERIODOS:
        periodo = "30d"
    with db.sesion() as s:
        datos = estadisticas.calcular(s, cfg(), periodo)
        recomendaciones = estadisticas.recomendaciones(s, datos)
    return render_template("reporte.html", datos=datos, recomendaciones=recomendaciones,
                           periodos=estadisticas.PERIODOS, generado=a_local(ahora(), zona(cfg().zona_horaria)))


# ------------------------------------------------------------------ usuarios

@bp.get("/usuarios")
@requiere_rol("admin")
def usuarios():
    with db.sesion() as s:
        lista = s.scalars(select(Usuario).order_by(Usuario.usuario)).all()
        eventos = s.scalars(select(Evento).order_by(Evento.fecha.desc()).limit(60)).all()
    return render_template("usuarios.html", usuarios=lista, eventos=eventos, roles=ROLES)


@bp.post("/usuarios")
@requiere_rol("admin")
def crear_usuario():
    nombre = request.form.get("usuario", "").strip().lower()
    rol = request.form.get("rol", "analista")
    error = validar_password(request.form.get("password", ""), request.form.get("confirmacion", ""))
    if not nombre or not nombre.replace(".", "").replace("_", "").isalnum():
        error = "El usuario solo puede tener letras, números, puntos o guiones bajos."
    if rol not in ROLES:
        error = "Rol inválido."
    with db.sesion() as s:
        if not error and s.scalar(select(Usuario.id).where(Usuario.usuario == nombre)):
            error = "Ese usuario ya existe."
        if error:
            flash(error, "error")
        else:
            s.add(Usuario(usuario=nombre, nombre=request.form.get("nombre", "").strip(), rol=rol,
                          password_hash=generate_password_hash(request.form["password"])))
            registrar_evento(s, _usuario(), "usuario_creado", f"{nombre} ({rol})")
            s.commit()
            flash(f"Usuario {nombre} creado.", "ok")
    return redirect(url_for("panel.usuarios"))


@bp.post("/usuarios/<int:usuario_id>")
@requiere_rol("admin")
def editar_usuario(usuario_id: int):
    from .. import movil

    aviso = "Usuario actualizado."
    with db.sesion() as s:
        u = s.get(Usuario, usuario_id) or abort(404)
        accion = request.form.get("accion")
        if u.id == g.usuario.id and accion in ("desactivar", "rol"):
            flash("No puede quitarse permisos ni desactivarse a sí mismo.", "error")
            return redirect(url_for("panel.usuarios"))
        if accion == "desactivar":
            u.activo = False
        elif accion == "activar":
            u.activo = True
        elif accion == "rol" and request.form.get("rol") in ROLES:
            u.rol = request.form["rol"]
        elif accion == "password":
            error = validar_password(request.form.get("password", ""), request.form.get("confirmacion", ""))
            if error:
                flash(error, "error")
                return redirect(url_for("panel.usuarios"))
            u.password_hash = generate_password_hash(request.form["password"])
            if revocados := movil.revocar_de_usuario(s, u.id):
                aviso = f"Contraseña cambiada. Se desvincularon {revocados} celular(es): vuelva a vincularlos."
            if u.id == g.usuario.id:  # las demás sesiones de esa cuenta se cierran; esta sigue
                from .seguridad import huella_sesion

                session["pwv"] = huella_sesion(u.password_hash)
        else:
            abort(400)
        registrar_evento(s, _usuario(), f"usuario_{accion}", u.usuario)
        s.commit()
    flash(aviso, "ok")
    return redirect(url_for("panel.usuarios"))
