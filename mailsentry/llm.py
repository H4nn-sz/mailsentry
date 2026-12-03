"""Cliente mínimo del modelo de lenguaje local (Ollama) compartido por el resumen automático y el asistente.

Todo corre en el equipo de la empresa: el contenido de los correos nunca sale a un servicio externo.
Se pide siempre la respuesta con un esquema JSON fijo: así el modelo no puede "pensar en voz alta"
(algunos, como qwen3, lo hacen aunque se les pida que no) y la salida se valida antes de mostrarse.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
import urllib.error
import urllib.request
from typing import Any

log = logging.getLogger(__name__)

OLLAMA_URL_DEFECTO = "http://127.0.0.1:11434"
# Modelos probados con MailSentry, en orden de preferencia (instrucciones en español, rápidos en CPU)
MODELOS_PREFERIDOS = (
    "qwen2.5:3b-instruct",
    "qwen2.5:3b",
    "llama3.2:3b-instruct",
    "llama3.2:3b",
    "qwen3:4b",
    "qwen2.5:7b-instruct",
)
# Modelos que no se eligen solos: los de razonamiento largo son lentos en CPU y los "uncensored"
# no respetan las reglas de seguridad. Se pueden usar igual nombrándolos en MAILSENTRY_LLM_MODEL.
NO_AUTOMATICOS = ("embed", "uncensored", "deepseek-r1", "sentry-advisor")

_cache_modelo: tuple[float, str | None] | None = None
_lock = threading.Lock()


def url_base() -> str:
    return os.environ.get("MAILSENTRY_OLLAMA_URL", OLLAMA_URL_DEFECTO).rstrip("/")


def _pedir(ruta: str, cuerpo: dict | None, timeout: float) -> dict:
    datos = json.dumps(cuerpo).encode("utf-8") if cuerpo is not None else None
    peticion = urllib.request.Request(
        f"{url_base()}{ruta}", data=datos,
        headers={"Content-Type": "application/json", "User-Agent": "MailSentry/1.0"},
    )
    with urllib.request.urlopen(peticion, timeout=timeout) as respuesta:
        return json.loads(respuesta.read().decode("utf-8"))


def elegir_modelo(instalados: list[str]) -> str | None:
    for candidato in MODELOS_PREFERIDOS:
        if candidato in instalados:
            return candidato
    for nombre in sorted(instalados):
        if not any(marca in nombre.lower() for marca in NO_AUTOMATICOS):
            return nombre
    return None


def modelo_activo(*, refrescar: bool = False) -> str | None:
    """Modelo a usar (None si Ollama no está en marcha o no hay modelos). Se recuerda 60 segundos."""
    global _cache_modelo
    elegido = os.environ.get("MAILSENTRY_LLM_MODEL", "").strip()
    with _lock:
        if not refrescar and _cache_modelo and time.time() - _cache_modelo[0] < 60:
            return _cache_modelo[1]
        try:
            instalados = [m.get("name", "") for m in _pedir("/api/tags", None, 2.0).get("models", [])]
        except Exception:
            instalados = []
        if elegido:
            modelo = elegido if elegido in instalados else None
        else:
            modelo = elegir_modelo(instalados)
        _cache_modelo = (time.time(), modelo)
        return modelo


def estado(*, refrescar: bool = False) -> dict:
    modelo = modelo_activo(refrescar=refrescar)
    return {"disponible": modelo is not None, "modelo": modelo, "url": url_base()}


def pedir_json(
    mensajes: list[dict[str, str]],
    esquema: dict[str, Any],
    *,
    max_tokens: int = 300,
    timeout: float = 120.0,
    modelo: str | None = None,
) -> tuple[dict[str, Any], str] | None:
    """Envía la conversación y devuelve (objeto JSON, modelo) o None si no hay IA disponible."""
    modelo = modelo or modelo_activo()
    if not modelo:
        return None
    cuerpo = {
        "model": modelo,
        "messages": mensajes,
        "format": esquema,
        "stream": False,
        "options": {"temperature": 0.2, "num_predict": max_tokens, "num_ctx": 3072},
        "keep_alive": "30m",
    }
    if any(m in modelo.lower() for m in ("qwen3", "deepseek-r1")):
        cuerpo["think"] = False  # solo los modelos de razonamiento aceptan este parámetro
    try:
        datos = _pedir("/api/chat", cuerpo, timeout)
        contenido = ((datos.get("message") or {}).get("content") or "").strip()
        objeto = json.loads(contenido)
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as error:
        log.debug("IA local sin respuesta (%s): %s", modelo, error)
        return None
    if not isinstance(objeto, dict):
        return None
    return objeto, modelo
