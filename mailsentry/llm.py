"""Cliente mínimo del modelo de lenguaje local (Ollama) compartido por el resumen automático y el asistente.

Todo corre en el equipo de la empresa: el contenido de los correos nunca sale a un servicio externo.
Se pide siempre la respuesta con un esquema JSON fijo: así el modelo no puede "pensar en voz alta"
(algunos, como qwen3, lo hacen aunque se les pida que no) y la salida se valida antes de mostrarse.
"""

from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
import urllib.error
import urllib.request
from typing import Any

log = logging.getLogger(__name__)

OLLAMA_URL_DEFECTO = "http://127.0.0.1:11434"

# Dos modos, como "flash" y "pensamiento profundo":
# - Rápido: modelo pequeño que responde directo (Qwen). Resúmenes automáticos y dudas del día a día.
# - Profundo: modelo de razonamiento (DeepSeek-R1) que piensa antes de responder. Casos difíciles;
#   en un equipo sin tarjeta gráfica puede tardar varios minutos.
MODELOS_RAPIDOS = (
    # Qwen3 4B «Instruct-2507» (sin modo de pensamiento): ~8 s por respuesta en CPU, buen español
    "qwen3:4b-instruct",
    "qwen3:4b-instruct-2507-q4_K_M",
    "qwen3-instruct-2507:4b",  # el mismo, importado desde un .gguf local
    "qwen2.5:3b-instruct",
    "qwen2.5:3b",
    "qwen2.5:1.5b-instruct",
    "llama3.2:3b-instruct",
    "llama3.2:3b",
    "qwen3:4b",
    "qwen2.5:7b-instruct",
)
# Probados con preguntas reales: qwen3:4b razonando (~2 min en CPU) acierta en todo; el DeepSeek-R1 7B
# «Uncensored» de LM Studio aconsejó fotografiar la tarjeta de crédito. Solo se usa el DeepSeek oficial.
MODELOS_PROFUNDOS = (
    "deepseek-r1:8b",
    "deepseek-r1:7b",
    "deepseek-r1:14b",
    "deepseek-r1:1.5b",
    "qwen3:8b",
    "qwen3:4b",
)
MODELOS_PREFERIDOS = MODELOS_RAPIDOS  # compatibilidad
# Nunca se eligen solos: los "uncensored" ignoran las reglas de seguridad (en la prueba, sentry-advisor
# aconsejó «buscar información confidencial»). Se pueden forzar con las variables de entorno.
NO_AUTOMATICOS = ("embed", "uncensored", "abliterated", "sentry-advisor")
RAZONADORES = ("deepseek-r1", "qwen3")

_cache: dict[str, tuple[float, list[str]]] = {}
_lock = threading.Lock()
# Cuántas consultas a la vez: el modelo usa toda la CPU y las demás esperarían igual
_cupos = {"rapido": threading.BoundedSemaphore(2), "profundo": threading.BoundedSemaphore(1)}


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


def es_razonador(nombre: str) -> bool:
    """Modelos que piensan antes de responder. Qwen3 «Instruct-2507» no: responde directo."""
    nombre = nombre.lower()
    return any(r in nombre for r in RAZONADORES) and "instruct" not in nombre


def _apto(nombre: str) -> bool:
    return not any(marca in nombre.lower() for marca in NO_AUTOMATICOS)


def elegir_modelo(instalados: list[str], modo: str = "rapido") -> str | None:
    preferidos = MODELOS_PROFUNDOS if modo == "profundo" else MODELOS_RAPIDOS
    for candidato in preferidos:
        if candidato in instalados:
            return candidato
    if modo == "profundo":
        return next((n for n in sorted(instalados) if _apto(n) and es_razonador(n)), None)
    return next((n for n in sorted(instalados) if _apto(n) and "deepseek-r1" not in n.lower()), None)


def instalados(*, refrescar: bool = False) -> list[str]:
    """Modelos de Ollama en este equipo ([] si no está en marcha). Se recuerda 60 segundos."""
    with _lock:
        en_cache = _cache.get("tags")
        if not refrescar and en_cache and time.time() - en_cache[0] < 60:
            return en_cache[1]
        try:
            nombres = [m.get("name", "") for m in _pedir("/api/tags", None, 2.0).get("models", [])]
        except Exception:
            nombres = []
        _cache["tags"] = (time.time(), nombres)
        return nombres


def modelo_para(modo: str = "rapido", *, refrescar: bool = False) -> str | None:
    variable = "MAILSENTRY_LLM_PROFUNDO" if modo == "profundo" else "MAILSENTRY_LLM_MODEL"
    forzado = os.environ.get(variable, "").strip()
    lista = instalados(refrescar=refrescar)
    if forzado:
        return forzado if forzado in lista else None
    return elegir_modelo(lista, modo)


def modelo_activo(*, refrescar: bool = False) -> str | None:
    """Modelo del modo rápido (None si Ollama no está en marcha o no hay modelos)."""
    return modelo_para("rapido", refrescar=refrescar)


def estado(*, refrescar: bool = False) -> dict:
    rapido = modelo_para("rapido", refrescar=refrescar)
    profundo = modelo_para("profundo")
    return {"disponible": rapido is not None, "modelo": rapido, "profundo": profundo, "url": url_base()}


def pedir_json(
    mensajes: list[dict[str, str]],
    esquema: dict[str, Any],
    *,
    max_tokens: int = 300,
    timeout: float = 120.0,
    modelo: str | None = None,
) -> tuple[dict[str, Any], str] | None:
    """Modo rápido: respuesta directa en JSON (objeto, modelo) o None si no hay IA disponible."""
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
    if es_razonador(modelo):
        cuerpo["think"] = False  # solo los modelos de razonamiento aceptan este parámetro
    if not _cupos["rapido"].acquire(timeout=30):
        return None
    try:
        try:
            datos = _pedir("/api/chat", cuerpo, timeout)
        except urllib.error.HTTPError as error:
            if error.code != 400 or "think" not in cuerpo:
                raise
            cuerpo.pop("think")
            datos = _pedir("/api/chat", cuerpo, timeout)
        contenido = ((datos.get("message") or {}).get("content") or "").strip()
        objeto = json.loads(contenido)
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as error:
        log.debug("IA local sin respuesta (%s): %s", modelo, error)
        return None
    finally:
        _cupos["rapido"].release()
    if not isinstance(objeto, dict):
        return None
    return objeto, modelo


_PENSAMIENTO = re.compile(r"<think>.*?</think>|^.*?</think>", re.DOTALL | re.IGNORECASE)


def pedir_razonado(
    mensajes: list[dict[str, str]],
    *,
    max_tokens: int = 1600,
    timeout: float = 600.0,
    modelo: str | None = None,
) -> tuple[str, str] | None:
    """Modo profundo: el modelo razona y luego responde. Devuelve (respuesta sin el razonamiento, modelo).

    None si no hay modelo de razonamiento o si ya hay otra consulta profunda en curso.
    """
    modelo = modelo or modelo_para("profundo")
    if not modelo:
        return None
    cuerpo = {
        "model": modelo,
        "messages": mensajes,
        "stream": False,
        "think": True,
        "options": {"temperature": 0.3, "num_predict": max_tokens, "num_ctx": 4096},
        "keep_alive": "15m",
    }
    if not _cupos["profundo"].acquire(blocking=False):
        raise Ocupado()
    try:
        try:
            datos = _pedir("/api/chat", cuerpo, timeout)
        except urllib.error.HTTPError as error:
            if error.code != 400:
                raise
            cuerpo.pop("think")  # modelos sin soporte de "think": razonan en el texto, se limpia abajo
            datos = _pedir("/api/chat", cuerpo, timeout)
        texto = ((datos.get("message") or {}).get("content") or "").strip()
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as error:
        log.debug("IA profunda sin respuesta (%s): %s", modelo, error)
        return None
    finally:
        _cupos["profundo"].release()
    texto = _PENSAMIENTO.sub("", texto).strip()
    return (texto, modelo) if texto else None


class Ocupado(Exception):
    """Ya hay una consulta profunda en curso (usa toda la CPU)."""
