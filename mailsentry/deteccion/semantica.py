"""Capa semántica local (embeddings ONNX en CPU + similitud vectorial).

Provee codificación semántica multilingüe (ES/EN) ultrarrápida (~13 ms/correo en CPU)
usando fastembed/ONNX Runtime, con degradación elegante cuando no está instalado o
cuando el modelo no está descargado en entornos offline.
"""

from __future__ import annotations

import logging
import os
import threading
from pathlib import Path
from typing import Iterable

import numpy as np

from ..config import DIR_DATOS

log = logging.getLogger(__name__)

# El modelo se guarda junto a los datos de la instalación (no en la carpeta temporal de Windows,
# que el sistema limpia sin avisar). Unos 220 MB, se descarga una sola vez.
DIR_MODELOS = Path(os.environ.get("FASTEMBED_CACHE_PATH") or DIR_DATOS / "modelos_ia")

os.environ.setdefault("HF_HUB_DISABLE_SYMLINKS_WARNING", "1")

MODELO_EMBEDDINGS = "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2"
DIMENSION_EMBEDDING = 384

try:
    from fastembed import TextEmbedding

    FASTEMBED_DISPONIBLE = True
except ImportError:  # pragma: no cover - depende del entorno
    TextEmbedding = None  # type: ignore[assignment]
    FASTEMBED_DISPONIBLE = False

_lock = threading.Lock()
_embedder: object | None = None
_inicializado = False


def _directorio_con_modelo() -> Path | None:
    """Carpeta donde ya está descargado el modelo (la propia o la temporal de versiones anteriores)."""
    import tempfile

    for base in (DIR_MODELOS, Path(tempfile.gettempdir()) / "fastembed_cache"):
        try:
            if base.exists() and any("paraphrase-multilingual-minilm" in p.name.lower() for p in base.iterdir()):
                return base
        except OSError:
            continue
    return None


def _cache_local_presente() -> bool:
    return _directorio_con_modelo() is not None


def modelo_descargado() -> bool:
    """True si el modelo de embeddings está en disco (no lo descarga)."""
    return FASTEMBED_DISPONIBLE and _cache_local_presente()


def descargar_modelo() -> bool:
    """Descarga (una vez) e inicializa el modelo de embeddings. Devuelve True si quedó listo."""
    global _inicializado
    if not FASTEMBED_DISPONIBLE:
        return False
    with _lock:
        _inicializado = False  # permite reintentar tras un fallo anterior
    return obtener_embedder(permitir_descarga=True) is not None


_descarga: threading.Thread | None = None


def descargar_en_segundo_plano() -> bool:
    """Si falta el modelo, lo descarga sin bloquear el arranque. Devuelve True si inició la descarga."""
    global _descarga
    if not FASTEMBED_DISPONIBLE or _cache_local_presente() or os.environ.get("MAILSENTRY_IA_DESCARGA") == "0":
        return False
    if _descarga is not None and _descarga.is_alive():
        return False

    def _tarea() -> None:
        log.info("Descargando el modelo de IA semántica (unos 220 MB, solo la primera vez)...")
        log.info("Modelo de IA semántica %s.", "listo" if descargar_modelo() else "no disponible (sin internet?)")

    _descarga = threading.Thread(target=_tarea, name="mailsentry-descarga-ia", daemon=True)
    _descarga.start()
    return True


def descargando() -> bool:
    return _descarga is not None and _descarga.is_alive()


def obtener_embedder(*, permitir_descarga: bool = False):
    """Devuelve el singleton de TextEmbedding si está disponible y listo."""
    global _embedder, _inicializado
    if not FASTEMBED_DISPONIBLE:
        return None
    if _embedder is not None:
        return _embedder
    with _lock:
        if _embedder is not None:
            return _embedder
        if _inicializado:
            return None
        directorio = _directorio_con_modelo()
        if directorio is None and not permitir_descarga:
            return None
        try:
            directorio = directorio or DIR_MODELOS
            directorio.mkdir(parents=True, exist_ok=True)
            _embedder = TextEmbedding(model_name=MODELO_EMBEDDINGS, cache_dir=str(directorio), threads=4)
            # Warmup corto para evitar picos en el primer correo real
            list(_embedder.embed(["warmup"]))
            _inicializado = True
            return _embedder
        except Exception as error:
            log.warning("No se pudo inicializar el embedder semántico ONNX: %s", error)
            _inicializado = True
            return None


def embedder_disponible(*, permitir_descarga: bool = False) -> bool:
    return obtener_embedder(permitir_descarga=permitir_descarga) is not None


def _normalizar(vec: np.ndarray) -> np.ndarray:
    norma = float(np.linalg.norm(vec))
    if norma > 1e-12:
        return (vec / norma).astype(np.float32)
    return vec.astype(np.float32)


def codificar(texto: str, *, permitir_descarga: bool = False) -> np.ndarray | None:
    """Genera un vector L2-normalizado (float32, 384-dim) para un texto."""
    emb = obtener_embedder(permitir_descarga=permitir_descarga)
    if emb is None:
        return None
    limpio = (texto or "").strip()[:4000] or "vacio"
    vec = next(emb.embed([limpio]))
    return _normalizar(np.asarray(vec, dtype=np.float32))


def codificar_lote(textos: Iterable[str], *, permitir_descarga: bool = False) -> np.ndarray | None:
    """Codifica un lote de textos en una matriz (N, 384) normalizada."""
    emb = obtener_embedder(permitir_descarga=permitir_descarga)
    if emb is None:
        return None
    limpios = [((t or "").strip()[:4000] or "vacio") for t in textos]
    if not limpios:
        return np.empty((0, DIMENSION_EMBEDDING), dtype=np.float32)
    vecs = np.asarray(list(emb.embed(limpios)), dtype=np.float32)
    normas = np.linalg.norm(vecs, axis=1, keepdims=True)
    normas = np.where(normas > 1e-12, normas, 1.0)
    return (vecs / normas).astype(np.float32)


def vector_a_bytes(vec: np.ndarray) -> bytes:
    """Serializa un vector float32 compacto (1.5 KB) compatible con BLOB/BYTEA."""
    return np.asarray(vec, dtype=np.float32).tobytes()


def bytes_a_vector(raw: bytes | None) -> np.ndarray | None:
    """Deserializa un vector float32 guardado en BD."""
    if not raw or len(raw) != DIMENSION_EMBEDDING * 4:
        return None
    return np.frombuffer(raw, dtype=np.float32).copy()


def similitud_coseno_matriz(matriz: np.ndarray, consulta: np.ndarray) -> np.ndarray:
    """Producto punto vectorizado sobre vectores ya L2-normalizados."""
    if matriz.size == 0:
        return np.empty(0, dtype=np.float32)
    q = _normalizar(consulta)
    return matriz @ q
