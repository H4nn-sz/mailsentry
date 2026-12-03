"""Capa de inteligencia artificial (Capa 1): clasificador semántico híbrido ONNX + TF-IDF.

Combina embeddings multilingües ONNX en CPU (~13 ms/correo) con n-gramas TF-IDF
de palabras y caracteres sobre regresión logística calibrada. Incluye un modelo base
bilingüe (ES/EN) listo desde el Día 1 y mejora continua con las confirmaciones del analista.
"""

from __future__ import annotations

import logging
from datetime import datetime
from pathlib import Path

import numpy as np

from ..config import DIR_DATOS
from ..parser import CorreoParseado
from .corpus_base import CORPUS_BASE
from .dominios import host_de_url
from . import semantica

log = logging.getLogger(__name__)

try:
    import joblib
    from sklearn.base import BaseEstimator, TransformerMixin
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.model_selection import StratifiedKFold, cross_validate
    from sklearn.pipeline import FeatureUnion, Pipeline

    SKLEARN_DISPONIBLE = True
except ImportError:  # pragma: no cover - depende del entorno
    SKLEARN_DISPONIBLE = False
    BaseEstimator = object  # type: ignore[misc, assignment]
    TransformerMixin = object  # type: ignore[misc, assignment]

RUTA_MODELO = DIR_DATOS / "modelo_ml.joblib"
RUTA_MODELO_BASE = DIR_DATOS / "modelo_base.joblib"
MINIMO_POR_CLASE = 20


class EmbedderSemantico(BaseEstimator, TransformerMixin):
    """Transformador scikit-learn compatible que genera embeddings ONNX normalizados."""

    def __init__(self, peso: float = 1.6) -> None:
        self.peso = peso

    def fit(self, X, y=None):  # noqa: N803 - convención scikit-learn
        return self

    def transform(self, X):  # noqa: N803 - convención scikit-learn
        lista = list(X)
        if not lista:
            return np.empty((0, semantica.DIMENSION_EMBEDDING), dtype=np.float32)
        matriz = semantica.codificar_lote(lista)
        if matriz is None:
            return np.zeros((len(lista), semantica.DIMENSION_EMBEDDING), dtype=np.float32)
        return matriz * self.peso


def texto_para_modelo(correo: CorreoParseado) -> str:
    """Texto que 've' el modelo: asunto, cuerpo, dominios de los enlaces y nombres de adjuntos."""
    hosts = {host_de_url(e.url) for e in correo.enlaces[:100]}
    partes = [
        correo.asunto,
        correo.remitente_nombre,
        f"dominio_{correo.remitente_dominio}",
        correo.cuerpo[:15000],
        " ".join(f"enlace_{h}" for h in sorted(h for h in hosts if h)),
        " ".join(f"adjunto_{a.nombre}" for a in correo.adjuntos),
    ]
    return "\n".join(p for p in partes if p)[:20000]


class ModeloML:
    def __init__(self, ruta: Path = RUTA_MODELO) -> None:
        self.ruta = ruta
        self.pipeline = None
        self.meta: dict = {}
        self._mtime: float | None = None
        self._avisado = False
        self.recargar()

    def recargar(self) -> None:
        if not SKLEARN_DISPONIBLE or not self.ruta.exists():
            self.pipeline, self.meta, self._mtime = None, {}, None
            return
        mtime = self.ruta.stat().st_mtime
        if mtime == self._mtime:
            return
        try:
            datos = joblib.load(self.ruta)
            self.pipeline, self.meta, self._mtime = datos["pipeline"], datos["meta"], mtime
        except Exception as error:
            log.error("No se pudo cargar el modelo de IA: %s", error)
            self.pipeline, self.meta = None, {}

    @property
    def disponible(self) -> bool:
        return self.pipeline is not None

    @property
    def degradado(self) -> bool:
        """Se entrenó con embeddings semánticos pero ahora no están: esa parte del modelo da ceros."""
        return bool(self.meta.get("semantica_onnx")) and not semantica.embedder_disponible()

    def predecir(self, texto: str) -> float | None:
        if not self.disponible:
            return None
        if self.degradado and not self._avisado:
            self._avisado = True
            log.warning("El modelo de IA usa embeddings semánticos que no están instalados: precisión reducida. "
                        "Ejecute «python main.py descargar-ia» o reentrene el modelo.")
        try:
            return float(self.pipeline.predict_proba([texto])[0][1])
        except Exception as error:
            log.error("Error del modelo de IA: %s", error)
            return None


_modelos: dict[Path, ModeloML] = {}


def _crear_pipeline(*, con_semantica: bool = True):
    ramas = [
        ("palabras", TfidfVectorizer(strip_accents="unicode", lowercase=True, ngram_range=(1, 2),
                                     min_df=2, max_features=30000, sublinear_tf=True)),
        ("caracteres", TfidfVectorizer(strip_accents="unicode", lowercase=True, analyzer="char_wb",
                                       ngram_range=(3, 5), min_df=2, max_features=40000, sublinear_tf=True)),
    ]
    if con_semantica and semantica.embedder_disponible():
        ramas.append(("semantica", EmbedderSemantico(peso=1.6)))
    return Pipeline([
        ("caracteristicas", FeatureUnion(ramas)),
        ("clasificador", LogisticRegression(max_iter=2000, class_weight="balanced", C=3.5)),
    ])


def entrenar(textos: list[str], etiquetas: list[int], ruta: Path = RUTA_MODELO, *, es_base: bool = False) -> dict:
    """Entrena y guarda el modelo. etiquetas: 1 = phishing, 0 = legítimo."""
    if not SKLEARN_DISPONIBLE:
        raise RuntimeError("scikit-learn no está instalado (pip install scikit-learn)")
    positivos, negativos = sum(etiquetas), len(etiquetas) - sum(etiquetas)
    if positivos < MINIMO_POR_CLASE or negativos < MINIMO_POR_CLASE:
        raise ValueError(
            f"Se necesitan al menos {MINIMO_POR_CLASE} correos confirmados de cada tipo "
            f"(hay {positivos} phishing y {negativos} legítimos)."
        )
    usa_semantica = semantica.embedder_disponible()
    pipeline = _crear_pipeline(con_semantica=usa_semantica)
    pliegues = min(5, positivos, negativos)
    validacion = cross_validate(
        pipeline, textos, etiquetas,
        cv=StratifiedKFold(n_splits=pliegues, shuffle=True, random_state=42),
        scoring=("accuracy", "precision", "recall", "f1"),
    )
    pipeline.fit(textos, etiquetas)
    meta = {
        "entrenado_en": datetime.now().isoformat(timespec="seconds"),
        "muestras": len(textos),
        "phishing": positivos,
        "legitimos": negativos,
        "exactitud": round(float(validacion["test_accuracy"].mean()), 3),
        "precision": round(float(validacion["test_precision"].mean()), 3),
        "sensibilidad": round(float(validacion["test_recall"].mean()), 3),
        "f1": round(float(validacion["test_f1"].mean()), 3),
        "pliegues": pliegues,
        "semantica_onnx": usa_semantica,
        "es_base": es_base,
    }
    ruta.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"pipeline": pipeline, "meta": meta}, ruta)
    # Invalidar caché si existía
    if ruta in _modelos:
        _modelos[ruta].recargar()
    return meta


def entrenar_base(ruta: Path = RUTA_MODELO_BASE) -> dict:
    """Entrena el modelo base bilingüe (Día 1) con el corpus curado ES/EN."""
    textos = [t for t, _ in CORPUS_BASE]
    etiquetas = [y for _, y in CORPUS_BASE]
    return entrenar(textos, etiquetas, ruta=ruta, es_base=True)


def modelo_cacheado(ruta: Path = RUTA_MODELO, *, permitir_base: bool = True) -> ModeloML | None:
    """Modelo cargado en memoria; si aún no existe el personalizado, usa el modelo base Día 1."""
    if not SKLEARN_DISPONIBLE:
        return None
    objetivo = ruta
    if not ruta.exists() and permitir_base:
        if not RUTA_MODELO_BASE.exists():
            try:
                entrenar_base(RUTA_MODELO_BASE)
            except Exception as error:
                log.warning("No se pudo inicializar el modelo base Día 1: %s", error)
                return None
        objetivo = RUTA_MODELO_BASE
        # El modelo base es pequeño: si no coincide con lo instalado (con o sin embeddings), se rehace
        meta_base = ModeloML(RUTA_MODELO_BASE).meta
        if bool(meta_base.get("semantica_onnx")) != semantica.embedder_disponible():
            try:
                entrenar_base(RUTA_MODELO_BASE)
            except Exception as error:
                log.warning("No se pudo reajustar el modelo base Día 1: %s", error)

    modelo = _modelos.get(objetivo)
    if modelo is None:
        modelo = _modelos[objetivo] = ModeloML(objetivo)
    else:
        modelo.recargar()
    return modelo if modelo.disponible else None


def info_modelo(ruta: Path = RUTA_MODELO, *, incluir_base: bool = True) -> dict | None:
    for candidato in (ruta, RUTA_MODELO_BASE if incluir_base else None):
        if candidato is None:
            continue
        modelo = ModeloML(candidato)
        if modelo.disponible:
            return {**modelo.meta, "degradado": modelo.degradado}
    return None
