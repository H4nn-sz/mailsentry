"""Capa 2: Memoria vectorial de campañas de phishing confirmadas (RAG local < 20 ms).

Almacena vectores normalizados (float32, 384-dim) en la tabla `correos` y realiza
búsqueda por similitud coseno vectorizada para detectar variantes de ataques previos
(fraude del CEO, facturas falsas, campañas recurrentes).
"""

from __future__ import annotations

import numpy as np
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import Correo
from . import semantica

UMBRAL_SIMILITUD_CAMPANA = 0.85


def buscar_campana_similar(
    s: Session,
    vector: np.ndarray | None,
    *,
    huella_actual: str = "",
    umbral: float = UMBRAL_SIMILITUD_CAMPANA,
    limite_candidatos: int = 2000,
) -> dict | None:
    """Busca el correo de phishing histórico más similar semánticamente al vector dado."""
    if vector is None or vector.size == 0:
        return None

    filas = s.execute(
        select(Correo.id, Correo.asunto, Correo.marca_suplantada, Correo.vector_embedding)
        .where(
            Correo.vector_embedding.is_not(None),
            Correo.huella != huella_actual,
            # Solo phishing confirmado por un analista: si la memoria aprendiera de sus propios
            # veredictos, un falso positivo se repetiría en cada correo parecido
            Correo.etiqueta == "phishing",
        )
        .order_by(Correo.recibido_en.desc())
        .limit(limite_candidatos)
    ).all()

    if not filas:
        return None

    candidatos = []
    vectores = []
    for cid, asunto, marca, blob in filas:
        vec = semantica.bytes_a_vector(blob)
        if vec is not None:
            candidatos.append((cid, asunto, marca))
            vectores.append(vec)

    if not vectores:
        return None

    matriz = np.vstack(vectores)
    similitudes = semantica.similitud_coseno_matriz(matriz, vector)
    idx = int(np.argmax(similitudes))
    mejor_sim = float(similitudes[idx])

    if mejor_sim < umbral:
        return None

    cid, asunto, marca = candidatos[idx]
    return {
        "correo_id": cid,
        "asunto": asunto or "(sin asunto)",
        "marca": marca,
        "similitud": round(mejor_sim, 4),
    }


def indexar_correo(correo: Correo) -> bool:
    """Calcula y asigna el vector_embedding de un Correo si aún no lo tiene."""
    if correo.vector_embedding is not None:
        return False
    texto = (correo.texto or f"{correo.asunto}\n{correo.resumen}").strip()
    if not texto:
        return False
    vec = semantica.codificar(texto)
    if vec is None:
        return False
    correo.vector_embedding = semantica.vector_a_bytes(vec)
    return True
