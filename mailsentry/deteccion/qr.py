"""Decodificador de códigos QR en imágenes para detección de quishing.

Permite extraer URLs ocultas dentro de imágenes adjuntas o pegadas por el usuario.
Requiere pyzbar (opcional). Si no está disponible, el sistema continúa funcionando
sin arrojar errores.
"""

from __future__ import annotations

import io
import logging

log = logging.getLogger(__name__)
# Solo formatos comunes: los raros (XBM, MSP, EPS, TIFF, JPEG 2000…) no se usan para enviar códigos QR y sus
# lectores son los que más fallos de seguridad tienen
FORMATOS = ("PNG", "JPEG", "GIF", "WEBP", "BMP")

try:
    from PIL import Image
    from pyzbar.pyzbar import decode as pyzbar_decode
    PYZBAR_DISPONIBLE = True
except (ImportError, Exception):
    PYZBAR_DISPONIBLE = False


def decodificar_imagen(datos_imagen: bytes) -> list[str]:
    """Extrae textos o datos contenidos en códigos QR presentes en una imagen."""
    if not PYZBAR_DISPONIBLE or not datos_imagen:
        return []
    try:
        from PIL import Image
        Image.MAX_IMAGE_PIXELS = 20_000_000
        img = Image.open(io.BytesIO(datos_imagen), formats=FORMATOS)
        img.verify()
        img = Image.open(io.BytesIO(datos_imagen), formats=FORMATOS)
        if img.width * img.height > 20_000_000:
            return []
        if img.mode not in ("L", "RGB"):
            img = img.convert("RGB")
        
        hallazgos = pyzbar_decode(img)
        textos = []
        for obj in hallazgos:
            try:
                texto = obj.data.decode("utf-8", errors="replace").strip()
                if texto and texto not in textos:
                    textos.append(texto)
            except Exception:
                continue
        return textos
    except Exception as error:
        log.debug("No se pudo decodificar QR en imagen: %s", error)
        return []


def extraer_urls_qr(datos_imagen: bytes) -> list[str]:
    """Devuelve las URLs válidas encontradas en códigos QR dentro de los bytes de una imagen."""
    textos = decodificar_imagen(datos_imagen)
    urls = []
    for t in textos:
        limpio = t.strip()
        if limpio.lower().startswith(("http://", "https://")):
            urls.append(limpio)
        elif "." in limpio and not limpio.startswith(("@", "mailto:")) and "/" in limpio:
            urls.append("https://" + limpio)
    return urls
