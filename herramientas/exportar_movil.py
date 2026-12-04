"""Genera los datos de amenazas de la app Android a partir del motor de Python.

Así la revisión sin conexión del celular usa las mismas marcas, acortadores, dominios de hosting
abusados, extensiones peligrosas y TLD de riesgo que el servidor. Ejecutar tras cambiar datos.py:

    .venv\\Scripts\\python.exe herramientas\\exportar_movil.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))

from mailsentry.deteccion import datos  # noqa: E402

DESTINO = RAIZ / "movil/app/src/main/java/pe/mailsentry/mobile/dominio/DatosAmenazas.kt"


def _kt(texto: str) -> str:
    return json.dumps(texto, ensure_ascii=False).replace("$", "\\$")


def _conjunto(nombre: str, valores) -> str:
    elementos = ",\n        ".join(_kt(v) for v in sorted(valores))
    return f"    val {nombre}: Set<String> = setOf(\n        {elementos},\n    )\n"


def main() -> None:
    marcas = []
    for nombre, info in datos.MARCAS.items():
        dominios = ", ".join(_kt(d) for d in info["dominios"])
        # Palabras sueltas para detectar la marca dentro de un dominio ajeno (viabcp-seguro.xyz)
        claves = sorted({p.replace(" ", "") for p in info["patrones"] if len(p.replace(" ", "")) >= 3})
        palabras = ", ".join(_kt(p) for p in claves)
        marcas.append(f"        Marca({_kt(nombre)}, setOf({dominios}), setOf({palabras})),")
    texto = (
        "// ARCHIVO GENERADO por herramientas/exportar_movil.py desde mailsentry/deteccion/datos.py.\n"
        "// No lo edite a mano: cambie datos.py y vuelva a ejecutar el script.\n"
        "package pe.mailsentry.mobile.dominio\n\n"
        "data class Marca(val nombre: String, val dominios: Set<String>, val palabras: Set<String>)\n\n"
        "object DatosAmenazas {\n"
        "    val MARCAS: List<Marca> = listOf(\n" + "\n".join(marcas) + "\n    )\n\n"
        + _conjunto("ACORTADORES", datos.ACORTADORES) + "\n"
        + _conjunto("HOSTING_ABUSADO", datos.HOSTING_ABUSADO) + "\n"
        + _conjunto("TLD_SOSPECHOSOS", datos.TLD_SOSPECHOSOS) + "\n"
        + _conjunto("PALABRAS_CLAVE_DOMINIO", datos.PALABRAS_CLAVE_DOMINIO) + "\n"
        + _conjunto("SUFIJOS_DOBLES", datos.SUFIJOS_DOBLES) + "\n"
        + _conjunto("EXT_EJECUTABLES", datos.EXT_EJECUTABLES) + "\n"
        + _conjunto("EXT_MACROS", datos.EXT_MACROS) + "\n"
        + _conjunto("EXT_IMAGEN_DISCO", datos.EXT_IMAGEN_DISCO) + "\n"
        + _conjunto("EXT_HTML", datos.EXT_HTML) + "\n"
        + _conjunto("EXT_DOCUMENTO", datos.EXT_DOCUMENTO)
        + "}\n"
    )
    DESTINO.parent.mkdir(parents=True, exist_ok=True)
    DESTINO.write_text(texto, encoding="utf-8")
    print(f"Escrito {DESTINO.relative_to(RAIZ)} ({len(datos.MARCAS)} marcas)")


if __name__ == "__main__":
    main()
