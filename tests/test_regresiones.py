"""Regresiones de fallos encontrados al revisar las capas de IA y el verificador de enlaces."""

from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mailsentry import ia_worker, verificador  # noqa: E402
from mailsentry.deteccion.dominios import parecido_a_marca  # noqa: E402


class TestRegresiones(unittest.TestCase):
    def test_worker_ia_encola_aunque_unittest_este_importado(self):
        with mock.patch.dict(os.environ, {"MAILSENTRY_IA_ASYNC": "1"}), \
                mock.patch.object(ia_worker.llm, "modelo_activo", return_value="qwen2.5:3b"), \
                mock.patch.object(ia_worker, "_asegurar_worker"), \
                mock.patch.object(ia_worker, "_cola") as cola:
            self.assertTrue(ia_worker.encolar_enriquecimiento(1, 90))
            cola.put_nowait.assert_called_once_with(1)

    def test_palabras_que_contienen_una_marca_no_son_imitacion(self):
        for dominio in ("steamboat.com", "applegate.com"):
            self.assertIsNone(parecido_a_marca(dominio), dominio)

    def test_marca_pegada_a_un_senuelo_si_es_imitacion(self):
        for dominio in ("steamlogin.com", "applesupport-id.com"):
            self.assertIsNotNone(parecido_a_marca(dominio), dominio)

    def test_imagen_con_varios_qr_informa_el_peor(self):
        urls = ["https://google.com", "http://192.168.4.20/login/verify"]
        with mock.patch.object(verificador, "extraer_urls_qr", return_value=urls):
            r = verificador.verificar_enlace(b"imagen", es_qr=True)
        self.assertEqual(r.url_original, urls[1])

    def test_formulario_en_plataforma_compartida_no_se_declara_verificado(self):
        r = verificador.verificar_enlace("https://docs.google.com/forms/d/x")
        self.assertIn("terceros", r.resumen)


if __name__ == "__main__":
    unittest.main()
