"""Pruebas del módulo de telefonía, inspección de prefijos internacionales y detección de Wangiri."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

from werkzeug.security import generate_password_hash

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mailsentry import db
from mailsentry.config import Config
from mailsentry.db import Usuario
from mailsentry.telefonia import (
    bandera_emoji,
    es_posible_numero_telefono,
    inspeccionar_telefono,
)
from mailsentry.web import crear_app



def _huella(uid: int) -> str:
    """Huella de contraseña que exige la sesión (como si el usuario hubiera iniciado sesión)."""
    from mailsentry.db import Usuario
    from mailsentry.web.seguridad import huella_sesion

    with db.sesion() as bd:
        return huella_sesion(bd.get(Usuario, uid).password_hash)

class TestTelefonia(unittest.TestCase):
    def test_bandera_emoji(self):
        self.assertEqual(bandera_emoji("PE"), "🇵🇪")
        self.assertEqual(bandera_emoji("US"), "🇺🇸")
        self.assertEqual(bandera_emoji("ES"), "🇪🇸")
        self.assertEqual(bandera_emoji(""), "🌐")

    def test_es_posible_numero_telefono(self):
        self.assertTrue(es_posible_numero_telefono("+51 987654321"))
        self.assertTrue(es_posible_numero_telefono("987654321"))
        self.assertTrue(es_posible_numero_telefono("+1 (555) 234-5678"))
        self.assertTrue(es_posible_numero_telefono("+234 803 123 4567"))
        self.assertFalse(es_posible_numero_telefono("hola que tal"))
        self.assertFalse(es_posible_numero_telefono("https://ejemplo.com"))
        self.assertFalse(es_posible_numero_telefono("123"))  # Demasiado corto

    def test_numero_peruano_movil(self):
        res = inspeccionar_telefono("+51 987654321")
        self.assertEqual(res.pais_codigo, "PE")
        self.assertIn("Perú", res.pais_nombre)
        self.assertEqual(res.codigo_pais, 51)
        self.assertEqual(res.bandera, "🇵🇪")
        self.assertFalse(res.es_internacional)
        self.assertFalse(res.es_wangiri)
        self.assertEqual(res.veredicto, "seguro")

    def test_numero_peruano_sin_codigo_pais(self):
        # Al omitir '+', debe inferir país predeterminado 'PE'
        res = inspeccionar_telefono("987654321", pais_predeterminado="PE")
        self.assertEqual(res.pais_codigo, "PE")
        self.assertEqual(res.codigo_pais, 51)
        self.assertFalse(res.es_internacional)

    def test_numero_internacional_usa(self):
        # Prefijo +1: Estados Unidos / Canadá
        res = inspeccionar_telefono("+1 202 555 0173")
        self.assertEqual(res.codigo_pais, 1)
        self.assertTrue(res.es_internacional)
        self.assertIn("Estados Unidos", res.pais_nombre)
        self.assertTrue(len(res.explicacion_prefijo) > 0)
        self.assertIn("+1", res.explicacion_prefijo)

    def test_numero_internacional_reino_unido(self):
        # Prefijo +44: Londres, Reino Unido (GB)
        res = inspeccionar_telefono("+44 20 7946 0991")
        self.assertEqual(res.codigo_pais, 44)
        self.assertTrue(res.es_internacional)
        self.assertIn("Reino Unido", res.pais_nombre)
        self.assertIn("+44", res.explicacion_prefijo)

    def test_numero_territorio_fallback_geocoder(self):
        # +44 1481 es Guernsey (GG), no está en PAISES básico pero debe resolverse vía geocoder
        res = inspeccionar_telefono("+44 1481 257257")
        self.assertEqual(res.codigo_pais, 44)
        self.assertEqual(res.pais_codigo, "GG")
        self.assertIn("Guernsey", res.pais_nombre)

    def test_numero_wangiri_nigeria(self):
        # +234: Nigeria (alto riesgo de estafas de WhatsApp y soporte falso)
        res = inspeccionar_telefono("+234 803 123 4567")
        self.assertEqual(res.codigo_pais, 234)
        self.assertTrue(res.es_internacional)
        self.assertTrue(res.es_wangiri)
        self.assertIn(res.veredicto, ("sospechoso", "peligroso"))
        self.assertGreaterEqual(res.puntaje, 50)
        codigos = [i["codigo"] for i in res.indicadores]
        self.assertIn("TEL_WANGIRI_ALTO_RIESGO", codigos)

    def test_numero_wangiri_isla_ascension(self):
        # +247: Isla Ascensión (satélite clásico Wangiri)
        res = inspeccionar_telefono("+247 12345")
        self.assertEqual(res.codigo_pais, 247)
        self.assertTrue(res.es_wangiri)
        self.assertGreaterEqual(res.puntaje, 60)

    def test_numero_invalido(self):
        res = inspeccionar_telefono("+999 12345678")
        self.assertFalse(res.es_valido)
        self.assertGreater(res.puntaje, 0)


class TestTelefoniaWebYApi(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        os.environ["MAILSENTRY_TOKEN_PRUEBA_TEL"] = "token-secreto-tel-123"
        cls.config = Config(
            db_url=f"sqlite:///{Path(cls.tmp.name, 'web_tel.db').as_posix()}",
            secret_key="x" * 32,
            peso_ml=0,
            api_token_env="MAILSENTRY_TOKEN_PRUEBA_TEL",
        )
        cls.app = crear_app(cls.config)
        cls.app.config["TESTING"] = True
        cls.headers = {"Authorization": "Bearer token-secreto-tel-123"}

        with db.sesion() as s:
            u = Usuario(
                usuario="lector_tel",
                nombre="Lector Telefonia",
                rol="lector",
                password_hash=generate_password_hash("clave123"),
            )
            s.add(u)
            s.commit()
            cls.usuario_id = u.id

    @classmethod
    def tearDownClass(cls):
        db._motor.dispose()
        cls.tmp.cleanup()

    def test_api_verificar_telefono_json(self):
        c = self.app.test_client()
        res = c.post(
            "/api/v1/verificar-telefono",
            data=json.dumps({"numero": "+234 803 123 4567"}),
            content_type="application/json",
            headers=self.headers,
        )
        self.assertEqual(res.status_code, 200)
        datos = json.loads(res.get_data(as_text=True))
        self.assertEqual(datos["codigo_pais"], 234)
        self.assertTrue(datos["es_wangiri"])
        self.assertTrue(datos["es_internacional"])
        self.assertIn(datos["veredicto"], ("sospechoso", "peligroso"))

    def test_api_verificar_telefono_param_invalido(self):
        c = self.app.test_client()
        res = c.post(
            "/api/v1/verificar-telefono",
            data=json.dumps({}),
            content_type="application/json",
            headers=self.headers,
        )
        self.assertEqual(res.status_code, 400)

    def test_ruta_web_verificar_link_con_telefono(self):
        # Simula petición PWA Web Share Target compartiendo un número telefónico
        c = self.app.test_client()
        with c.session_transaction() as sess:
            sess["uid"] = self.usuario_id
            sess["pwv"] = _huella(self.usuario_id)
        res = c.get("/verificar-link?text=+2348031234567")
        self.assertEqual(res.status_code, 200)
        cuerpo = res.get_data(as_text=True)
        self.assertIn("Nigeria", cuerpo)
        self.assertIn("Wangiri", cuerpo)


if __name__ == "__main__":
    unittest.main()
