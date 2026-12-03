"""Pruebas del verificador de enlaces, decodificación QR y endpoints relacionados."""

from __future__ import annotations

import io
import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("MAILSENTRY_IA_ASYNC", "0")

from mailsentry import db
from mailsentry.config import Config
from mailsentry.deteccion.contexto import Contexto
from mailsentry.deteccion.qr import PYZBAR_DISPONIBLE, decodificar_imagen, extraer_urls_qr
from mailsentry.verificador import extraer_urls_de_texto, normalizar_url, verificar_enlace
from mailsentry.web import crear_app
from tests import casos


class TestVerificador(unittest.TestCase):
    def setUp(self):
        self.ctx = Contexto(
            dominios_propios={casos.D},
            umbral_sospechoso=35,
            umbral_phishing=65,
        )

    def test_url_oficial_banco(self):
        res = verificar_enlace("https://www.viabcp.com/personas", self.ctx)
        self.assertEqual(res.veredicto, "legitimo")
        self.assertTrue(res.es_oficial)
        self.assertEqual(res.marca, "BCP")
        self.assertLess(res.puntaje, 35)

    def test_url_oficial_youtube_google(self):
        res = verificar_enlace("https://www.youtube.com/", self.ctx)
        self.assertEqual(res.veredicto, "legitimo")
        self.assertTrue(res.es_oficial)
        self.assertEqual(res.marca, "Google")
        self.assertEqual(res.puntaje, 0)
        self.assertIn("Sitio oficial verificado de Google", res.resumen)

    def test_url_suplantacion_banco(self):
        res = verificar_enlace("https://viabcp-banca-segura.xyz/login", self.ctx)
        self.assertEqual(res.veredicto, "phishing")
        self.assertEqual(res.marca, "BCP")
        self.assertGreaterEqual(res.puntaje, 65)
        codigos = [i["codigo"] for i in res.indicadores]
        self.assertIn("URL_SIMILAR_MARCA", codigos)

    def test_url_dominio_propio(self):
        res = verificar_enlace(f"https://intranet.{casos.D}/login", self.ctx)
        self.assertEqual(res.veredicto, "legitimo")
        self.assertTrue(res.es_propio)
        self.assertLess(res.puntaje, 35)

    def test_url_ip_con_puerto(self):
        res = verificar_enlace("http://198.51.100.1:8080/secure/login", self.ctx)
        self.assertIn(res.veredicto, ("sospechoso", "phishing"))
        codigos = [i["codigo"] for i in res.indicadores]
        self.assertIn("URL_IP", codigos)
        self.assertIn("URL_PUERTO", codigos)

    def test_url_ip_privada(self):
        res = verificar_enlace("http://192.168.1.1/admin", self.ctx)
        self.assertIn(res.veredicto, ("sospechoso", "phishing"))
        codigos = [i["codigo"] for i in res.indicadores]
        self.assertIn("URL_IP", codigos)
        self.assertIn("URL_IP_PRIVADA", codigos)

    def test_url_datos(self):
        res = verificar_enlace("data:text/html;base64,PGh0bWw+PGZvcm0+PC9mb3JtPjwvaHRtbD4=", self.ctx)
        self.assertEqual(res.veredicto, "phishing")
        self.assertEqual(res.categoria, "credenciales")

    def test_casos_suplantacion_steam(self):
        for url in (
            "https://steamcommunity-security.com",
            "https://steam-verify-account.net",
            "https://steamcommunity-gift.com",
        ):
            with self.subTest(url=url):
                res = verificar_enlace(url, self.ctx)
                self.assertEqual(res.veredicto, "phishing")
                self.assertEqual(res.marca, "Steam")
                self.assertGreaterEqual(res.puntaje, 65)
                self.assertIn("RIESGO ALTO", res.resumen)

    def test_homografo_unicode_y_punycode(self):
        # Homógrafo con caracteres cirílicos idénticos a los latinos
        res_cirilico = verificar_enlace("https://\u0455t\u0435\u0430m\u0441\u043emmunity.com", self.ctx)
        self.assertEqual(res_cirilico.veredicto, "phishing")
        self.assertEqual(res_cirilico.marca, "Steam")
        self.assertGreaterEqual(res_cirilico.puntaje, 65)
        codigos_c = [i["codigo"] for i in res_cirilico.indicadores]
        self.assertIn("URL_HOMOGRAFO_MARCA", codigos_c)

        # Punycode que imita a marca
        res_puny = verificar_enlace("https://www.xn--steamcommunit-e4a.com", self.ctx)
        self.assertEqual(res_puny.veredicto, "phishing")
        self.assertEqual(res_puny.marca, "Steam")
        self.assertGreaterEqual(res_puny.puntaje, 65)

    def test_steam_oficial(self):
        for url in ("https://steamcommunity.com", "https://store.steampowered.com/app/10"):
            with self.subTest(url=url):
                res = verificar_enlace(url, self.ctx)
                self.assertEqual(res.veredicto, "legitimo")
                self.assertTrue(res.es_oficial)
                self.assertEqual(res.marca, "Steam")
                self.assertLess(res.puntaje, 35)
                self.assertIn("Sitio oficial verificado", res.resumen)

    def test_dominio_sin_indicadores_disclaimer(self):
        res = verificar_enlace("https://wikipedia.org", self.ctx)
        self.assertEqual(res.veredicto, "legitimo")
        self.assertFalse(res.es_oficial)
        self.assertIn("Sin indicadores detectados", res.resumen)
        self.assertIn("No garantiza", res.resumen)

    def test_dominio_riesgo_medio_keywords(self):
        res = verificar_enlace("https://secure-verify-update.org", self.ctx)
        self.assertEqual(res.veredicto, "sospechoso")
        self.assertEqual(res.nivel, "medio")
        self.assertIn("RIESGO MEDIO", res.resumen)

    def test_extraer_urls_de_texto(self):
        texto = "Por favor ingrese a https://portal.ejemplo.pe/pago o también a www.bcp.com.pe para validar."
        urls = extraer_urls_de_texto(texto)
        self.assertEqual(len(urls), 2)
        self.assertIn("https://portal.ejemplo.pe/pago", urls)
        self.assertIn("https://www.bcp.com.pe", urls)

    def test_normalizar_url(self):
        self.assertEqual(normalizar_url("viabcp.com"), "https://viabcp.com")
        self.assertEqual(normalizar_url("http://prueba.pe"), "http://prueba.pe")
        self.assertEqual(normalizar_url(""), "")


class TestQR(unittest.TestCase):
    def test_modulo_qr_importacion(self):
        # Asegurar que el módulo qr no falle aún si no hay imagen
        res = decodificar_imagen(b"")
        self.assertEqual(res, [])
        urls = extraer_urls_qr(b"")
        self.assertEqual(urls, [])

    @unittest.skipUnless(PYZBAR_DISPONIBLE, "pyzbar no está instalado")
    def test_deteccion_qr_real(self):
        # Crear un QR sintético en memoria para probar decodificación
        from PIL import Image

        # Imagen simple que no tiene QR
        img = Image.new("RGB", (100, 100), color=(255, 255, 255))
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        self.assertEqual(decodificar_imagen(buf.getvalue()), [])


class TestWebVerificador(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        os.environ["MAILSENTRY_TOKEN_PRUEBA_VERIF"] = "token-secreto-123"
        cls.config = Config(
            db_url=f"sqlite:///{Path(cls.tmp.name, 'web_verif.db').as_posix()}",
            secret_key="x" * 32,
            dominios_propios=[casos.D],
            peso_ml=0,
            api_token_env="MAILSENTRY_TOKEN_PRUEBA_VERIF",
        )
        cls.app = crear_app(cls.config)
        cls.app.config["TESTING"] = True

    @classmethod
    def tearDownClass(cls):
        db._motor.dispose()
        cls.tmp.cleanup()

    def test_manifest_pwa(self):
        c = self.app.test_client()
        r = c.get("/manifest.json")
        self.assertEqual(r.status_code, 200)
        datos = json.loads(r.get_data(as_text=True))
        r.close()
        self.assertEqual(datos["name"], "MailSentry")
        self.assertEqual(datos["display"], "standalone")

    def test_sw_pwa(self):
        c = self.app.test_client()
        r = c.get("/sw.js")
        self.assertEqual(r.status_code, 200)
        self.assertIn("javascript", r.headers["Content-Type"])
        self.assertEqual(r.headers.get("Service-Worker-Allowed"), "/")
        r.close()

    def test_api_verificar_url(self):
        c = self.app.test_client()
        headers = {"Authorization": "Bearer token-secreto-123"}
        r = c.post("/api/v1/verificar", json={"url": "https://www.viabcp.com"}, headers=headers)
        self.assertEqual(r.status_code, 200)
        datos = r.get_json()
        self.assertEqual(datos["veredicto"], "legitimo")
        self.assertTrue(datos["es_oficial"])

    def test_api_verificar_phishing(self):
        c = self.app.test_client()
        headers = {"Authorization": "Bearer token-secreto-123"}
        r = c.post("/api/v1/verificar", json={"url": "https://viabcp-clave-digital.xyz"}, headers=headers)
        self.assertEqual(r.status_code, 200)
        datos = r.get_json()
        self.assertEqual(datos["veredicto"], "phishing")
        self.assertEqual(datos["marca"], "BCP")

    def test_web_verificar_link_oficial_no_suplanta(self):
        c = self.app.test_client()
        # Crear usuario inicial para autenticar la vista web
        page = c.get("/configuracion-inicial").get_data(as_text=True)
        token = re.search(r'name="_csrf" value="([^"]+)"', page).group(1)
        c.post("/configuracion-inicial", data={
            "_csrf": token, "usuario": "admin", "nombre": "Admin",
            "password": "clave-segura-1234", "confirmacion": "clave-segura-1234",
        })
        page = c.get("/verificar-link").get_data(as_text=True)
        token = re.search(r'name="_csrf" value="([^"]+)"', page).group(1)

        r_ok = c.post("/verificar-link", data={"_csrf": token, "url": "https://www.youtube.com/"})
        self.assertEqual(r_ok.status_code, 200)
        html_ok = r_ok.get_data(as_text=True)
        self.assertIn("Oficial Verificado", html_ok)
        self.assertIn("Marca oficial: <b>Google</b>", html_ok)
        self.assertNotIn("Suplanta a:", html_ok)

        r_bad = c.post("/verificar-link", data={"_csrf": token, "url": "https://viabcp-banca-segura.xyz/login"})
        self.assertEqual(r_bad.status_code, 200)
        html_bad = r_bad.get_data(as_text=True)
        self.assertIn("Suplanta a: <b>BCP</b>", html_bad)


if __name__ == "__main__":
    unittest.main()
