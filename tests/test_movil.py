"""Vinculación de la app MailSentry Mobile: código QR de un solo uso, token con huella y revocación."""

from __future__ import annotations

import io
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("MAILSENTRY_IA_ASYNC", "0")

from mailsentry import db, movil  # noqa: E402
from mailsentry.config import Config  # noqa: E402
from mailsentry.db import Dispositivo  # noqa: E402
from mailsentry.web import crear_app  # noqa: E402

CLAVE = "clave-de-prueba-1234"


class TestMovil(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.config = Config(db_url=f"sqlite:///{Path(cls.tmp.name, 'movil.db').as_posix()}", secret_key="y" * 32,
                            peso_ml=0, api_token_env="MAILSENTRY_TOKEN_NO_EXISTE")
        cls.app = crear_app(cls.config)
        cls.app.config["TESTING"] = True

    @classmethod
    def tearDownClass(cls):
        db._motor.dispose()
        cls.tmp.cleanup()

    def _csrf(self, c, ruta):
        return re.search(r'name="_csrf" value="([^"]+)"', c.get(ruta).get_data(as_text=True)).group(1)

    def test_vincular_usar_y_revocar(self):
        c = self.app.test_client()
        token = self._csrf(c, "/configuracion-inicial")
        c.post("/configuracion-inicial", data={"_csrf": token, "usuario": "admin", "nombre": "Admin",
                                                "password": CLAVE, "confirmacion": CLAVE})
        token = self._csrf(c, "/celulares")

        # Dirección no válida: no se crea nada
        r = c.post("/celulares/vincular", data={"_csrf": token, "nombre": "x", "servidor": "javascript:alert(1)"},
                   follow_redirects=True)
        self.assertIn("Escriba la dirección", r.get_data(as_text=True))

        r = c.post("/celulares/vincular", data={"_csrf": token, "nombre": "Celular de gerencia",
                                                 "servidor": "http://192.168.1.20:8050"})
        html = r.get_data(as_text=True)
        self.assertIn("<svg", html)
        self.assertEqual(r.headers.get("Cache-Control"), "no-store")
        llave = re.search(r"(msm_[A-Za-z0-9_\-]{40,})", html).group(1)
        with db.sesion() as s:
            d = s.query(Dispositivo).one()
            self.assertEqual(d.token_hash, movil.huella(llave))  # en la base solo queda la huella
            self.assertNotIn(llave, d.token_hash)

        # La llave aparece una sola vez: al volver a la página ya no está
        self.assertNotIn(llave, c.get("/celulares").get_data(as_text=True))

        api = self.app.test_client()
        cab = {"Authorization": f"Bearer {llave}"}
        self.assertEqual(api.get("/api/v1/yo").status_code, 401)
        yo = api.get("/api/v1/yo", headers=cab).get_json()
        self.assertEqual(yo["dispositivo"]["nombre"], "Celular de gerencia")
        self.assertIn("defender", yo["motores"])
        self.assertEqual(api.get("/api/v1/amenazas", headers=cab).get_json(), {"correos": []})
        self.assertEqual(api.get("/api/v1/amenazas?dias=abc", headers=cab).status_code, 400)

        # Antivirus desde el celular
        from mailsentry import antivirus as av

        with mock.patch.object(av, "escanear_defender", return_value=av.Hallazgo(av.DEFENDER, "limpio")):
            r = api.post("/api/v1/antivirus", headers=cab, content_type="multipart/form-data",
                         data={"archivo": (io.BytesIO(b"MZ" + b"\0" * 100), "foto.jpg")})
        self.assertEqual(r.get_json()["veredicto"], "peligroso")

        # Asistente sin IA
        r = api.post("/api/v1/asistente", headers=cab, json={"pregunta": "¿qué es el phishing?", "ia": False})
        self.assertTrue(r.get_json()["respuesta"])

        # Directorio telefónico de la empresa: confiable desde el panel, estafa reportada desde el celular
        r = c.post("/celulares/numeros", data={"_csrf": token, "numero": "987 654 321", "nombre": "Gerencia",
                                                "tipo": "confiable"}, follow_redirects=True)
        self.assertIn("+51987654321", r.get_data(as_text=True))
        self.assertIn("Escriba un número válido", c.post("/celulares/numeros", data={
            "_csrf": token, "numero": "hola", "tipo": "estafa"}, follow_redirects=True).get_data(as_text=True))

        tel = api.post("/api/v1/verificar-telefono", headers=cab, json={"numero": "+51 987 654 321"}).get_json()
        self.assertEqual(tel["empresa"]["nombre"], "Gerencia")
        self.assertEqual(tel["veredicto"], "seguro")

        r1 = api.post("/api/v1/telefonos/reportar", headers=cab, json={"numero": "+51 912 345 678", "motivo": "Falso BCP"})
        self.assertEqual(r1.get_json(), {"numero": "+51912345678", "tipo": "estafa", "nombre": "Falso BCP",
                                         "reportes": 1, "bloquear": False})
        r2 = api.post("/api/v1/telefonos/reportar", headers=cab, json={"numero": "912345678"}).get_json()
        self.assertEqual((r2["reportes"], r2["bloquear"]), (1, False))  # la misma persona cuenta una sola vez
        with db.sesion() as s:
            n = movil.reportar_numero(s, "912345678", "", "otra persona", reportante="usuario:99")
            self.assertTrue(movil.numero_a_dict(n)["bloquear"])  # segunda persona: se rechaza en todos los celulares
            s.commit()
        tel = api.post("/api/v1/verificar-telefono", headers=cab, json={"numero": "912345678"}).get_json()
        self.assertEqual(tel["veredicto"], "peligroso")
        # Un reporte no pisa un número que la empresa marcó como confiable
        self.assertEqual(api.post("/api/v1/telefonos/reportar", headers=cab,
                                  json={"numero": "987654321"}).get_json()["tipo"], "confiable")
        self.assertEqual(api.post("/api/v1/telefonos/reportar", headers=cab, json={"numero": "abc"}).status_code, 400)

        numeros = {n["numero"]: n for n in api.get("/api/v1/telefonos", headers=cab).get_json()["numeros"]}
        self.assertEqual(set(numeros), {"+51987654321", "+51912345678"})
        self.assertIn("Falso BCP", c.get("/celulares").get_data(as_text=True))

        # Desvincular: la llave deja de servir al instante
        with db.sesion() as s:
            dispositivo_id = s.query(Dispositivo).one().id
        c.post(f"/celulares/{dispositivo_id}/revocar", data={"_csrf": token})
        self.assertEqual(api.get("/api/v1/yo", headers=cab).status_code, 401)

    def test_enlace_y_direccion(self):
        enlace = movil.enlace_vinculacion("http://192.168.1.20:8050", "msm_abc")
        self.assertEqual(enlace, "mailsentry://vincular?s=http%3A%2F%2F192.168.1.20%3A8050&t=msm_abc")
        self.assertEqual(movil.url_sugerida("https://seguridad.empresa.pe/celulares", 8050),
                         "https://seguridad.empresa.pe")
        self.assertTrue(movil.url_sugerida("http://127.0.0.1:8050/", 8050).endswith(":8050"))


if __name__ == "__main__":
    unittest.main()
