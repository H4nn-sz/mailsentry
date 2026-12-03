"""Ataques típicos de una prueba de penetración contra el panel y la API."""

from __future__ import annotations

import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("MAILSENTRY_IA_ASYNC", "0")

from mailsentry import db  # noqa: E402
from mailsentry.config import Config, guardar_variable_env  # noqa: E402
from mailsentry.web import crear_app  # noqa: E402
from mailsentry.web import seguridad  # noqa: E402
from mailsentry.web.rutas_auth import _destino_seguro, validar_password  # noqa: E402

CLAVE = "Frase-segura-de-prueba-2026"


class TestSeguridad(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        os.environ["MAILSENTRY_TOKEN_SEG"] = "token-seguridad-" + "x" * 32
        cls.config = Config(db_url=f"sqlite:///{Path(cls.tmp.name, 'seg.db').as_posix()}", secret_key="s" * 64,
                            peso_ml=0, api_token_env="MAILSENTRY_TOKEN_SEG")
        cls.app = crear_app(cls.config)
        cls.app.config["TESTING"] = True

    @classmethod
    def tearDownClass(cls):
        db._motor.dispose()
        cls.tmp.cleanup()

    def setUp(self):
        for lim in (seguridad.limitador, seguridad.limitador_usuario, seguridad.limitador_api):
            lim._fallos.clear()

    def _csrf(self, cliente, ruta, **kw):
        html = cliente.get(ruta, **kw).get_data(as_text=True)
        return re.search(r'name="_csrf" value="([^"]+)"', html).group(1)

    def _admin(self):
        """Crea el administrador (una vez) y devuelve un cliente con la sesión iniciada."""
        c = self.app.test_client()
        if c.get("/ingresar").status_code == 302:  # aún no hay usuarios
            token = self._csrf(c, "/configuracion-inicial")
            c.post("/configuracion-inicial", data={"_csrf": token, "usuario": "admin", "nombre": "Admin",
                                                   "password": CLAVE, "confirmacion": CLAVE})
            return c
        token = self._csrf(c, "/ingresar")
        c.post("/ingresar", data={"_csrf": token, "usuario": "admin", "password": CLAVE})
        return c

    # ---------------------------------------------------------------- autenticación
    def test_a_primer_admin_solo_desde_el_propio_equipo(self):
        remoto = self.app.test_client()
        r = remoto.get("/configuracion-inicial", environ_base={"REMOTE_ADDR": "203.0.113.9"})
        self.assertEqual(r.status_code, 403)
        r = remoto.post("/configuracion-inicial", environ_base={"REMOTE_ADDR": "203.0.113.9"},
                        data={"usuario": "intruso", "password": CLAVE, "confirmacion": CLAVE})
        self.assertIn(r.status_code, (400, 403))
        self._admin()  # desde 127.0.0.1 sí

    def test_redireccion_abierta_tras_login(self):
        with self.app.test_request_context():
            for malo in ("//evil.com", "/\\evil.com", "https://evil.com", "/\\/evil.com", "/\tevil.com"):
                self.assertFalse(_destino_seguro(malo).startswith(("//", "/\\", "http")), malo)
            self.assertEqual(_destino_seguro("/correos?veredicto=phishing"), "/correos?veredicto=phishing")

    def test_bloqueo_por_cuenta_aunque_cambie_la_ip(self):
        self._admin()
        for i in range(10):
            c = self.app.test_client()
            ip = {"REMOTE_ADDR": f"127.0.0.{i + 2}"}
            token = self._csrf(c, "/ingresar", environ_base=ip)
            c.post("/ingresar", data={"_csrf": token, "usuario": "admin", "password": "incorrecta-123"},
                   environ_base=ip)
        c = self.app.test_client()
        ip = {"REMOTE_ADDR": "127.0.0.50"}
        token = self._csrf(c, "/ingresar", environ_base=ip)
        r = c.post("/ingresar", data={"_csrf": token, "usuario": "admin", "password": CLAVE}, environ_base=ip)
        self.assertEqual(r.status_code, 429)  # ni con la clave correcta mientras dure el bloqueo

    def test_cambio_de_clave_cierra_las_otras_sesiones(self):
        from mailsentry.db import Usuario
        from werkzeug.security import generate_password_hash

        c = self._admin()
        self.assertEqual(c.get("/correos").status_code, 200)
        with db.sesion() as s:
            u = s.query(Usuario).filter_by(usuario="admin").one()
            original = u.password_hash
            u.password_hash = generate_password_hash("Otra-frase-segura-2026")
            s.commit()
        try:
            self.assertEqual(c.get("/correos").status_code, 302)  # la sesión robada ya no sirve
        finally:
            with db.sesion() as s:
                s.query(Usuario).filter_by(usuario="admin").one().password_hash = original
                s.commit()

    def test_contrasenas_debiles(self):
        self.assertIsNotNone(validar_password("1234567890", "1234567890"))
        self.assertIsNotNone(validar_password("aaaaaaaaaaaa", "aaaaaaaaaaaa"))
        self.assertIsNotNone(validar_password("x" * 300, "x" * 300))
        self.assertIsNone(validar_password(CLAVE, CLAVE))

    # ---------------------------------------------------------------- navegador
    def test_cabeceras_de_seguridad(self):
        r = self.app.test_client().get("/ingresar")
        csp = r.headers["Content-Security-Policy"]
        for directiva in ("frame-ancestors 'none'", "object-src 'none'", "base-uri 'self'", "script-src 'self'"):
            self.assertIn(directiva, csp)
        self.assertEqual(r.headers["X-Frame-Options"], "DENY")
        self.assertEqual(r.headers["Cache-Control"], "no-store")
        self.assertIn("HttpOnly", self._admin().get("/").headers.get("Set-Cookie", "HttpOnly"))

    def test_csrf_obligatorio(self):
        c = self._admin()
        self.assertEqual(c.post("/listas", data={"tipo": "permitido", "valor": "malo.com"}).status_code, 400)
        self.assertEqual(c.post("/asistente/preguntar", json={"pregunta": "x"}).status_code, 400)
        self.assertEqual(c.post("/salir").status_code, 400)

    def test_csv_sin_inyeccion_de_formulas(self):
        from mailsentry.web.rutas_panel import _celda_segura

        self.assertEqual(_celda_segura('=HYPERLINK("http://evil","x")'), '\'=HYPERLINK("http://evil","x")')
        self.assertEqual(_celda_segura("@SUM(A1)"), "'@SUM(A1)")
        self.assertEqual(_celda_segura("Factura 123"), "Factura 123")
        self.assertEqual(_celda_segura(42), 42)

    # ---------------------------------------------------------------- servidor
    def test_env_sin_inyeccion_de_variables(self):
        tmp = Path(self.tmp.name)
        with self.assertRaises(ValueError):
            guardar_variable_env("VT_API_KEY", "abc\nMAILSENTRY_DB_URL=postgresql://atacante", tmp)
        with self.assertRaises(ValueError):
            guardar_variable_env("X=Y", "valor", tmp)
        self.assertFalse((tmp / ".env").exists())

    def test_webhook_no_puede_apuntar_a_la_red_interna(self):
        c = self._admin()
        token = self._csrf(c, "/buzones")
        for interna in ("https://169.254.169.254/latest/meta-data/", "https://10.0.0.5/hook",
                        "https://192.168.1.1/x", "http://intranet.local/x"):
            c.post("/alertas/guardar", data={"_csrf": token, "webhook_url": interna, "nivel": "alto"})
            with db.sesion() as s:
                self.assertNotEqual(db.leer_ajustes(s).get("webhook_url"), interna, interna)
        self.assertFalse(seguridad.direccion_publica("https://127.0.0.1/x"))

    def test_api_bloquea_fuerza_bruta_del_token(self):
        api = self.app.test_client()
        for _ in range(20):
            self.assertEqual(api.get("/api/v1/estadisticas", headers={"Authorization": "Bearer malo"}).status_code, 401)
        r = api.get("/api/v1/estadisticas", headers={"Authorization": f"Bearer {os.environ['MAILSENTRY_TOKEN_SEG']}"})
        self.assertEqual(r.status_code, 429)

    def test_asistente_limita_consultas_por_usuario(self):
        c = self._admin()
        token = self._csrf(c, "/buzones")
        with mock.patch.object(seguridad.limitador_asistente, "maximo", 2):
            seguridad.limitador_asistente._fallos.clear()
            codigos = [c.post("/asistente/preguntar", headers={"X-CSRF-Token": token},
                              json={"pregunta": "hola", "motor": "reglas"}).status_code for _ in range(3)]
        self.assertEqual(codigos, [200, 200, 429])

    def test_excel_bomba_de_descompresion(self):
        import io
        import zipfile

        from mailsentry.importar import leer

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("xl/bomba.xml", b"0" * (60 * 1024 * 1024))
        with self.assertRaises(ValueError):
            leer("personal.xlsx", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
