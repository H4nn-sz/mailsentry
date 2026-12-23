"""Fallos encontrados en la revisión de seguridad de la 1.1.1: cada prueba reproduce uno."""

from __future__ import annotations

import io
import os
import re
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("MAILSENTRY_IA_ASYNC", "0")

from sqlalchemy.exc import OperationalError  # noqa: E402
from werkzeug.security import generate_password_hash  # noqa: E402

from mailsentry import alertas, db, movil, servicio  # noqa: E402
from mailsentry.config import Buzon, Config  # noqa: E402
from mailsentry.db import Correo, Dispositivo, Empleado, EstadoBuzon, Usuario  # noqa: E402
from mailsentry.deteccion import Contexto, analizar  # noqa: E402
from mailsentry.deteccion import adjuntos as capa_adjuntos  # noqa: E402
from mailsentry.deteccion.qr import decodificar_imagen  # noqa: E402
from mailsentry.ingesta import graph, imap, vigilante  # noqa: E402
from mailsentry.parser import parsear  # noqa: E402
from mailsentry.web import crear_app, seguridad  # noqa: E402

CLAVE = "clave-de-prueba-1234"
RECIBIDO = b"Received: from mail.x.com (mail.x.com [203.0.113.7]) by mx.empresa.pe with ESMTPS; Wed, 7 Oct 2026\r\n"


def correo(asunto=b"hola", de=b"a@b.com", cuerpo=b"x", extra=b"") -> bytes:
    return b"From: " + de + b"\r\nTo: x@empresa.pe\r\nSubject: " + asunto + b"\r\n" + extra + b"\r\n" + cuerpo


ANIDADO = b"From: a@b.com\r\nMIME-Version: 1.0\r\n" + b"".join(
    b"Content-Type: multipart/mixed; boundary=b%d\r\n\r\n--b%d\r\n" % (i, i) for i in range(1500))
VENENOS = {
    "anidado": ANIDADO,
    "asunto utf-7": correo(asunto=b"=?utf-7?q?+2AA-?="),
    "cuerpo utf-7": correo(extra=b"Content-Type: text/plain; charset=utf-7\r\n", cuerpo=b"+2AA-"),
    "nombre de adjunto": correo(extra=b"MIME-Version: 1.0\r\nContent-Type: application/pdf\r\n"
                                      b"Content-Disposition: attachment; filename*=utf-16''%00%D8\r\n"),
    "fecha imposible": correo(extra=b"Date: Fri, 31 Dec 9999 23:59:59 -1200\r\n"),
    "fecha muy antigua": correo(extra=b"Date: Mon, 01 Jan 0001 00:00:00 +0000\r\n"),
    "juego de caracteres": correo(extra=b'Content-Type: text/plain; charset="\x00"\r\n'),
    "nulos": correo(asunto=b"a\x00b", cuerpo=b"c\x00d"),
}


def config_en(carpeta: str, nombre: str) -> Config:
    return Config(db_url=f"sqlite:///{Path(carpeta, nombre).as_posix()}", secret_key="s" * 32,
                  dominios_propios=["empresa.pe"], peso_ml=0, defender=False,
                  api_token_env="MAILSENTRY_TOKEN_NO_EXISTE")


class ConBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.config = config_en(self.tmp.name, "prueba.db")
        db.inicializar(self.config.db_url)

    def tearDown(self):
        db._motor.dispose()
        self.tmp.cleanup()


class TestCorreosMalformados(ConBase):
    def test_ninguno_detiene_el_analisis_y_todos_quedan_registrados(self):
        for nombre, crudo in VENENOS.items():
            with self.subTest(nombre), mock.patch.object(servicio.log, "exception"):
                p = servicio.procesar_aislado(crudo, self.config, fuente="imap", buzon="b")
                self.assertTrue(p.nuevo)
                self.assertFalse(servicio.procesar_aislado(crudo, self.config, fuente="imap", buzon="b").nuevo)
                self.assertNotIn("\x00", p.correo.asunto + p.correo.resumen)
                self.assertGreater(p.correo.recibido_en.year, 1989)

    def test_el_ilegible_se_marca_sospechoso(self):
        with mock.patch.object(servicio.log, "exception"):
            p = servicio.procesar_aislado(ANIDADO, self.config, fuente="imap", buzon="b")
        self.assertEqual(p.correo.veredicto, "sospechoso")
        self.assertEqual(p.correo.indicadores[0]["codigo"], "CORREO_ILEGIBLE")

    def test_una_caida_de_la_base_no_descarta_el_correo(self):
        caida = OperationalError("x", {}, Exception("sin conexión"))
        with mock.patch.object(servicio, "procesar", side_effect=caida), self.assertRaises(OperationalError):
            servicio.procesar_aislado(correo(), self.config)

    def _imap(self, mensajes: dict[str, bytes], falla_en: str = ""):
        class Falso:
            capabilities = ()

            def __init__(self, *a, **k): pass
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def login(self, *a): pass
            def select(self, *a, **k): return "OK", [b""]
            def response(self, _): return "OK", [b"7"]

            def uid(self, orden, *a):
                if orden == "SEARCH":
                    return "OK", [" ".join(mensajes).encode()]
                if a[0] == falla_en:
                    raise OSError("se cortó la conexión")
                return "OK", [(b"x", mensajes[a[0]])]
        return mock.patch.object(imap.imaplib, "IMAP4_SSL", Falso)

    def test_la_vigilancia_sigue_con_los_demas_correos_y_buzones(self):
        self.config.buzones = [Buzon(nombre=n, usuario=n, conexion="imap", servidor=n, puerto=993,
                                     password_env="CLAVE_BUZON_PRUEBA") for n in ("uno", "dos")]
        with mock.patch.dict(os.environ, CLAVE_BUZON_PRUEBA="x"), mock.patch.object(servicio.log, "exception"), \
                self._imap({"1": correo(b"primero"), "2": ANIDADO, "3": correo(b"tercero")}):
            resultados = vigilante.revisar_todos(self.config)
        self.assertEqual([r["error"] for r in resultados], [None, None])
        with db.sesion() as s:
            self.assertEqual({c.asunto for c in s.query(Correo)}, {"primero", "(correo ilegible)", "tercero"})
            self.assertEqual({e.ultimo_uid for e in s.query(EstadoBuzon)}, {3})

    def test_un_corte_a_la_mitad_conserva_el_avance(self):
        buzon = Buzon(nombre="uno", usuario="uno", conexion="imap", servidor="uno", puerto=993,
                      password_env="CLAVE_BUZON_PRUEBA")
        mensajes = {"1": correo(b"primero"), "2": correo(b"segundo")}
        with mock.patch.dict(os.environ, CLAVE_BUZON_PRUEBA="x"), mock.patch.object(imap.log, "error"):
            with self._imap(mensajes, falla_en="1"):  # nada procesado: la próxima vez sigue siendo la primera
                self.assertIn("cortó", imap.revisar(buzon, self.config)["error"])
            with db.sesion() as s:
                self.assertIsNone(s.get(EstadoBuzon, "uno").uidvalidity)
            with self._imap(mensajes, falla_en="2"):
                imap.revisar(buzon, self.config)
        with db.sesion() as s:
            estado = s.get(EstadoBuzon, "uno")
            self.assertEqual((estado.ultimo_uid, estado.uidvalidity), (1, 7))

    def test_un_buzon_que_falla_no_impide_revisar_el_siguiente(self):
        self.config.buzones = [Buzon(nombre="uno", usuario="u", conexion="imap"),
                               Buzon(nombre="dos", usuario="d", conexion="graph")]
        bien = {"buzon": "dos", "procesados": 0, "amenazas": 0, "movidos": 0, "error": None}
        with mock.patch.object(imap, "revisar", side_effect=ValueError("x")), \
                mock.patch.object(graph, "revisar", return_value=bien), mock.patch.object(vigilante.log, "exception"):
            r = vigilante.revisar_todos(self.config)
        self.assertEqual([bool(x["error"]) for x in r], [True, False])

    def test_graph_omite_un_mensaje_borrado_y_conserva_el_avance(self):
        buzon = Buzon(nombre="g", usuario="g@empresa.pe", conexion="graph", tenant_id="t", client_id="c",
                      secret_env="SECRETO_PRUEBA", carpeta="inbox")

        def pedir(_b, url, **k):
            if "/messages?" in url:
                return {"value": [{"id": str(i), "receivedDateTime": f"2026-10-0{i}T00:00:00Z"} for i in (1, 2, 3)]}
            if "/1/" in url:
                raise urllib.error.HTTPError(url, 404, "", {}, io.BytesIO())
            if "/3/" in url:
                raise urllib.error.HTTPError(url, 503, "", {}, io.BytesIO())
            return ANIDADO
        with mock.patch.dict(os.environ, SECRETO_PRUEBA="x"), mock.patch.object(graph, "_pedir", pedir), \
                mock.patch.object(servicio.log, "exception"), mock.patch.object(graph.log, "error"):
            r = graph.revisar(buzon, self.config)
        self.assertEqual(r["procesados"], 1)
        with db.sesion() as s:
            self.assertEqual(s.get(EstadoBuzon, "g").cursor_fecha, "2026-10-02T00:00:00Z")


class TestImagenes(unittest.TestCase):
    def test_formatos_raros_se_rechazan_al_instante(self):
        k = b" " * 90
        xbm = (b"#define a_width 1\n#define" + k + b"_height 1\n#define" + k + b"_x_hot 1\n#define" + k
               + b"_y_hot 1" + b"\n" * 90)  # con Pillow 12 ocupaba el programa 16 segundos
        inicio = time.monotonic()
        self.assertEqual(decodificar_imagen(xbm), [])
        self.assertLess(time.monotonic() - inicio, 2)


class TestAutenticacion(unittest.TestCase):
    def _auth(self, cabeceras: bytes, de=b"pagos@proveedor.pe"):
        return parsear(cabeceras + correo(de=de))

    def test_solo_vale_lo_que_comprobo_el_receptor(self):
        ar = b"Authentication-Results: mx.empresa.pe; "
        casos = [
            (RECIBIDO + ar + b"dmarc=pass header.from=proveedor.pe\r\n", True),
            (RECIBIDO + ar + b"spf=pass smtp.mailfrom=x@correo.proveedor.pe\r\n", True),
            (RECIBIDO + ar + b"dkim=pass header.d=proveedor.pe\r\n", True),
            (RECIBIDO + ar + b"spf=pass smtp.mailfrom=malo.com\r\n", False),  # válido, pero de otro dominio
            (RECIBIDO + ar + b"spf=pass smtp.mailfrom=proveedor.pe; dmarc=fail\r\n", False),
            (RECIBIDO + ar + b"spf=pass smtp.mailfrom=malo.com\r\nAuthentication-Results: x; dmarc=pass\r\n", False),
            (RECIBIDO + b"Authentication-Results: mx.google.com; dmarc=pass\r\n", False),  # escrita por el atacante
            (RECIBIDO + b"Received: from a by mx.google.com; x\r\nAuthentication-Results: mx.google.com; dmarc=pass\r\n",
             False),
            (RECIBIDO + ar + b'spf=pass smtp.mailfrom="x; dmarc=pass"@malo.com\r\n', False),
            (RECIBIDO + ar + b"spf=pass (dmarc=pass) smtp.mailfrom=malo.com\r\n", False),
            (b"Authentication-Results: x; dmarc=pass\r\n", False),
            (b"", False),
        ]
        for cabeceras, esperado in casos:
            with self.subTest(cabeceras):
                self.assertIs(self._auth(cabeceras).autenticado, esperado)

    def test_formatos_de_gmail_y_microsoft(self):
        gmail = (b"Received: by 2002:a05:6a10:1234 with SMTP id x; Wed, 7 Oct 2026\r\n"
                 b"Received: from m.proveedor.pe (m.proveedor.pe. [203.0.113.7]) by mx.google.com with ESMTPS id y\r\n"
                 b"Authentication-Results: mx.google.com;\r\n dkim=pass header.i=@proveedor.pe header.s=s;\r\n"
                 b" spf=pass (google.com: domain of a@proveedor.pe designates 203.0.113.7 as permitted sender)"
                 b" smtp.mailfrom=a@proveedor.pe\r\n")
        microsoft = (b"Received: from A.eurprd05.prod.outlook.com (2603::1) by B.eurprd05.prod.outlook.com with HTTPS\r\n"
                     b"Authentication-Results: spf=pass (sender IP is 203.0.113.7) smtp.mailfrom=proveedor.pe; dkim=none"
                     b" (message not signed) header.d=none;dmarc=bestguesspass action=none header.from=proveedor.pe\r\n")
        self.assertTrue(self._auth(gmail).autenticado)
        self.assertTrue(self._auth(microsoft).autenticado)

    def test_permitido_sin_comprobar_no_recibe_confianza(self):
        ctx = Contexto(dominios_propios={"empresa.pe"}, permitidos={"proveedor.pe"})
        fraude = correo(b"Cambio de cuenta bancaria", b"Pagos <pagos@proveedor.pe>",
                        b"Urgente: transfiera hoy a la nueva cuenta bancaria.")
        r = analizar(parsear(fraude), ctx)
        self.assertNotIn("LISTA_PERMITIDA", {i.codigo for i in r.indicadores})
        self.assertNotEqual(r.veredicto, "legitimo")
        bueno = RECIBIDO + b"Authentication-Results: mx.empresa.pe; dmarc=pass\r\n" + fraude
        self.assertIn("LISTA_PERMITIDA", {i.codigo for i in analizar(parsear(bueno), ctx).indicadores})


class TestAdjuntosAnidados(unittest.TestCase):
    def _con_adjuntos(self, *partes: bytes) -> bytes:
        return correo(extra=b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n",
                      cuerpo=b"--b\r\n" + b"\r\n--b\r\n".join(partes) + b"\r\n--b--\r\n")

    def _archivo(self, nombre: bytes, datos: bytes, tipo=b"application/octet-stream") -> bytes:
        return (b"Content-Type: " + tipo + b"\r\nContent-Disposition: attachment; filename=" + nombre
                + b"\r\n\r\n" + datos)

    def test_virus_dentro_de_un_correo_adjunto(self):
        interno = self._con_adjuntos(self._archivo(b"virus.exe", b"MZ")).replace(b"=b\r\n", b"=z\r\n").replace(b"--b", b"--z")
        externo = parsear(self._con_adjuntos(b"Content-Type: message/rfc822\r\n\r\n" + interno))
        self.assertEqual([a.nombre for a in externo.adjuntos], ["mensaje_adjunto.eml", "virus.exe"])
        self.assertEqual(len(externo.mensajes_adjuntos), 1)
        self.assertEqual(analizar(externo, Contexto()).veredicto, "phishing")

    def test_imagenes_de_relleno_no_esconden_el_archivo_peligroso(self):
        relleno = [self._archivo(b"i%d.png" % i, b"\x89PNG", b"image/png") for i in range(30)]
        c = parsear(self._con_adjuntos(*relleno, self._archivo(b"factura.pdf", b"MZ")))
        antivirus = mock.Mock(**{"revisar.return_value": []})
        capa_adjuntos.analizar(c, Contexto(antivirus=antivirus))
        self.assertEqual(antivirus.revisar.call_args_list[0].args[0], b"MZ")
        self.assertEqual(antivirus.revisar.call_count, capa_adjuntos.MAX_ANTIVIRUS)


class TestWebhook(unittest.TestCase):
    def test_no_sigue_redirecciones(self):
        visitas = []

        class Servidor(BaseHTTPRequestHandler):
            def do_POST(self):
                visitas.append(self.path)
                self.rfile.read(int(self.headers["Content-Length"]))
                self.send_response(302)
                self.send_header("Location", "/interno")
                self.end_headers()

            def do_GET(self):
                visitas.append(self.path)
                self.send_response(200)
                self.end_headers()

            def log_message(self, *a): pass

        servidor = HTTPServer(("127.0.0.1", 0), Servidor)
        threading.Thread(target=servidor.serve_forever, daemon=True).start()
        try:
            with self.assertRaises(urllib.error.HTTPError) as e:
                alertas._enviar(f"http://127.0.0.1:{servidor.server_port}/gancho", {"a": 1})
            e.exception.close()
        finally:
            servidor.shutdown()
            servidor.server_close()
        self.assertEqual(visitas, ["/gancho"])


class TestPanelYCelulares(ConBase):
    def setUp(self):
        super().setUp()
        for nombre in ("limitador", "limitador_usuario", "limitador_api", "limitador_consultas", "limitador_reportes"):
            getattr(seguridad, nombre)._fallos.clear()
        self.app = crear_app(self.config)
        self.app.config["TESTING"] = True

    def _csrf(self, c, ruta):
        return re.search(r'name="_csrf" value="([^"]+)"', c.get(ruta).get_data(as_text=True)).group(1)

    def _celular(self, rol: str) -> tuple[int, dict]:
        with db.sesion() as s:
            u = Usuario(usuario=f"u-{rol}", rol=rol, password_hash=generate_password_hash(CLAVE))
            s.add(u)
            s.flush()
            _, token = movil.crear(s, u.id, "cel")
            s.commit()
            return u.id, {"Authorization": f"Bearer {token}"}

    def test_el_primer_administrador_no_se_crea_a_traves_de_un_proxy(self):
        ver = lambda **k: self.app.test_client().get("/configuracion-inicial", **k).status_code  # noqa: E731
        self.assertEqual(ver(), 200)
        self.assertEqual(ver(headers={"Host": "127.0.0.1:8050"}), 200)
        for cabecera in seguridad.CABECERAS_PROXY:
            self.assertEqual(ver(headers={cabecera: "203.0.113.9"}), 403, cabecera)
        self.assertEqual(ver(headers={"Host": "panel.empresa.pe"}), 403)
        self.assertEqual(ver(environ_base={"REMOTE_ADDR": "203.0.113.9"}), 403)

    def test_ip_real_solo_si_la_envia_el_proxy_de_confianza(self):
        def visto(entorno, _responder):
            return entorno["REMOTE_ADDR"]
        proxy = seguridad.ProxyDeConfianza(visto, {"192.168.1.5"})
        for origen, esperado in (("127.0.0.1", "203.0.113.9"), ("192.168.1.5", "203.0.113.9"),
                                 ("192.168.1.77", "192.168.1.77")):
            self.assertEqual(proxy({"REMOTE_ADDR": origen, "HTTP_X_FORWARDED_FOR": "1.1.1.1, 203.0.113.9"}, None), esperado)

    def test_el_celular_tiene_los_permisos_de_su_usuario(self):
        crudo = (RECIBIDO + b"Authentication-Results: mx.empresa.pe; spf=pass; dkim=pass; dmarc=pass\r\n"
                 + correo(de=b"Nombre Inventado <gerente@empresa.pe>"))
        api = self.app.test_client()
        _, lector = self._celular("lector")
        _, analista = self._celular("analista")
        self.assertEqual(api.post("/api/v1/analizar", data=crudo, headers=lector).status_code, 403)
        self.assertEqual(api.post("/api/v1/analizar", data=crudo, headers=analista).status_code, 201)
        self.assertEqual(api.post("/api/v1/analizar", json=["x"], headers=analista).status_code, 400)
        with db.sesion() as s:  # un correo subido no enseña nombres de empleados
            self.assertEqual([e.nombre for e in s.query(Empleado) if e.nombre], [])
        servicio.procesar(crudo + b" ", self.config, fuente="imap", buzon="b")
        with db.sesion() as s:  # uno recibido en el buzón, sí
            self.assertEqual([e.nombre for e in s.query(Empleado) if e.nombre], ["Nombre Inventado"])

    def test_cambiar_la_contrasena_desvincula_los_celulares(self):
        uid, cab = self._celular("analista")
        with db.sesion() as s:
            s.add(Usuario(usuario="jefe", rol="admin", password_hash=generate_password_hash(CLAVE)))
            s.commit()
        c, api = self.app.test_client(), self.app.test_client()
        c.post("/ingresar", data={"_csrf": self._csrf(c, "/ingresar"), "usuario": "jefe", "password": CLAVE})
        self.assertEqual(api.get("/api/v1/yo", headers=cab).status_code, 200)
        r = c.post(f"/usuarios/{uid}", data={"_csrf": self._csrf(c, "/usuarios"), "accion": "password",
                                              "password": "otra-clave-9876", "confirmacion": "otra-clave-9876"},
                   follow_redirects=True)
        self.assertIn("desvincularon 1 celular", r.get_data(as_text=True))
        self.assertEqual(api.get("/api/v1/yo", headers=cab).status_code, 401)
        with db.sesion() as s:
            self.assertFalse(s.query(Dispositivo).one().activo)

    def test_limite_de_consultas_y_fallos_de_otros_no_bloquean(self):
        _, cab = self._celular("lector")
        api = self.app.test_client()
        for _ in range(25):  # otro equipo de la misma red prueba llaves al azar
            api.get("/api/v1/yo", headers={"Authorization": "Bearer nada"})
        self.assertEqual(api.get("/api/v1/yo").status_code, 429)
        self.assertEqual(api.get("/api/v1/yo", headers=cab).status_code, 200)
        codigos = [api.post("/api/v1/verificar-telefono", headers=cab, json={"numero": "912345678"}).status_code
                   for _ in range(61)]
        self.assertEqual((codigos.count(200), codigos[-1]), (60, 429))

    def test_un_numero_quitado_empieza_de_cero(self):
        with db.sesion() as s:
            for persona in ("a", "a", "b"):
                n = movil.reportar_numero(s, "912345678", "", persona, reportante=persona)
            self.assertEqual(n.reportes, 2)
            movil.guardar_numero(s, "912345678", "confiable", "Banco", "x")
            s.delete(n)
            s.flush()
            self.assertEqual(movil.reportar_numero(s, "912345678", "", "a", reportante="a").reportes, 1)


if __name__ == "__main__":
    unittest.main()
