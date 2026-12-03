"""Pruebas del antivirus (Defender, abuse.ch, análisis propio) y del cifrado de secretos."""

from __future__ import annotations

import base64
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("MAILSENTRY_IA_ASYNC", "0")

from mailsentry import antivirus as av  # noqa: E402
from mailsentry import secretos  # noqa: E402
from mailsentry.antivirus import AbuseCh, Antivirus, Hallazgo  # noqa: E402
from mailsentry.deteccion import adjuntos  # noqa: E402
from mailsentry.deteccion.contexto import Contexto  # noqa: E402
from mailsentry.parser import Adjunto, CorreoParseado  # noqa: E402

# Archivo de prueba estándar EICAR (inofensivo; todos los antivirus lo detectan). Va en base64 para que
# Defender no ponga en cuarentena este archivo de pruebas.
EICAR = base64.b64decode("WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo=")


def _correo(*adjs: Adjunto) -> CorreoParseado:
    return CorreoParseado(crudo=b"", asunto="Factura", remitente_email="a@b.pe", remitente_dominio="b.pe",
                          adjuntos=list(adjs))


class TestAnalisisPropio(unittest.TestCase):
    def test_programa_disfrazado(self):
        for datos, texto in ((b"MZ" + b"\0" * 64, "programa de Windows"),
                             (b"L\x00\x00\x00\x01\x14\x02\x00" + b"\0" * 64, "acceso directo")):
            adj = Adjunto("factura.pdf", "application/pdf", len(datos), "0" * 64, datos)
            ind = {i.codigo: i for i in adjuntos._analizar_adjunto(adj)}
            self.assertIn("ADJ_EJECUTABLE_OCULTO", ind)
            self.assertIn(texto, ind["ADJ_EJECUTABLE_OCULTO"].detalle)

    def test_pdf_real_no_alarma(self):
        adj = Adjunto("factura.pdf", "application/pdf", 20, "0" * 64, b"%PDF-1.7\n%%EOF")
        self.assertEqual(adjuntos._analizar_adjunto(adj), [])


class TestDefender(unittest.TestCase):
    def _salida(self, codigo, texto):
        return subprocess.CompletedProcess([], codigo, stdout=texto, stderr="")

    def test_lee_la_amenaza_y_borra_la_copia(self):
        texto = "found 1 threats.\nThreat                  : Trojan:Win32/Prueba\n"
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(av, "DIR_MUESTRAS", Path(tmp)), \
                mock.patch.object(av, "ruta_defender", return_value=Path("MpCmdRun.exe")), \
                mock.patch.object(av.subprocess, "run", return_value=self._salida(2, texto)) as run:
            h = av.escanear_defender(b"contenido")
            self.assertEqual((h.estado, h.detalle), ("amenaza", "Trojan:Win32/Prueba"))
            self.assertEqual(list(Path(tmp).iterdir()), [])  # la copia temporal se borró
            ruta = run.call_args[0][0][5]
            self.assertTrue(ruta.endswith(".muestra"))  # extensión que Windows no ejecuta
        with mock.patch.object(av, "ruta_defender", return_value=Path("MpCmdRun.exe")), \
                mock.patch.object(av.subprocess, "run", return_value=self._salida(0, "found no threats.")):
            self.assertEqual(av.escanear_defender(b"hola").estado, "limpio")

    def test_sin_defender(self):
        with mock.patch.object(av, "ruta_defender", return_value=None):
            self.assertEqual(av.escanear_defender(b"x").estado, "no_disponible")

    @unittest.skipUnless(av.ruta_defender(), "Este equipo no tiene Microsoft Defender")
    def test_defender_real_detecta_eicar(self):
        self.assertEqual(av.escanear_defender(b"documento normal de prueba").estado, "limpio")
        h = av.escanear_defender(EICAR)
        self.assertEqual(h.estado, "amenaza", h.detalle)


class TestAbuseCh(unittest.TestCase):
    def test_malwarebazaar(self):
        cliente = AbuseCh("k" * 48)
        conocido = {"query_status": "ok", "data": [{"signature": "AgentTesla", "tags": ["exe"]}]}
        with mock.patch.object(cliente, "_post", return_value=conocido):
            h = cliente.archivo("a" * 64)
        self.assertEqual(h.estado, "amenaza")
        self.assertIn("AgentTesla", h.detalle)
        with mock.patch.object(cliente, "_post", return_value={"query_status": "hash_not_found"}):
            self.assertEqual(cliente.archivo("b" * 64).estado, "desconocido")
        self.assertEqual(cliente.archivo("no-es-un-hash").estado, "error")

    def test_urlhaus_envia_el_enlace_sin_parametros(self):
        cliente = AbuseCh("k" * 48)
        with mock.patch.object(cliente, "_post", return_value={"query_status": "ok", "url_status": "online",
                                                               "threat": "malware_download"}) as post:
            h = cliente.url("https://malo.example/x.exe?correo=ana@empresa.pe#t")
        self.assertEqual(h.estado, "amenaza")
        self.assertEqual(post.call_args[0][1], {"url": "https://malo.example/x.exe"})


class FalsoAntivirus:
    abuse = None
    defender = True

    def revisar(self, datos, sha256):
        return [Hallazgo(av.DEFENDER, "amenaza", "Trojan:Win32/Prueba")]


class TestIntegracion(unittest.TestCase):
    def test_adjunto_con_malware_marca_el_correo(self):
        adj = Adjunto("planilla.xlsx", "application/vnd.ms-excel", 10, "c" * 64, b"PK\x03\x04datos")
        ind = {i.codigo: i for i in adjuntos.analizar(_correo(adj), Contexto(antivirus=FalsoAntivirus()))}
        self.assertIn("AV_DEFENDER", ind)
        self.assertEqual(ind["AV_DEFENDER"].severidad, "critica")

    def test_informe_de_archivo(self):
        ctx = Contexto(antivirus=FalsoAntivirus())
        informe = av.analizar_archivo("C:\\Users\\ana\\recibo.zip", b"PK\x03\x04", ctx)
        self.assertEqual(informe.nombre, "recibo.zip")  # sin la ruta del equipo de la persona
        self.assertEqual(informe.veredicto, "peligroso")
        estados = {m.motor: m.estado for m in informe.motores}
        self.assertEqual(estados["VirusTotal"], "no_disponible")
        with mock.patch.object(av, "escanear_defender", return_value=Hallazgo(av.DEFENDER, "limpio")):
            limpio = av.analizar_archivo("nota.txt", b"hola", Contexto(antivirus=Antivirus(defender=True)))
        self.assertEqual(limpio.veredicto, "sin_amenazas")


@unittest.skipUnless(secretos.disponible(), "DPAPI solo existe en Windows")
class TestSecretos(unittest.TestCase):
    def test_ida_y_vuelta(self):
        cifrado = secretos.proteger("clave ñ 123")
        self.assertTrue(cifrado.startswith(secretos.PREFIJO))
        self.assertNotIn("clave", cifrado)
        self.assertEqual(secretos.revelar(cifrado), "clave ñ 123")
        self.assertEqual(secretos.revelar("texto plano"), "texto plano")
        with self.assertRaises(secretos.ErrorSecreto):
            secretos.revelar(secretos.PREFIJO + base64.b64encode(b"basura").decode())

    def test_env_antiguo_se_cifra_al_cargar(self):
        from mailsentry.config import _cargar_env

        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {}, clear=False):
            env = Path(tmp) / ".env"
            env.write_text("MAILSENTRY_PASS_X=abcd\nMAILSENTRY_IA_LIMITE=12\n", encoding="utf-8")
            os.environ.pop("MAILSENTRY_PASS_X", None)
            _cargar_env(env)
            self.assertEqual(os.environ["MAILSENTRY_PASS_X"], "abcd")
            texto = env.read_text(encoding="utf-8")
            self.assertNotIn("=abcd", texto)
            self.assertIn("MAILSENTRY_IA_LIMITE=12", texto)  # los ajustes que no son secretos quedan legibles


if __name__ == "__main__":
    unittest.main()
