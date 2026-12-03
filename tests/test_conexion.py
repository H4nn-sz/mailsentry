"""Conexión de correos: detección del proveedor y prueba de servidores (sin red: todo simulado)."""

from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mailsentry import conexion_buzones as cb  # noqa: E402


class TestDeteccion(unittest.TestCase):
    def test_dominios_conocidos_sin_consultar_dns(self):
        with mock.patch.object(cb, "registros_mx") as mx:
            self.assertEqual(cb.detectar("ana@gmail.com").servidores, ["imap.gmail.com"])
            self.assertEqual(cb.detectar("ana@hotmail.com").tipo, "no_disponible")
            self.assertEqual(cb.detectar("ana@yahoo.com").clave, "yahoo")
        mx.assert_not_called()

    def test_dominio_propio_por_sus_registros_mx(self):
        casos = {
            "smtp.google.com": "google_workspace",
            "empresa-pe.mail.protection.outlook.com": "microsoft365",
            "mx.zoho.com": "zoho",
            "mail.empresa.pe": "hosting",
        }
        for mx, esperado in casos.items():
            with mock.patch.object(cb, "registros_mx", return_value=[mx]):
                self.assertEqual(cb.detectar("ana@empresa.pe").clave, esperado, mx)

    def test_hosting_no_envia_la_clave_a_servidores_de_otra_empresa(self):
        with mock.patch.object(cb, "registros_mx", return_value=["mx1.filtro-antispam.com", "srv.empresa.pe"]):
            servidores = cb.detectar("ana@empresa.pe").servidores
        self.assertEqual(servidores, ["mail.empresa.pe", "imap.empresa.pe", "srv.empresa.pe"])


class TestConexion(unittest.TestCase):
    def test_prueba_servidores_hasta_encontrar_el_bueno(self):
        with mock.patch.object(cb, "registros_mx", return_value=[]), \
                mock.patch.object(cb, "_responde", side_effect=lambda s, p=993: s == "imap.empresa.pe"), \
                mock.patch.object(cb, "probar") as probar:
            proveedor, servidor = cb.conectar_imap("ana@empresa.pe", "clave")
        self.assertEqual(servidor, "imap.empresa.pe")
        probar.assert_called_once_with("ana@empresa.pe", "clave", "imap.empresa.pe")

    def test_clave_incorrecta_no_se_prueba_en_otros_servidores(self):
        error = cb.ErrorConexion("Correo o contraseña incorrectos. Revise...")
        with mock.patch.object(cb, "registros_mx", return_value=[]), \
                mock.patch.object(cb, "_responde", return_value=True), \
                mock.patch.object(cb, "probar", side_effect=error) as probar:
            with self.assertRaises(cb.ErrorConexion):
                cb.conectar_imap("ana@empresa.pe", "mala")
        self.assertEqual(probar.call_count, 1)

    def test_outlook_personal_y_microsoft365_explican_que_hacer(self):
        with self.assertRaisesRegex(cb.ErrorConexion, "Gmail"):
            cb.conectar_imap("ana@hotmail.com", "x")
        with mock.patch.object(cb, "registros_mx", return_value=["x.mail.protection.outlook.com"]), \
                self.assertRaisesRegex(cb.ErrorConexion, "Microsoft 365"):
            cb.conectar_imap("ana@empresa.pe", "x")

    def test_servidor_manual_invalido(self):
        with self.assertRaises(cb.ErrorConexion):
            cb.conectar_imap("ana@empresa.pe", "x", "mail.empresa.pe;rm -rf")

    def test_errores_de_google_en_palabras_simples(self):
        self.assertIn("contraseña de aplicación",
                      cb._explicar("[ALERT] Application-specific password required", "imap.gmail.com"))

    def test_guardar_graph(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            buzon = cb.guardar_graph("ana@empresa.pe", "1" * 8 + "-1111-1111-1111-" + "1" * 12,
                                     "2" * 8 + "-2222-2222-2222-" + "2" * 12, "secreto", raiz, raiz / "config.toml")
            self.assertEqual(buzon.conexion, "graph")
            self.assertIn('conexion = "graph"', (raiz / "config.toml").read_text(encoding="utf-8"))
            from mailsentry.config import leer_variable_env

            self.assertEqual(leer_variable_env("MAILSENTRY_GRAPH_ANA_EMPRESA_PE", raiz), "secreto")
            if os.name == "nt":  # en Windows queda cifrado con DPAPI
                self.assertNotIn("=secreto", (raiz / ".env").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
