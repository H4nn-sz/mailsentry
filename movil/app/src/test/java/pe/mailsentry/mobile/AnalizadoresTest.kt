package pe.mailsentry.mobile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import pe.mailsentry.mobile.dominio.gestor.AnalizadorArchivos
import pe.mailsentry.mobile.dominio.gestor.AnalizadorEnlaces

class AnalizadoresTest {

    // ---------- Enlaces ----------

    @Test
    fun sitiosOficialesSonLegitimos() {
        for (url in listOf("https://www.viabcp.com/", "https://www.bbva.pe/personas.html", "https://www.google.com/search?q=hola",
            "https://www.sunat.gob.pe/", "https://interbank.pe")) {
            assertEquals(url, "legitimo", AnalizadorEnlaces.analizar(url).veredicto)
        }
    }

    @Test
    fun imitacionesDeMarcaSonPhishing() {
        for (url in listOf("https://viabcp-seguridad.xyz/login", "http://micros0ft.com/verify", "https://paypa1.com/signin",
            "https://bcp-validacion.top/token")) {
            assertEquals(url, "phishing", AnalizadorEnlaces.analizar(url).veredicto)
        }
    }

    @Test
    fun ipYTrucoArrobaSonSospechosos() {
        val ip = AnalizadorEnlaces.analizar("http://45.12.88.3/actualizar-cuenta")
        assertNotEquals("legitimo", ip.veredicto)
        val arroba = AnalizadorEnlaces.analizar("https://www.bcp.com.pe@185.4.4.4/login")
        assertNotEquals("legitimo", arroba.veredicto)
    }

    @Test
    fun extraeElEnlaceDeUnMensaje() {
        val sms = "Estimado cliente, su cuenta fue bloqueada. Ingrese a https://bcp-desbloqueo.click/x hoy."
        assertEquals("https://bcp-desbloqueo.click/x", AnalizadorEnlaces.extraerEnlace(sms))
        assertEquals("https://www.ejemplo.com", AnalizadorEnlaces.extraerEnlace("mira www.ejemplo.com"))
    }

    @Test
    fun dominioRegistrableConSufijosDobles() {
        assertEquals("bcp.com.pe", AnalizadorEnlaces.dominioRegistrable("www.bcp.com.pe"))
        assertEquals("sunat.gob.pe", AnalizadorEnlaces.dominioRegistrable("e-menu.sunat.gob.pe"))
        assertEquals("ejemplo.com", AnalizadorEnlaces.dominioRegistrable("a.b.ejemplo.com"))
    }

    // ---------- Archivos ----------

    private val exe = byteArrayOf(0x4D, 0x5A, 0x90.toByte(), 0, 3, 0, 0, 0) + ByteArray(64)
    private val pdf = "%PDF-1.7\n%âãÏÓ\n1 0 obj".toByteArray()

    @Test
    fun programaDisfrazadoDePdfEsPeligroso() {
        val r = AnalizadorArchivos.analizar("factura.pdf", exe)
        assertEquals("peligroso", r.veredicto)
        assertTrue(r.tipoReal.contains("Windows"))
    }

    @Test
    fun dobleExtensionEsPeligrosa() {
        assertEquals("peligroso", AnalizadorArchivos.analizar("Factura_0425.pdf.exe", exe).veredicto)
    }

    @Test
    fun apkEsPeligroso() {
        val zipApk = byteArrayOf(0x50, 0x4B, 0x03, 0x04) + ByteArray(30) + "AndroidManifest.xml".toByteArray()
        assertEquals("peligroso", AnalizadorArchivos.analizar("Yape_actualizacion.zip", zipApk).veredicto)
    }

    @Test
    fun macrosSonSospechosas() {
        val ole = byteArrayOf(0xD0.toByte(), 0xCF.toByte(), 0x11, 0xE0.toByte()) + ByteArray(40)
        assertEquals("sospechoso", AnalizadorArchivos.analizar("planilla.xlsm", ole).veredicto)
    }

    @Test
    fun pdfNormalSinAmenazas() {
        val r = AnalizadorArchivos.analizar("contrato.pdf", pdf)
        assertEquals("sin_amenazas", r.veredicto)
        assertEquals(64, r.sha256.length)
    }
}
