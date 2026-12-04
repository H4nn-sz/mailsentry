package pe.mailsentry.mobile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import pe.mailsentry.mobile.dominio.gestor.AnalizadorMensajes
import pe.mailsentry.mobile.dominio.gestor.AsistenteLocal
import pe.mailsentry.mobile.dominio.gestor.ClasificadorIa

/** Antismishing, antiquishing y la IA del celular, con mensajes que NO están en sus ejemplos de entrenamiento. */
class MensajesTest {

    @Test
    fun laIaReconoceEstafasNuevas() {
        val estafas = listOf(
            "Estimado cliente, su cuenta BCP quedara bloqueada hoy, valide su identidad ingresando al enlace",
            "Felicitaciones, usted gano un premio de 3000 soles, reclame ahora enviando su DNI",
            "Hola, te mande un yape por error de 200 soles, me lo devuelves porfa",
            "Su paquete no pudo ser entregado, pague la tarifa de envio para reprogramar",
        )
        estafas.forEach { assertTrue(it, (ClasificadorIa.probabilidadFraude(it) ?: 0.0) > 0.7) }
    }

    @Test
    fun laIaNoAlarmaMensajesNormales() {
        val normales = listOf(
            "Hola, ya llegue a la oficina, nos vemos en el almuerzo",
            "Mañana es la reunion de padres en el colegio a las 6 de la tarde",
            "Gracias por la cena de ayer, la pasamos muy bien",
        )
        normales.forEach { assertTrue(it, (ClasificadorIa.probabilidadFraude(it) ?: 0.0) < 0.3) }
    }

    @Test
    fun smishingDelBancoConEnlaceFalsoEsPhishing() {
        val r = AnalizadorMensajes.analizar("BCP: Su cuenta fue suspendida. Ingrese a https://bcp-verifica.top/login para reactivarla hoy")
        assertEquals("phishing", r.veredicto)
        assertTrue(r.senales.any { it.titulo.startsWith("Dice ser de BCP") })
        assertEquals("mensaje", r.origen)
    }

    @Test
    fun pedirElCodigoEsEstafaAunqueNoHayaEnlace() {
        val r = AnalizadorMensajes.analizar("Hola amigo, te llego un codigo de 6 digitos por error, pasamelo porfa que es urgente")
        assertEquals("phishing", r.veredicto)
    }

    @Test
    fun codigoDeVerificacionLegitimoNoEsAlarma() {
        val r = AnalizadorMensajes.analizar("BCP: Tu codigo de verificacion es 482913. No lo compartas con nadie.")
        assertNotEquals("phishing", r.veredicto)
        val normal = AnalizadorMensajes.analizar("Hola, ¿a qué hora sales del trabajo? Te espero en la esquina")
        assertEquals("legitimo", normal.veredicto)
    }

    @Test
    fun qrConWifiAbiertoYConEnlaceFalso() {
        val wifi = AnalizadorMensajes.analizar("WIFI:S:Cafe Gratis;T:nopass;;", "qr")
        assertEquals("sospechoso", wifi.veredicto)
        assertTrue(wifi.url.contains("Cafe Gratis"))
        val pago = AnalizadorMensajes.analizar("https://paga-estacionamiento-lima.xyz/pagar", "qr")
        assertEquals("qr", pago.origen)
        assertTrue(pago.senales.any { it.titulo.contains("código QR") })
    }

    @Test
    fun asistenteSinInternetRespondeYRevisa() {
        val (respuesta, nota) = AsistenteLocal.responder("¿Qué hago si compartí el código de WhatsApp?")
        assertTrue(respuesta.contains("verificación en dos pasos"))
        assertTrue(nota.contains("sin internet"))
        val (revision, notaIa) = AsistenteLocal.responder("Interbank: detectamos un consumo, ingrese a https://interbank-alerta.click para anularlo")
        assertTrue(revision, revision.startsWith("🔴"))
        assertTrue(notaIa.startsWith("IA del celular"))
    }
}
