package pe.mailsentry.mobile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import pe.mailsentry.mobile.datos.remotos.ClienteMailSentry

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = android.app.Application::class)
class VinculoTest {

    private val token = "msm_" + "a".repeat(43)

    @Test
    fun aceptaServidorDeLaOficina() {
        val r = ClienteMailSentry.leerVinculo("mailsentry://vincular?s=http%3A%2F%2F192.168.1.20%3A5000&t=$token")
        assertTrue(r.isSuccess)
        assertEquals("http://192.168.1.20:5000" to token, r.getOrThrow())
    }

    @Test
    fun aceptaHttpsEnInternet() {
        assertTrue(ClienteMailSentry.leerVinculo("mailsentry://vincular?s=https://mailsentry.empresa.pe&t=$token").isSuccess)
    }

    @Test
    fun rechazaHttpEnInternet() {
        // La llave nunca debe viajar sin cifrar fuera de la red local.
        assertFalse(ClienteMailSentry.leerVinculo("mailsentry://vincular?s=http://mailsentry.empresa.pe&t=$token").isSuccess)
        assertFalse(ClienteMailSentry.leerVinculo("mailsentry://vincular?s=http://8.8.8.8&t=$token").isSuccess)
    }

    @Test
    fun rechazaCodigosAjenosOIncompletos() {
        assertFalse(ClienteMailSentry.leerVinculo("https://viabcp-seguridad.xyz").isSuccess)
        assertFalse(ClienteMailSentry.leerVinculo("mailsentry://vincular?s=https://a.pe&t=corto").isSuccess)
    }

    @Test
    fun redesPrivadas() {
        assertTrue(ClienteMailSentry.esRedPrivada("10.0.0.5"))
        assertTrue(ClienteMailSentry.esRedPrivada("172.16.3.4"))
        assertTrue(ClienteMailSentry.esRedPrivada("oficina.local"))
        assertFalse(ClienteMailSentry.esRedPrivada("172.32.0.1"))
        assertFalse(ClienteMailSentry.esRedPrivada("empresa.pe"))
    }
}
