package pe.mailsentry.mobile

import android.app.Application
import androidx.room.Room
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import pe.mailsentry.mobile.datos.locales.NumeroEmpresaLocal
import pe.mailsentry.mobile.datos.locales.RegistroDatabase
import pe.mailsentry.mobile.datos.locales.SentryDatabase
import pe.mailsentry.mobile.dominio.gestor.AnalizadorTelefonoOffline
import pe.mailsentry.mobile.dominio.gestor.ReputacionRepositorio
import pe.mailsentry.mobile.dominio.modelo.FuenteEvaluacion
import pe.mailsentry.mobile.dominio.modelo.NivelRiesgo

/** Orden de identificación de llamadas: directorio de la empresa, bloqueo personal, Wangiri e identificación local. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = Application::class)
class IdentificadorLlamadasTest {

    private lateinit var bloqueo: SentryDatabase
    private lateinit var registro: RegistroDatabase
    private lateinit var repo: ReputacionRepositorio

    @Before
    fun preparar() {
        val ctx = RuntimeEnvironment.getApplication()
        bloqueo = Room.inMemoryDatabaseBuilder(ctx, SentryDatabase::class.java).allowMainThreadQueries().build()
        registro = Room.inMemoryDatabaseBuilder(ctx, RegistroDatabase::class.java).allowMainThreadQueries().build()
        // Sin vínculo: no se consulta ningún servidor
        repo = ReputacionRepositorio(ctx, AnalizadorTelefonoOffline(ctx), bloqueo.listaNegraDao(), registro.registroDao()) { null }
    }

    @After
    fun cerrar() {
        bloqueo.close()
        registro.close()
    }

    @Test
    fun numeroNacionalMuestraPaisYLinea() = runBlocking {
        val e = repo.evaluarNumero("987 654 321")
        assertEquals(NivelRiesgo.SEGURO, e.nivelRiesgo)
        assertEquals("🇵🇪 Perú", e.titular)
        assertTrue(e.subtitulo, e.subtitulo.startsWith("Número no guardado · Línea móvil"))
        assertFalse(e.bloquearLlamada || e.silenciarLlamada)
    }

    @Test
    fun internacionalYWangiri() = runBlocking {
        val usa = repo.evaluarNumero("+1 202 555 0143")
        assertEquals(NivelRiesgo.INFORMATIVO, usa.nivelRiesgo)
        assertEquals("🇺🇸 Estados Unidos", usa.titular)
        assertEquals("Washington D.C.", usa.infoTelefono!!.region)

        val lima = repo.evaluarNumero("01 311 9898")
        assertEquals("🇵🇪 Perú", lima.titular)
        assertTrue(lima.subtitulo, lima.subtitulo.contains("Lima"))

        val wangiri = repo.evaluarNumero("+247 5012345")
        assertEquals(NivelRiesgo.PELIGROSO, wangiri.nivelRiesgo)
        assertTrue(wangiri.silenciarLlamada)
        assertTrue(wangiri.infoTelefono!!.esWangiri)
    }

    @Test
    fun directorioDeLaEmpresaGanaAlRestoYSeIdentificaPorNombre() = runBlocking {
        registro.registroDao().reemplazarDirectorio(listOf(
            NumeroEmpresaLocal("+51987654321", "confiable", "Gerencia · Carlos", 0, false),
            NumeroEmpresaLocal("+51912345678", "estafa", "Falso BCP", 2, true),
        ))
        val gerencia = repo.evaluarNumero("987654321")
        assertEquals("🏢 Gerencia · Carlos", gerencia.titular)
        assertEquals(FuenteEvaluacion.DIRECTORIO_EMPRESA, gerencia.fuente)

        val estafa = repo.evaluarNumero("+51 912 345 678")
        assertEquals(NivelRiesgo.PELIGROSO, estafa.nivelRiesgo)
        assertTrue(estafa.bloquearLlamada)
    }

    @Test
    fun reportarSinEmpresaBloqueaEnElCelularYQuedaEnElHistorial() = runBlocking {
        assertFalse(repo.reportarEstafa("912 000 111", "Estafa")) // sin vínculo no se envía a nadie
        val e = repo.evaluarNumero("+51912000111")
        assertTrue(e.bloquearLlamada)
        assertEquals(FuenteEvaluacion.LISTA_NEGRA_LOCAL, e.fuente)

        repo.registrarLlamada(e, "rechazada")
        val historial = repo.historial().first()
        assertEquals(1, historial.size)
        assertEquals("+51912000111", historial[0].numeroE164)
        assertEquals("rechazada", historial[0].accion)
    }

    @Test
    fun elHistorialDeUnFijoGuardaLaCiudad() = runBlocking {
        repo.registrarLlamada(repo.evaluarNumero("+51 1 311 9898"), "permitida")
        val l = repo.historial().first().single()
        assertEquals("Línea fija", l.tipoLinea)
        assertTrue(l.operador, l.operador.startsWith("Lima"))
    }
}
