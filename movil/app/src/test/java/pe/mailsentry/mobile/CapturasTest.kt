package pe.mailsentry.mobile

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Scaffold
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.unit.dp
import com.github.takahirom.roborazzi.captureRoboImage
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import pe.mailsentry.mobile.datos.locales.LlamadaRegistrada
import pe.mailsentry.mobile.datos.locales.NumeroBloqueado
import pe.mailsentry.mobile.datos.remotos.Amenaza
import pe.mailsentry.mobile.datos.remotos.InfoServidor
import pe.mailsentry.mobile.datos.remotos.MotorArchivo
import pe.mailsentry.mobile.datos.remotos.ResultadoArchivo
import pe.mailsentry.mobile.dominio.gestor.AnalizadorEnlaces
import pe.mailsentry.mobile.dominio.modelo.EvaluacionLlamada
import pe.mailsentry.mobile.dominio.modelo.InformacionTelefono
import pe.mailsentry.mobile.dominio.modelo.NivelRiesgo
import pe.mailsentry.mobile.ui.BarraInferior
import pe.mailsentry.mobile.ui.MensajeChat
import pe.mailsentry.mobile.ui.Pestana
import pe.mailsentry.mobile.ui.pantallas.PantallaAsistente
import pe.mailsentry.mobile.ui.pantallas.PantallaInicio
import pe.mailsentry.mobile.ui.pantallas.PantallaLlamadas
import pe.mailsentry.mobile.ui.pantallas.PantallaRevisar
import pe.mailsentry.mobile.ui.tema.FondoOscuro
import pe.mailsentry.mobile.ui.tema.MailSentryTheme

/** Capturas de las pantallas con datos de ejemplo (ficticios), para revisar el diseño sin un teléfono. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [34], qualifiers = "w411dp-h891dp-xxhdpi", application = android.app.Application::class)
class CapturasTest {

    @get:Rule val compose = createComposeRule()

    private fun capturar(nombre: String, pestana: Pestana, contenido: @Composable () -> Unit) {
        compose.setContent {
            MailSentryTheme {
                Scaffold(containerColor = FondoOscuro, bottomBar = { BarraInferior(pestana) {} }) { relleno ->
                    Column(Modifier.fillMaxSize().padding(relleno).verticalScroll(rememberScrollState()).padding(16.dp)) { contenido() }
                }
            }
        }
        compose.onRoot().captureRoboImage("build/capturas/$nombre.png")
    }

    @Test
    fun inicioSinVincular() = capturar("1_inicio_sin_vincular", Pestana.INICIO) {
        PantallaInicio(false, null, emptyList(), false, null, {}, {}, {}, {})
    }

    @Test
    fun inicioVinculado() = capturar("2_inicio_vinculado", Pestana.INICIO) {
        PantallaInicio(
            true,
            InfoServidor("Comercial Ejemplo SAC", "Celular de prueba",
                mapOf("defender" to true, "malwarebazaar" to true, "virustotal" to false, "ia_local" to true), 3),
            listOf(
                Amenaza(1, "02/12 09:14", "alertas@viabcp-seguridad.xyz", "Su cuenta será bloqueada hoy", "phishing", 92, "Robo de credenciales", "BCP"),
                Amenaza(2, "01/12 17:40", "facturacion@proveedor-pagos.top", "Factura pendiente N° 0425", "sospechoso", 48, "Adjunto de riesgo", null),
            ),
            false, null, {}, {}, {}, {},
        )
    }

    @Test
    fun revisarEnlace() = capturar("3_revisar_enlace", Pestana.REVISAR) {
        PantallaRevisar("https://viabcp-seguridad.xyz/login", {}, false, null,
            AnalizadorEnlaces.analizar("https://viabcp-seguridad.xyz/login"), null, null, {}, {}, {})
    }

    @Test
    fun revisarArchivo() = capturar("4_revisar_archivo", Pestana.REVISAR) {
        PantallaRevisar("", {}, false, null, null,
            ResultadoArchivo("Factura_0425.pdf.exe", 48213, "9f2c" + "0".repeat(60), "programa de Windows (.exe/.dll)", "peligroso",
                "Archivo peligroso.", "No lo abra ni lo instale. Bórrelo y avise a quien se lo envió por otro medio.",
                listOf(MotorArchivo("Microsoft Defender", "amenaza", "Trojan:Win32/Agent"), MotorArchivo("MalwareBazaar", "limpio", ""),
                    MotorArchivo("VirusTotal", "no_disponible", "")),
                pe.mailsentry.mobile.dominio.gestor.AnalizadorArchivos.analizar("Factura_0425.pdf.exe", byteArrayOf(0x4D, 0x5A)).senales, true),
            null, {}, {}, {})
    }

    @Test
    fun llamadas() = capturar("5_llamadas", Pestana.LLAMADAS) {
        val ahora = 1_764_800_000_000L
        val min = 60_000L
        PantallaLlamadas(
            tieneRol = true, identificarTodas = true, rechazarWangiri = false,
            historial = listOf(
                LlamadaRegistrada(1, "+2475012345", "+2475012345", "🇦🇨", "Isla Ascensión", "", "Tarifa especial", "PELIGROSO",
                    "Posible estafa Wangiri · 🇦🇨 Isla Ascensión", "", "silenciada", ahora - 4 * min),
                LlamadaRegistrada(2, "+51014119898", "+5114119898", "🇵🇪", "Perú", "", "Línea fija", "SEGURO",
                    "🏢 Banco · ejecutivo de cuenta", "", "permitida", ahora - 55 * min),
                LlamadaRegistrada(3, "+51912345678", "+51912345678", "🇵🇪", "Perú", "Claro", "Línea móvil", "SEGURO",
                    "🇵🇪 Perú", "", "permitida", ahora - 3 * 60 * min),
                LlamadaRegistrada(4, "+12025550143", "+12025550143", "🇺🇸", "Estados Unidos", "", "Línea fija/móvil", "INFORMATIVO",
                    "🇺🇸 Estados Unidos", "", "permitida", ahora - 26 * 60 * min),
            ),
            bloqueados = listOf(NumeroBloqueado("+51987650000", "Estafa reportada desde el celular", "manual")),
            vinculado = true, empresa = "Comercial Ejemplo SAC", totalDirectorio = 12,
            onActivar = {}, onPermisos = {}, onIdentificarTodas = {}, onRechazarWangiri = {}, onReportar = {},
            onBloquear = {}, onQuitar = {}, onBorrarHistorial = {}, ahora = ahora,
        )
    }

    @Test
    fun archivoPersonal() = capturar("7_archivo_personal", Pestana.REVISAR) {
        val apk = byteArrayOf(0x50, 0x4B, 0x03, 0x04) + ByteArray(30) + "AndroidManifest.xml".toByteArray()
        PantallaRevisar("", {}, false, null, null,
            pe.mailsentry.mobile.dominio.gestor.AnalizadorArchivos.analizar("Comprobante_Yape.pdf.apk", apk), null, {}, {}, {})
    }

    @Test
    fun llamadaWangiri() = capturar("8_llamada_wangiri", Pestana.REVISAR) {
        val info = InformacionTelefono("+247 5012345", "+2475012345", "+247 5012345", "5012345", 247, "AC", "Isla Ascensión",
            "🇦🇨", "", "", "Tarifa internacional especial", true, true, true, "Prefijo de cobro internacional muy usado en fraudes de llamada perdida.")
        PantallaRevisar("+247 5012345", {}, false, null, null, null,
            EvaluacionLlamada("+2475012345", NivelRiesgo.PELIGROSO, 85, "Llamada sospechosa de fraude Wangiri",
                "Isla Ascensión: prefijo de cobro internacional muy usado en fraudes de llamada perdida.",
                "No conteste ni devuelva la llamada: le pueden cobrar tarifas internacionales abusivas.",
                infoTelefono = info),
            {}, {}, {})
    }

    @Test
    fun asistente() = capturar("6_asistente", Pestana.ASISTENTE) {
        PantallaAsistente(listOf(
            MensajeChat(true, "¿Qué hago si ya hice clic en un enlace falso?"),
            MensajeChat(false, "1. Cambie la contraseña de esa cuenta desde la web oficial.\n2. Active la verificación en dos pasos.\n3. Avise al área de TI.", "IA local · modo rápido"),
        ), false, true) {}
    }
}
