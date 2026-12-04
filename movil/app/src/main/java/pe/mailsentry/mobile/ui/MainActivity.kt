package pe.mailsentry.mobile.ui

import android.Manifest
import android.app.role.RoleManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.Forum
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Security
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.lifecycleScope
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import pe.mailsentry.mobile.MailSentryApp
import pe.mailsentry.mobile.ui.pantallas.DialogoCorreo
import pe.mailsentry.mobile.ui.pantallas.PantallaAsistente
import pe.mailsentry.mobile.ui.pantallas.PantallaInicio
import pe.mailsentry.mobile.ui.pantallas.PantallaLlamadas
import pe.mailsentry.mobile.ui.pantallas.PantallaRevisar
import pe.mailsentry.mobile.ui.tema.FondoOscuro
import pe.mailsentry.mobile.ui.tema.MailSentryTheme
import pe.mailsentry.mobile.ui.tema.NaranjaAcento
import pe.mailsentry.mobile.ui.tema.SuperficieOscura
import pe.mailsentry.mobile.ui.tema.TextoSecundario

class MainActivity : ComponentActivity() {

    private val vm: AppViewModel by viewModels()
    private var tieneRol by mutableStateOf(false)
    private var qrParaVincular = false

    private val rolLauncher = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { actualizarRol() }
    private val permisosLauncher = registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { }
    private val archivoLauncher = registerForActivityResult(ActivityResultContracts.GetContent()) { uri -> uri?.let(::revisarArchivo) }
    private val qrLauncher = registerForActivityResult(ScanContract()) { resultado ->
        val texto = resultado.contents ?: return@registerForActivityResult
        if (qrParaVincular || texto.startsWith("mailsentry://")) vm.vincular(texto) else vm.revisarTexto(texto)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        actualizarRol()
        if (savedInstanceState == null) procesarIntent(intent)
        setContent { MailSentryTheme { Aplicacion() } }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        procesarIntent(intent)
    }

    override fun onResume() {
        super.onResume()
        actualizarRol()
    }

    /** Lo que llega desde «Compartir» (WhatsApp, SMS, Gmail) o desde el enlace de vinculación. */
    private fun procesarIntent(intent: Intent?) {
        intent?.getStringExtra("numero_analizado")?.let { numero ->
            vm.pestana = Pestana.REVISAR
            vm.revisarTexto(numero)
            return
        }
        when (intent?.action) {
            Intent.ACTION_VIEW -> intent.dataString?.let { if (it.startsWith("mailsentry://")) vm.vincular(it) }
            Intent.ACTION_SEND -> {
                val adjunto = if (Build.VERSION.SDK_INT >= 33) intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
                else @Suppress("DEPRECATION") intent.getParcelableExtra(Intent.EXTRA_STREAM)
                val texto = intent.getStringExtra(Intent.EXTRA_TEXT)
                when {
                    adjunto != null -> revisarArchivo(adjunto)
                    !texto.isNullOrBlank() -> vm.revisarTexto(texto)
                }
            }
        }
    }

    private fun revisarArchivo(uri: Uri) {
        lifecycleScope.launch {
            val (nombre, datos) = withContext(Dispatchers.IO) { leerArchivo(uri) }
            vm.revisarArchivo(nombre, datos)
        }
    }

    /** Lee como mucho 32 MB; null si es más grande. El archivo nunca se abre con otra app ni se instala. */
    private fun leerArchivo(uri: Uri): Pair<String, ByteArray?> {
        var nombre = "archivo"
        contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) nombre = c.getString(0) ?: nombre
        }
        val limite = 32 * 1024 * 1024
        val datos = try {
            contentResolver.openInputStream(uri)?.use { it.readNBytes(limite + 1) }
        } catch (_: Exception) {
            null
        }
        return nombre to datos?.takeIf { it.size <= limite }
    }

    private fun escanearQr(paraVincular: Boolean) {
        qrParaVincular = paraVincular
        qrLauncher.launch(ScanOptions().apply {
            setDesiredBarcodeFormats(ScanOptions.QR_CODE)
            setPrompt(if (paraVincular) "Apunte al código de Celulares en el panel de MailSentry" else "Apunte al código QR que quiere revisar")
            setBeepEnabled(false)
            setOrientationLocked(true)
        })
    }

    private fun actualizarRol() {
        val rm = getSystemService(Context.ROLE_SERVICE) as? RoleManager
        tieneRol = rm?.isRoleHeld(RoleManager.ROLE_CALL_SCREENING) == true
    }

    private fun solicitarRol() {
        val rm = getSystemService(Context.ROLE_SERVICE) as RoleManager
        if (rm.isRoleAvailable(RoleManager.ROLE_CALL_SCREENING)) rolLauncher.launch(rm.createRequestRoleIntent(RoleManager.ROLE_CALL_SCREENING))
        else Toast.makeText(this, "Este teléfono no permite filtrar llamadas a otras apps.", Toast.LENGTH_LONG).show()
    }

    private fun solicitarPermisos() {
        val permisos = mutableListOf(Manifest.permission.READ_CONTACTS)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) permisos += Manifest.permission.POST_NOTIFICATIONS
        permisosLauncher.launch(permisos.toTypedArray())
    }

    @OptIn(ExperimentalMaterial3Api::class)
    @Composable
    private fun Aplicacion() {
        val app = application as MailSentryApp
        val bloqueados by app.repositorio.listaNegra().collectAsState(initial = emptyList())
        val historial by app.repositorio.historial().collectAsState(initial = emptyList())
        val totalDirectorio by app.repositorio.totalDirectorio().collectAsState(initial = 0)
        val avisos = remember { SnackbarHostState() }

        LaunchedEffect(vm.mensaje) {
            vm.mensaje?.let { avisos.showSnackbar(it); vm.mensaje = null }
        }

        Scaffold(
            containerColor = FondoOscuro,
            snackbarHost = { SnackbarHost(avisos) },
            topBar = {
                TopAppBar(
                    title = {
                        Row {
                            Text("MailSentry", fontWeight = FontWeight.Bold, color = NaranjaAcento, fontSize = 20.sp)
                            Spacer(Modifier.width(6.dp))
                            Text("Mobile", color = TextoSecundario, fontSize = 14.sp, modifier = Modifier.padding(top = 5.dp))
                        }
                    },
                    colors = TopAppBarDefaults.topAppBarColors(containerColor = FondoOscuro),
                )
            },
            bottomBar = { BarraInferior(vm.pestana) { vm.pestana = it } },
        ) { relleno ->
            androidx.compose.foundation.layout.Column(
                Modifier.fillMaxSize().padding(relleno).verticalScroll(rememberScrollState()).padding(16.dp),
            ) {
                when (vm.pestana) {
                    Pestana.INICIO -> PantallaInicio(
                        vinculado = vm.vinculado, info = vm.info, amenazas = vm.amenazas, cargando = vm.cargando,
                        error = vm.errorServidor, onEscanearVinculo = { escanearQr(true) }, onRefrescar = vm::refrescar,
                        onAbrirCorreo = vm::abrirCorreo, onDesvincular = vm::desvincular, onIrA = { vm.pestana = it },
                    )
                    Pestana.REVISAR -> PantallaRevisar(
                        entrada = vm.entrada, onEntrada = { vm.entrada = it }, revisando = vm.revisando, aviso = vm.avisoRevision,
                        enlace = vm.resultadoEnlace, archivo = vm.resultadoArchivo, telefono = vm.resultadoTelefono,
                        onRevisar = { vm.revisarTexto() }, onEscanearQr = { escanearQr(false) },
                        onElegirArchivo = { archivoLauncher.launch("*/*") },
                        vinculado = vm.vinculado, onReportarNumero = { vm.reportarEstafa(it) },
                    )
                    Pestana.LLAMADAS -> PantallaLlamadas(
                        tieneRol = tieneRol, identificarTodas = vm.identificarTodas, rechazarWangiri = vm.rechazarWangiri,
                        historial = historial, bloqueados = bloqueados, vinculado = vm.vinculado, empresa = vm.info?.empresa,
                        totalDirectorio = totalDirectorio, onActivar = ::solicitarRol, onPermisos = ::solicitarPermisos,
                        onIdentificarTodas = vm::cambiarIdentificarTodas, onRechazarWangiri = vm::cambiarRechazarWangiri,
                        onReportar = { vm.reportarEstafa(it) }, onBloquear = { vm.bloquear(it) },
                        onQuitar = { vm.quitarBloqueo(it) }, onBorrarHistorial = { vm.borrarHistorial() },
                    )
                    Pestana.ASISTENTE -> PantallaAsistente(vm.chat, vm.preguntando, vm.vinculado) { vm.preguntar(it) }
                }
            }
            vm.detalle?.let { d ->
                DialogoCorreo(d, onCerrar = { vm.detalle = null }, onPreguntar = {
                    vm.detalle = null
                    vm.preguntar("¿Qué hago con este correo: «${d.amenaza.asunto}»?", d.amenaza.id)
                })
            }
        }
    }
}

@Composable
fun BarraInferior(actual: Pestana, onCambiar: (Pestana) -> Unit) {
    NavigationBar(containerColor = SuperficieOscura) {
        val colores = NavigationBarItemDefaults.colors(selectedIconColor = NaranjaAcento, selectedTextColor = NaranjaAcento,
            indicatorColor = NaranjaAcento.copy(alpha = 0.15f))
        listOf(
            Triple(Pestana.INICIO, "Inicio", Icons.Default.Home),
            Triple(Pestana.REVISAR, "Revisar", Icons.Default.Security),
            Triple(Pestana.LLAMADAS, "Llamadas", Icons.Default.Call),
            Triple(Pestana.ASISTENTE, "Asistente", Icons.Default.Forum),
        ).forEach { (pestana, texto, icono) ->
            NavigationBarItem(selected = actual == pestana, onClick = { onCambiar(pestana) },
                icon = { Icon(icono, null) }, label = { Text(texto) }, colors = colores)
        }
    }
}
