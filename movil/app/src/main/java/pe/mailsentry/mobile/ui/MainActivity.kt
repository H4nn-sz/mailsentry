package pe.mailsentry.mobile.ui

import pe.mailsentry.mobile.ui.tema.RojoPeligro
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.material3.TextButton
import androidx.compose.material3.AlertDialog
import androidx.compose.ui.res.vectorResource
import androidx.compose.ui.graphics.vector.ImageVector
import android.Manifest
import android.app.role.RoleManager
import android.content.ActivityNotFoundException
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import android.provider.Settings
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AutoAwesome
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.GppGood
import androidx.compose.material.icons.filled.GppMaybe
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.TravelExplore
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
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
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import pe.mailsentry.mobile.MailSentryApp
import pe.mailsentry.mobile.R
import androidx.compose.foundation.Image
import androidx.compose.ui.res.painterResource
import pe.mailsentry.mobile.servicio.LectorNotificaciones
import pe.mailsentry.mobile.ui.pantallas.DialogoCorreo
import pe.mailsentry.mobile.ui.pantallas.PantallaAsistente
import pe.mailsentry.mobile.ui.pantallas.PantallaInicio
import pe.mailsentry.mobile.ui.pantallas.PantallaLlamadas
import pe.mailsentry.mobile.ui.pantallas.PantallaPermisos
import pe.mailsentry.mobile.ui.pantallas.PantallaRevisar
import pe.mailsentry.mobile.ui.pantallas.Permiso
import pe.mailsentry.mobile.ui.pantallas.Resumen
import pe.mailsentry.mobile.ui.tema.ColorIa
import pe.mailsentry.mobile.ui.tema.FondoOscuro
import pe.mailsentry.mobile.ui.tema.MailSentryTheme
import pe.mailsentry.mobile.ui.tema.Acento
import pe.mailsentry.mobile.ui.tema.SuperficieOscura
import pe.mailsentry.mobile.ui.tema.TextoPrincipal
import pe.mailsentry.mobile.ui.tema.TextoSecundario
import pe.mailsentry.mobile.ui.tema.VerdeSeguro

class MainActivity : ComponentActivity() {

    private val vm: AppViewModel by viewModels()
    private var concedidos by mutableStateOf<Set<Permiso>>(emptySet())
    private var mensajesRevisados by mutableStateOf(0)
    private var qrParaVincular = false

    /** «Activar toda la protección»: se piden uno tras otro los permisos que faltan, una vez cada uno. */
    private var guiado = false
    private val yaPedidos = mutableSetOf<Permiso>()
    private var esperandoAjustes = false

    private val rolLauncher = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { actualizarPermisos(); seguirGuiado() }
    private val permisosLauncher = registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { actualizarPermisos(); seguirGuiado() }
    private val archivoLauncher = registerForActivityResult(ActivityResultContracts.GetContent()) { uri -> uri?.let(::revisarArchivo) }
    private val qrLauncher = registerForActivityResult(ScanContract()) { resultado ->
        val texto = resultado.contents ?: return@registerForActivityResult
        if (qrParaVincular || texto.startsWith("mailsentry://")) vm.vincular(texto) else vm.revisarTexto(texto, "qr")
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        // La app siempre es oscura: iconos claros en las barras del sistema, aunque el teléfono use tema claro
        enableEdgeToEdge(SystemBarStyle.dark(android.graphics.Color.TRANSPARENT), SystemBarStyle.dark(android.graphics.Color.TRANSPARENT))
        super.onCreate(savedInstanceState)
        actualizarPermisos()
        if (savedInstanceState == null) procesarIntent(intent)
        setContent { MailSentryTheme { Aplicacion() } }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        procesarIntent(intent)
    }

    override fun onResume() {
        super.onResume()
        actualizarPermisos()
        // Al volver de una pantalla de Ajustes (ventana flotante, lector de notificaciones) sigue el recorrido
        if (guiado && esperandoAjustes) {
            esperandoAjustes = false
            window.decorView.postDelayed({ seguirGuiado() }, 350)
        }
    }

    /** Lo que llega desde «Compartir» (WhatsApp, SMS, Gmail), desde un aviso o desde el enlace de vinculación. */
    private fun procesarIntent(intent: Intent?) {
        intent?.getStringExtra("numero_analizado")?.let { numero ->
            vm.mostrarPermisos = false
            vm.revisarTexto(numero)
            return
        }
        intent?.getStringExtra("mensaje_analizado")?.let { mensaje ->
            vm.mostrarPermisos = false
            vm.revisarTexto(mensaje)
            return
        }
        when (intent?.action) {
            Intent.ACTION_VIEW -> intent.dataString?.let { if (it.startsWith("mailsentry://")) vm.vincular(it) }
            Intent.ACTION_SEND -> {
                val adjunto = if (Build.VERSION.SDK_INT >= 33) intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
                else @Suppress("DEPRECATION") intent.getParcelableExtra(Intent.EXTRA_STREAM)
                val texto = intent.getStringExtra(Intent.EXTRA_TEXT)
                vm.mostrarPermisos = false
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
            setPrompt(if (paraVincular) "Apunte al código de Celulares en el panel de MailSentry" else "Apunte al código QR: se revisa antes de abrir nada")
            setBeepEnabled(false)
            setOrientationLocked(true)
        })
    }

    // ------------------------------------------------------------------ permisos

    private fun tiene(permiso: String) = ContextCompat.checkSelfPermission(this, permiso) == PackageManager.PERMISSION_GRANTED

    private fun actualizarPermisos() {
        val rm = getSystemService(Context.ROLE_SERVICE) as? RoleManager
        concedidos = buildSet {
            if (rm?.isRoleHeld(RoleManager.ROLE_CALL_SCREENING) == true) add(Permiso.LLAMADAS)
            if (Settings.canDrawOverlays(this@MainActivity)) add(Permiso.VENTANA)
            if (tiene(Manifest.permission.READ_PHONE_STATE)) add(Permiso.TELEFONO)
            if (tiene(Manifest.permission.READ_CONTACTS)) add(Permiso.CONTACTOS)
            if (NotificationManagerCompat.from(this@MainActivity).areNotificationsEnabled() &&
                (Build.VERSION.SDK_INT < 33 || tiene(Manifest.permission.POST_NOTIFICATIONS))) add(Permiso.NOTIFICACIONES)
            if (tiene(Manifest.permission.RECEIVE_SMS)) add(Permiso.SMS)
            if (packageName in NotificationManagerCompat.getEnabledListenerPackages(this@MainActivity)) add(Permiso.MENSAJERIA)
            if (tiene(Manifest.permission.CAMERA)) add(Permiso.CAMARA)
        }
        mensajesRevisados = (application as MailSentryApp).mensajesRevisados
    }

    private fun activarTodo() {
        guiado = true
        yaPedidos.clear()
        seguirGuiado()
    }

    private fun seguirGuiado() {
        if (!guiado) return
        val siguiente = Permiso.entries.firstOrNull { it !in concedidos && it !in yaPedidos }
        if (siguiente == null) {
            guiado = false
            if (Permiso.entries.all { it in concedidos }) vm.mensaje = "Listo: la protección completa está activa."
            return
        }
        // Los permisos normales de Android se piden todos juntos en un solo paso
        val enLote = setOf(Permiso.TELEFONO, Permiso.CONTACTOS, Permiso.NOTIFICACIONES, Permiso.SMS, Permiso.CAMARA)
        if (siguiente in enLote) yaPedidos += enLote else yaPedidos += siguiente
        activar(siguiente, enLote = siguiente in enLote)
    }

    private fun activar(p: Permiso, enLote: Boolean = false) {
        try {
            when (p) {
                Permiso.LLAMADAS -> {
                    val rm = getSystemService(Context.ROLE_SERVICE) as RoleManager
                    if (rm.isRoleAvailable(RoleManager.ROLE_CALL_SCREENING)) rolLauncher.launch(rm.createRequestRoleIntent(RoleManager.ROLE_CALL_SCREENING))
                    else { Toast.makeText(this, "Este teléfono no permite identificar llamadas con otras apps.", Toast.LENGTH_LONG).show(); seguirGuiado() }
                }
                Permiso.VENTANA -> {
                    esperandoAjustes = true
                    if (guiado) Toast.makeText(this, "Active «Permitir mostrar sobre otras apps» y vuelva", Toast.LENGTH_LONG).show()
                    startActivity(Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, Uri.parse("package:$packageName")))
                }
                Permiso.MENSAJERIA -> {
                    esperandoAjustes = true
                    if (guiado) Toast.makeText(this, "Active MailSentry en la lista y vuelva", Toast.LENGTH_LONG).show()
                    val intent = if (Build.VERSION.SDK_INT >= 30) Intent(Settings.ACTION_NOTIFICATION_LISTENER_DETAIL_SETTINGS)
                        .putExtra(Settings.EXTRA_NOTIFICATION_LISTENER_COMPONENT_NAME, ComponentName(this, LectorNotificaciones::class.java).flattenToString())
                    else Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)
                    try { startActivity(intent) } catch (_: ActivityNotFoundException) { startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)) }
                }
                else -> {
                    val lista = if (enLote) listOf(Permiso.TELEFONO, Permiso.CONTACTOS, Permiso.NOTIFICACIONES, Permiso.SMS, Permiso.CAMARA)
                        .filter { it !in concedidos } else listOf(p)
                    val permisos = lista.flatMap { permisosDe(it) }
                    if (permisos.isEmpty()) {
                        // Avisos apagados desde Ajustes (no por permiso): se abre la pantalla de avisos de la app
                        if (p == Permiso.NOTIFICACIONES) esperandoAjustes = true
                        if (p == Permiso.NOTIFICACIONES) startActivity(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, packageName))
                        else seguirGuiado()
                    } else permisosLauncher.launch(permisos.toTypedArray())
                }
            }
        } catch (_: ActivityNotFoundException) {
            abrirAjustesApp()
        }
    }

    private fun permisosDe(p: Permiso): List<String> = when (p) {
        Permiso.TELEFONO -> listOf(Manifest.permission.READ_PHONE_STATE)
        Permiso.CONTACTOS -> listOf(Manifest.permission.READ_CONTACTS)
        Permiso.NOTIFICACIONES -> if (Build.VERSION.SDK_INT >= 33) listOf(Manifest.permission.POST_NOTIFICATIONS) else emptyList()
        Permiso.SMS -> listOf(Manifest.permission.RECEIVE_SMS)
        Permiso.CAMARA -> listOf(Manifest.permission.CAMERA)
        else -> emptyList()
    }

    private fun abrirAjustesApp() {
        startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName")))
    }

    // ------------------------------------------------------------------ interfaz

    @OptIn(ExperimentalMaterial3Api::class)
    @Composable
    private fun Aplicacion() {
        val app = application as MailSentryApp
        val bloqueados by app.repositorio.listaNegra().collectAsState(initial = emptyList())
        val historial by app.repositorio.historial().collectAsState(initial = emptyList())
        val mensajes by app.repositorio.mensajes().collectAsState(initial = emptyList())
        val totalDirectorio by app.repositorio.totalDirectorio().collectAsState(initial = 0)
        val avisos = remember { SnackbarHostState() }

        LaunchedEffect(vm.mensaje) {
            vm.mensaje?.let { avisos.showSnackbar(it); vm.mensaje = null }
        }
        BackHandler(enabled = vm.mostrarPermisos && app.bienvenidaVista) { vm.cerrarPermisos() }
        BackHandler(enabled = !vm.mostrarPermisos && vm.pestana != Pestana.INICIO) { vm.pestana = Pestana.INICIO }

        vm.vinculoPendiente?.let {
            DialogoVinculo(it.servidor, vm.servidorActual, onConfirmar = vm::confirmarVinculo, onCancelar = vm::cancelarVinculo)
        }

        val completo = Permiso.entries.filter { it.esencial }.all { it in concedidos }
        Scaffold(
            containerColor = FondoOscuro,
            snackbarHost = { SnackbarHost(avisos) },
            topBar = {
                TopAppBar(
                    title = { Marca() },
                    actions = {
                        IconButton(onClick = { vm.mostrarPermisos = true }) {
                            Icon(if (completo) Icons.Default.GppGood else Icons.Default.GppMaybe, "Permisos de protección",
                                tint = if (completo) VerdeSeguro else Acento)
                        }
                    },
                    colors = TopAppBarDefaults.topAppBarColors(containerColor = FondoOscuro),
                )
            },
            bottomBar = { if (!vm.mostrarPermisos) BarraInferior(vm.pestana) { vm.pestana = it } },
        ) { relleno ->
            Column(
                Modifier.fillMaxSize().padding(relleno).verticalScroll(rememberScrollState()).padding(horizontal = 14.dp, vertical = 8.dp),
            ) {
                if (vm.mostrarPermisos) {
                    PantallaPermisos(concedidos, primeraVez = !app.bienvenidaVista, onActivarTodo = ::activarTodo,
                        onActivar = { guiado = false; activar(it, enLote = false) }, onAjustesApp = ::abrirAjustesApp,
                        onContinuar = { vm.cerrarPermisos() })
                    return@Column
                }
                when (vm.pestana) {
                    Pestana.INICIO -> PantallaInicio(
                        vinculado = vm.vinculado, info = vm.info, amenazas = vm.amenazas, cargando = vm.cargando,
                        error = vm.errorServidor, onEscanearVinculo = { escanearQr(true) }, onRefrescar = vm::refrescar,
                        onAbrirCorreo = vm::abrirCorreo, onDesvincular = vm::desvincular, onIrA = { vm.pestana = it },
                        concedidos = concedidos,
                        resumen = Resumen(
                            llamadas = historial.size,
                            detenidas = historial.count { it.accion != "permitida" || it.nivel == "PELIGROSO" },
                            mensajes = mensajesRevisados,
                            estafas = mensajes.size,
                        ),
                        onPermisos = { vm.mostrarPermisos = true }, onEscanearQr = { escanearQr(false) },
                        onElegirArchivo = { archivoLauncher.launch("*/*") },
                    )
                    Pestana.REVISAR -> PantallaRevisar(
                        entrada = vm.entrada, onEntrada = { vm.entrada = it }, revisando = vm.revisando, aviso = vm.avisoRevision,
                        enlace = vm.resultadoEnlace, archivo = vm.resultadoArchivo, telefono = vm.resultadoTelefono,
                        onRevisar = { vm.revisarTexto() }, onEscanearQr = { escanearQr(false) },
                        onElegirArchivo = { archivoLauncher.launch("*/*") },
                        vinculado = vm.vinculado, onReportarNumero = { vm.reportarEstafa(it) },
                        mensajes = mensajes, onAbrirMensaje = { vm.revisarTexto(it) }, onBorrarMensajes = { vm.borrarMensajes() },
                    )
                    Pestana.LLAMADAS -> PantallaLlamadas(
                        tieneRol = Permiso.LLAMADAS in concedidos, identificarTodas = vm.identificarTodas, rechazarWangiri = vm.rechazarWangiri,
                        historial = historial, bloqueados = bloqueados, vinculado = vm.vinculado, empresa = vm.info?.empresa,
                        totalDirectorio = totalDirectorio, onActivar = { activar(Permiso.LLAMADAS) }, onPermisos = { vm.mostrarPermisos = true },
                        onIdentificarTodas = vm::cambiarIdentificarTodas, onRechazarWangiri = vm::cambiarRechazarWangiri,
                        onReportar = { vm.reportarEstafa(it) }, onBloquear = { vm.bloquear(it) },
                        onQuitar = { vm.quitarBloqueo(it) }, onBorrarHistorial = { vm.borrarHistorial() },
                        ventanaEnLlamadas = vm.ventanaEnLlamadas, puedeVentana = Permiso.VENTANA in concedidos,
                        onVentana = vm::cambiarVentanaEnLlamadas,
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

/** Logotipo de MailSentry (el ojo vigilante, igual que en la web y el programa de escritorio) y el nombre. */
@Composable
fun Marca() {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Image(painterResource(R.drawable.logo_mailsentry), "MailSentry", Modifier.size(width = 62.dp, height = 24.dp))
        Spacer(Modifier.width(12.dp))
        Column {
            Row(verticalAlignment = Alignment.Bottom) {
                Text("Mail", fontWeight = FontWeight.ExtraBold, color = TextoPrincipal, fontSize = 24.sp, lineHeight = 26.sp)
                Text("Sentry", fontWeight = FontWeight.ExtraBold, color = TextoPrincipal, fontSize = 24.sp, lineHeight = 26.sp)
            }
            Text("Llamadas · Mensajes · Antivirus", color = TextoSecundario, fontSize = 12.5.sp, lineHeight = 15.sp,
                fontWeight = FontWeight.Medium)
        }
    }
}

@Composable
fun BarraInferior(actual: Pestana, onCambiar: (Pestana) -> Unit) {
    NavigationBar(containerColor = SuperficieOscura, tonalElevation = 0.dp) {
        listOf(
            Triple(Pestana.INICIO, "Inicio", Icons.Default.Home),
            Triple(Pestana.REVISAR, "Revisar", Icons.Default.TravelExplore),
            Triple(Pestana.LLAMADAS, "Llamadas", Icons.Default.Call),
            Triple(Pestana.ASISTENTE, "IA", ImageVector.vectorResource(R.drawable.ic_ojo)),
        ).forEach { (pestana, texto, icono) ->
            val color = if (pestana == Pestana.ASISTENTE) ColorIa else Acento
            NavigationBarItem(selected = actual == pestana, onClick = { onCambiar(pestana) },
                icon = { Icon(icono, null, Modifier.size(if (pestana == Pestana.ASISTENTE) 31.dp else 27.dp)) },
                label = { Text(texto, fontSize = 13.5.sp, fontWeight = if (actual == pestana) FontWeight.ExtraBold else FontWeight.SemiBold) },
                colors = NavigationBarItemDefaults.colors(selectedIconColor = color, selectedTextColor = color,
                    indicatorColor = color.copy(alpha = 0.16f), unselectedIconColor = TextoSecundario, unselectedTextColor = TextoSecundario))
        }
    }
}

/** Confirmación antes de vincular: muestra a qué servidor irán los datos. */
@Composable
fun DialogoVinculo(servidor: String, actual: String?, onConfirmar: () -> Unit, onCancelar: () -> Unit) {
    AlertDialog(
        onDismissRequest = onCancelar,
        containerColor = SuperficieOscura,
        title = { Text("¿Vincular este celular?") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Los archivos, enlaces y preguntas que revise se enviarán a este servidor:")
                Text(servidor, color = TextoPrincipal, fontWeight = FontWeight.Bold)
                if (actual != null && actual != servidor) Text("Reemplaza a su vínculo actual: $actual", color = RojoPeligro)
                Text("Acepte solo si usted pidió el código en el panel de su empresa.")
            }
        },
        confirmButton = { TextButton(onClick = onConfirmar) { Text("Vincular") } },
        dismissButton = { TextButton(onClick = onCancelar) { Text("Cancelar") } },
    )
}
