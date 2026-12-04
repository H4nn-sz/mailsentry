package pe.mailsentry.mobile

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import pe.mailsentry.mobile.datos.locales.RegistroDatabase
import pe.mailsentry.mobile.datos.locales.SentryDatabase
import pe.mailsentry.mobile.datos.remotos.ClienteMailSentry
import pe.mailsentry.mobile.datos.seguro.Boveda
import pe.mailsentry.mobile.dominio.gestor.AnalizadorTelefonoOffline
import pe.mailsentry.mobile.dominio.gestor.ReputacionRepositorio

class MailSentryApp : Application() {

    lateinit var baseDatos: SentryDatabase
        private set
    lateinit var analizadorOffline: AnalizadorTelefonoOffline
        private set
    lateinit var repositorio: ReputacionRepositorio
        private set
    lateinit var boveda: Boveda
        private set

    private var clienteCache: Pair<Boveda.Vinculo, ClienteMailSentry>? = null

    /** Trabajo que debe terminar aunque se cierre quien lo pidió (el servicio de llamadas se destruye al responder). */
    val alcanceApp = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    /** Cliente del servidor de la empresa, o null si el celular no está vinculado. */
    fun cliente(): ClienteMailSentry? {
        val vinculo = boveda.leer() ?: return null
        clienteCache?.let { (v, c) -> if (v == vinculo) return c }
        return ClienteMailSentry(vinculo.servidor, vinculo.token).also { clienteCache = vinculo to it }
    }

    override fun onCreate() {
        super.onCreate()
        instancia = this
        boveda = Boveda(this)
        baseDatos = SentryDatabase.obtenerInstancia(this)
        analizadorOffline = AnalizadorTelefonoOffline(this)
        repositorio = ReputacionRepositorio(this, analizadorOffline, baseDatos.listaNegraDao(),
            RegistroDatabase.obtener(this).registroDao()) { cliente() }
        crearCanalesNotificacion()
    }

    private val ajustes by lazy { getSharedPreferences("mailsentry_ajustes", MODE_PRIVATE) }

    /** Mostrar el identificador también en llamadas nacionales sin riesgo (como Truecaller). */
    var identificarTodas: Boolean
        get() = ajustes.getBoolean("identificar_todas", true)
        set(valor) = ajustes.edit().putBoolean("identificar_todas", valor).apply()

    /** Rechazar automáticamente las llamadas Wangiri (por defecto solo se silencian). */
    var rechazarWangiri: Boolean
        get() = ajustes.getBoolean("rechazar_wangiri", false)
        set(valor) = ajustes.edit().putBoolean("rechazar_wangiri", valor).apply()

    /** Revisar los SMS y mensajes de WhatsApp/Telegram al llegar (si se dieron los permisos). */
    var revisarMensajes: Boolean
        get() = ajustes.getBoolean("revisar_mensajes", true)
        set(valor) = ajustes.edit().putBoolean("revisar_mensajes", valor).apply()

    /** Ventana flotante sobre la llamada entrante, como Truecaller (si se dio el permiso). */
    var ventanaEnLlamadas: Boolean
        get() = ajustes.getBoolean("ventana_llamadas", true)
        set(valor) = ajustes.edit().putBoolean("ventana_llamadas", valor).apply()

    /** La bienvenida con los permisos se muestra una vez; luego se llega desde Inicio. */
    var bienvenidaVista: Boolean
        get() = ajustes.getBoolean("bienvenida_vista", false)
        set(valor) = ajustes.edit().putBoolean("bienvenida_vista", valor).apply()

    val mensajesRevisados: Int get() = ajustes.getInt("mensajes_revisados", 0)

    fun contarMensajeRevisado() = ajustes.edit().putInt("mensajes_revisados", mensajesRevisados + 1).apply()

    private fun crearCanalesNotificacion() {
        val llamadas = NotificationChannel(
            CANAL_ID_LLAMADAS,
            getString(R.string.canal_alertas_nombre),
            NotificationManager.IMPORTANCE_HIGH
        ).apply {
            description = getString(R.string.canal_alertas_desc)
            enableVibration(true)
            setShowBadge(true)
        }
        val mensajes = NotificationChannel(CANAL_ID_MENSAJES, "Mensajes peligrosos", NotificationManager.IMPORTANCE_HIGH).apply {
            description = "Aviso cuando un SMS o mensaje de WhatsApp trae una estafa o un enlace falso."
            enableVibration(true)
        }
        (getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager).createNotificationChannels(listOf(llamadas, mensajes))
    }

    companion object {
        const val CANAL_ID_LLAMADAS = "mailsentry_llamadas_canal"
        const val CANAL_ID_MENSAJES = "mailsentry_mensajes_canal"
        lateinit var instancia: MailSentryApp
            private set
    }
}
