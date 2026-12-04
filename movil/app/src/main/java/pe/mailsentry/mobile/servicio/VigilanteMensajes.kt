package pe.mailsentry.mobile.servicio

import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import kotlinx.coroutines.launch
import pe.mailsentry.mobile.MailSentryApp
import pe.mailsentry.mobile.datos.locales.MensajeRevisado
import pe.mailsentry.mobile.dominio.gestor.AnalizadorMensajes
import pe.mailsentry.mobile.ui.MainActivity

/**
 * Antismishing automático: revisa cada SMS o mensaje de WhatsApp/Telegram al llegar, dentro del celular,
 * y avisa solo si encuentra riesgo. Los mensajes normales no se guardan en ningún lado.
 */
object VigilanteMensajes {

    private val recientes = ArrayDeque<Int>()

    /** Un mensaje llega a veces dos veces (el SMS y su notificación, o una notificación que se actualiza). */
    @Synchronized
    private fun yaRevisado(texto: String): Boolean {
        val huella = texto.trim().hashCode()
        if (huella in recientes) return true
        recientes.addLast(huella)
        if (recientes.size > 60) recientes.removeFirst()
        return false
    }

    fun revisar(context: Context, texto: String, remitente: String, aplicacion: String) {
        val app = context.applicationContext as? MailSentryApp ?: return
        if (!app.revisarMensajes || texto.trim().length < 12 || yaRevisado(texto)) return
        app.contarMensajeRevisado()
        val r = AnalizadorMensajes.analizar(texto, "mensaje")
        if (r.veredicto == "legitimo") return
        val motivo = r.senales.firstOrNull()?.titulo ?: r.resumen
        app.alcanceApp.launch {
            try {
                app.repositorio.guardarMensaje(MensajeRevisado(
                    aplicacion = aplicacion, remitente = remitente.take(60), extracto = texto.trim().take(160),
                    enlace = if (r.url.startsWith("http")) r.url else "", veredicto = r.veredicto, puntaje = r.puntaje, motivo = motivo,
                ))
            } catch (_: Exception) {
                // el aviso importa más que el registro
            }
        }
        avisar(context, r.veredicto, remitente, aplicacion, motivo, r.recomendacion, texto)
    }

    private fun avisar(context: Context, veredicto: String, remitente: String, aplicacion: String, motivo: String,
                       recomendacion: String, texto: String) {
        val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val abrir = PendingIntent.getActivity(context, texto.hashCode(),
            Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
                putExtra("mensaje_analizado", texto)
            }, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        val peligro = veredicto == "phishing"
        val titulo = (if (peligro) "Estafa en un mensaje de " else "Mensaje sospechoso de ") + aplicacion
        val n = NotificationCompat.Builder(context, MailSentryApp.CANAL_ID_MENSAJES)
            .setSmallIcon(android.R.drawable.stat_notify_error)
            .setColor(if (peligro) 0xFFEF4444.toInt() else 0xFFF59E0B.toInt())
            .setContentTitle(titulo)
            .setSubText(remitente)
            .setContentText(motivo)
            .setStyle(NotificationCompat.BigTextStyle().bigText("$motivo\n\n$recomendacion"))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_MESSAGE)
            .setContentIntent(abrir)
            .setAutoCancel(true)
            .build()
        try {
            manager.notify(7000 + (texto.hashCode() and 0x3FF), n)
        } catch (_: SecurityException) {
            // sin permiso de notificaciones
        }
    }
}
