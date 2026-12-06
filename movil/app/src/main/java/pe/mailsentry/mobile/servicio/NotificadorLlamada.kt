package pe.mailsentry.mobile.servicio

import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import pe.mailsentry.mobile.MailSentryApp
import pe.mailsentry.mobile.dominio.modelo.EvaluacionLlamada
import pe.mailsentry.mobile.dominio.modelo.NivelRiesgo
import pe.mailsentry.mobile.ui.MainActivity

/**
 * Identificador de llamadas: aviso flotante mientras suena el teléfono, con país, tipo de línea, operador
 * y riesgo. Se ve encima de lo que esté usando; con la pantalla bloqueada aparece en la pantalla de bloqueo.
 */
object NotificadorLlamada {

    private const val NOTIFICACION_ID = 9001

    fun mostrarAlertaLlamada(context: Context, evaluacion: EvaluacionLlamada, accion: String = "permitida") {
        val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager

        val intent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra("numero_analizado", evaluacion.numero)
        }
        val pendingIntent = PendingIntent.getActivity(
            context, 0, intent, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val color = when (evaluacion.nivelRiesgo) {
            NivelRiesgo.PELIGROSO -> 0xFFAD4545.toInt()
            NivelRiesgo.SOSPECHOSO -> 0xFF9C7C3C.toInt()
            NivelRiesgo.INFORMATIVO -> 0xFF6E7B80.toInt()
            NivelRiesgo.SEGURO -> 0xFF3F8A60.toInt()
        }
        val numero = evaluacion.infoTelefono?.formatoInternacional?.ifBlank { null } ?: evaluacion.numero
        val estado = when (accion) {
            "rechazada" -> "Llamada rechazada · "
            "silenciada" -> "Llamada silenciada · "
            else -> ""
        }
        val cuerpo = buildString {
            append(evaluacion.subtitulo)
            if (evaluacion.nivelRiesgo != NivelRiesgo.SEGURO || evaluacion.titular.startsWith("🏢")) {
                append("\n\n").append(evaluacion.recomendacion)
            }
        }

        val notificacion = NotificationCompat.Builder(context, MailSentryApp.CANAL_ID_LLAMADAS)
            .setSmallIcon(if (evaluacion.nivelRiesgo == NivelRiesgo.PELIGROSO) android.R.drawable.stat_notify_error
                else android.R.drawable.sym_call_incoming)
            .setColor(color)
            .setContentTitle(evaluacion.titular)
            .setSubText(estado + numero)
            .setContentText(evaluacion.subtitulo)
            .setStyle(NotificationCompat.BigTextStyle().bigText(cuerpo))
            .setPriority(NotificationCompat.PRIORITY_MAX)
            .setCategory(NotificationCompat.CATEGORY_CALL)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setContentIntent(pendingIntent)
            .setAutoCancel(true)
            .setTimeoutAfter(if (evaluacion.nivelRiesgo == NivelRiesgo.SEGURO) 30_000L else 120_000L)
            .build()

        try {
            manager.notify(NOTIFICACION_ID, notificacion)
        } catch (_: SecurityException) {
            // sin permiso de notificaciones (Android 13+): la llamada sigue igual
        }
    }

    fun cancelarAlerta(context: Context) {
        val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        manager.cancel(NOTIFICACION_ID)
    }
}
