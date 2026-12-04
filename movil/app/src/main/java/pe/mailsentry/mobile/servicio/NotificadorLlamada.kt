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

object NotificadorLlamada {

    private const val NOTIFICACION_ID = 9001

    fun mostrarAlertaLlamada(context: Context, evaluacion: EvaluacionLlamada) {
        val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager

        // Si es un contacto conocido o seguro, no saturar la pantalla
        if (evaluacion.nivelRiesgo == NivelRiesgo.SEGURO) {
            return
        }

        val intent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK
            putExtra("numero_analizado", evaluacion.numero)
        }
        val pendingIntent = PendingIntent.getActivity(
            context,
            0,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val iconoColor = when (evaluacion.nivelRiesgo) {
            NivelRiesgo.PELIGROSO -> 0xFFEF4444.toInt() // Rojo
            NivelRiesgo.SOSPECHOSO -> 0xFFF59E0B.toInt() // Amarillo
            NivelRiesgo.INFORMATIVO -> 0xFF3B82F6.toInt() // Azul
            else -> 0xFF10B981.toInt()
        }

        val notification = NotificationCompat.Builder(context, MailSentryApp.CANAL_ID_LLAMADAS)
            .setSmallIcon(android.R.drawable.stat_notify_error)
            .setColor(iconoColor)
            .setContentTitle("${evaluacion.titular} (${evaluacion.numero})")
            .setContentText(evaluacion.subtitulo)
            .setStyle(
                NotificationCompat.BigTextStyle()
                    .bigText("${evaluacion.subtitulo}\n\n💡 Sugerencia: ${evaluacion.recomendacion}")
            )
            .setPriority(NotificationCompat.PRIORITY_MAX)
            .setCategory(NotificationCompat.CATEGORY_CALL)
            .setContentIntent(pendingIntent)
            .setAutoCancel(true)
            .setTimeoutAfter(30000L) // 30 segundos
            .build()

        manager.notify(NOTIFICACION_ID, notification)
    }

    fun cancelarAlerta(context: Context) {
        val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        manager.cancel(NOTIFICACION_ID)
    }
}
