package pe.mailsentry.mobile.servicio

import android.app.Notification
import android.os.Build
import android.os.Parcelable
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification

/**
 * Lee las notificaciones de las apps de mensajería (WhatsApp, Telegram, Messenger…) para revisar los
 * enlaces y textos que llegan por ahí. Solo mira esas apps; el resto de notificaciones se ignora.
 */
class LectorNotificaciones : NotificationListenerService() {

    override fun onNotificationPosted(sbn: StatusBarNotification) {
        val aplicacion = APPS[sbn.packageName] ?: return
        val n = sbn.notification ?: return
        if (n.flags and Notification.FLAG_GROUP_SUMMARY != 0) return // el resumen «5 mensajes nuevos» no trae texto útil
        val extras = n.extras ?: return
        val remitente = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString().orEmpty()

        // Estilo de mensajería: cada mensaje viene aparte; si no, el texto largo o el corto
        val mensajes = if (Build.VERSION.SDK_INT >= 33) extras.getParcelableArray(Notification.EXTRA_MESSAGES, Parcelable::class.java)
            else @Suppress("DEPRECATION") extras.getParcelableArray(Notification.EXTRA_MESSAGES)
        val textos = mensajes?.mapNotNull { (it as? android.os.Bundle)?.getCharSequence("text")?.toString() }?.takeLast(3)
            ?: listOfNotNull((extras.getCharSequence(Notification.EXTRA_BIG_TEXT) ?: extras.getCharSequence(Notification.EXTRA_TEXT))?.toString())
        textos.forEach { VigilanteMensajes.revisar(this, it, remitente.ifBlank { aplicacion }, aplicacion) }
    }

    companion object {
        val APPS = mapOf(
            "com.whatsapp" to "WhatsApp",
            "com.whatsapp.w4b" to "WhatsApp Business",
            "org.telegram.messenger" to "Telegram",
            "com.facebook.orca" to "Messenger",
            "com.instagram.android" to "Instagram",
            "com.google.android.apps.messaging" to "Mensajes",
            "com.samsung.android.messaging" to "Mensajes",
            "com.android.mms" to "Mensajes",
        )
    }
}
