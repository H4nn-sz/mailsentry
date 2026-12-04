package pe.mailsentry.mobile.servicio

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.provider.Telephony

/** Revisa cada SMS al llegar (antismishing). No lo guarda, no lo borra y no lo envía a ningún lado. */
class ReceptorSms : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Telephony.Sms.Intents.SMS_RECEIVED_ACTION) return
        val partes = Telephony.Sms.Intents.getMessagesFromIntent(intent) ?: return
        // Un SMS largo llega en varias partes: se juntan por remitente
        partes.groupBy { it.displayOriginatingAddress.orEmpty() }.forEach { (remitente, trozos) ->
            val texto = trozos.joinToString("") { it.displayMessageBody.orEmpty() }
            VigilanteMensajes.revisar(context, texto, remitente.ifBlank { "Número oculto" }, "SMS")
        }
    }
}
