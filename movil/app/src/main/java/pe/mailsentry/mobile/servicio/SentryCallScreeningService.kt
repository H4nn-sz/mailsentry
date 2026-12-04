package pe.mailsentry.mobile.servicio

import android.os.Build
import android.telecom.Call
import android.telecom.CallScreeningService
import androidx.annotation.RequiresApi
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import pe.mailsentry.mobile.MailSentryApp
import pe.mailsentry.mobile.dominio.modelo.EvaluacionLlamada
import pe.mailsentry.mobile.dominio.modelo.NivelRiesgo

@RequiresApi(Build.VERSION_CODES.Q)
class SentryCallScreeningService : CallScreeningService() {

    private val servicioScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    override fun onScreenCall(callDetails: Call.Details) {
        // Solo analizamos llamadas entrantes
        if (callDetails.callDirection != Call.Details.DIRECTION_INCOMING) {
            respondToCall(callDetails, CallResponse.Builder().build())
            return
        }

        val handle = callDetails.handle
        val numero = handle?.schemeSpecificPart?.trim() ?: ""

        // Si no hay número (llamada oculta o restringida), permitir sin acción
        if (numero.isBlank()) {
            respondToCall(callDetails, CallResponse.Builder().build())
            return
        }

        val app = application as? MailSentryApp
        val repo = app?.repositorio

        if (repo == null) {
            respondToCall(callDetails, CallResponse.Builder().build())
            return
        }

        servicioScope.launch {
            // Protección contra demoras: Si el análisis excede los 2.2 segundos,
            // se responde permitiendo la llamada (fail-open) para no bloquear llamadas legítimas.
            val evaluacion: EvaluacionLlamada? = withTimeoutOrNull(2200L) {
                repo.evaluarNumero(numero)
            }

            if (evaluacion == null) {
                // Timeout agotado o fallo inesperado: permitir llamada
                respondToCall(callDetails, CallResponse.Builder().build())
                return@launch
            }

            val responseBuilder = CallResponse.Builder()

            if (evaluacion.bloquearLlamada) {
                responseBuilder.setDisallowCall(true)
                responseBuilder.setRejectCall(true)
                responseBuilder.setSkipCallLog(false)
                responseBuilder.setSkipNotification(false)
            } else if (evaluacion.silenciarLlamada) {
                responseBuilder.setSilenceCall(true)
            }

            respondToCall(callDetails, responseBuilder.build())

            // Desplegar notificación informativa si es un número desconocido o sospechoso
            if (evaluacion.nivelRiesgo != NivelRiesgo.SEGURO) {
                NotificadorLlamada.mostrarAlertaLlamada(this@SentryCallScreeningService, evaluacion)
            }
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        servicioScope.cancel()
    }
}
