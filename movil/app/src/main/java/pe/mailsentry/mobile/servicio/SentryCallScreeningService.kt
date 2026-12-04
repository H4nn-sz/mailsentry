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
import pe.mailsentry.mobile.dominio.modelo.FuenteEvaluacion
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

        if (app == null || repo == null) {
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
            val rechazar = evaluacion.bloquearLlamada ||
                (app.rechazarWangiri && evaluacion.infoTelefono?.esWangiri == true)

            val accion = when {
                rechazar -> {
                    responseBuilder.setDisallowCall(true)
                    responseBuilder.setRejectCall(true)
                    responseBuilder.setSkipCallLog(false)
                    responseBuilder.setSkipNotification(false)
                    "rechazada"
                }
                evaluacion.silenciarLlamada -> {
                    responseBuilder.setSilenceCall(true)
                    "silenciada"
                }
                else -> "permitida"
            }

            respondToCall(callDetails, responseBuilder.build())

            // Los contactos de la agenda no se registran ni se anuncian: ya sabe quién es.
            if (evaluacion.fuente == FuenteEvaluacion.CONTACTO_CONOCIDO) return@launch

            // Identificador de llamadas: en cada número desconocido (o solo en los de riesgo, según el ajuste).
            val anunciar = app.identificarTodas || evaluacion.nivelRiesgo != NivelRiesgo.SEGURO
            if (anunciar) {
                // Ventana sobre la llamada (como Truecaller) mientras suena; la notificación queda para los de riesgo
                // o si no hay permiso para la ventana. Una llamada rechazada no suena: basta la notificación.
                val conVentana = accion != "rechazada" && app.ventanaEnLlamadas && VentanaLlamada.puedeMostrarse(app)
                if (conVentana) VentanaLlamada.mostrar(app, evaluacion, accion)
                if (!conVentana || evaluacion.nivelRiesgo != NivelRiesgo.SEGURO) {
                    NotificadorLlamada.mostrarAlertaLlamada(this@SentryCallScreeningService, evaluacion, accion)
                }
            }
            // Android destruye el servicio apenas se responde la llamada: el historial se guarda en el alcance de la app.
            app.alcanceApp.launch {
                try {
                    repo.registrarLlamada(evaluacion, accion)
                } catch (e: Exception) {
                    android.util.Log.w("MailSentry", "No se pudo guardar la llamada en el historial", e) // nunca afecta a la llamada
                }
            }
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        servicioScope.cancel()
    }
}
