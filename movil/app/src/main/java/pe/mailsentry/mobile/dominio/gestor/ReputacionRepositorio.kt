package pe.mailsentry.mobile.dominio.gestor

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import pe.mailsentry.mobile.datos.locales.ContactosHelper
import pe.mailsentry.mobile.datos.locales.ListaNegraDao
import pe.mailsentry.mobile.datos.locales.NumeroBloqueado
import pe.mailsentry.mobile.datos.remotos.ClienteMailSentry
import pe.mailsentry.mobile.dominio.modelo.EvaluacionLlamada
import pe.mailsentry.mobile.dominio.modelo.FuenteEvaluacion
import pe.mailsentry.mobile.dominio.modelo.InformacionTelefono
import pe.mailsentry.mobile.dominio.modelo.NivelRiesgo

class ReputacionRepositorio(
    private val context: Context,
    private val analizadorOffline: AnalizadorTelefonoOffline,
    private val listaNegraDao: ListaNegraDao,
    private val cliente: () -> ClienteMailSentry?,
) {

    /**
     * Evalúa una llamada entrante combinando:
     * 1. Contactos locales (Privacidad absoluta: descarta conocidos de inmediato).
     * 2. Lista negra local.
     * 3. Heurística offline (prefijos, Wangiri, país).
     * 4. Reputación dinámica en backend (con timeout estricto para no demorar la llamada).
     */
    suspend fun evaluarNumero(numeroEntrante: String): EvaluacionLlamada = withContext(Dispatchers.Default) {
        val numeroLimpio = numeroEntrante.trim()

        // 1. Descarte inmediato si es un contacto de la agenda del usuario (local, no sale del dispositivo)
        if (ContactosHelper.esNumeroEnContactos(context, numeroLimpio)) {
            return@withContext EvaluacionLlamada(
                numero = numeroLimpio,
                nivelRiesgo = NivelRiesgo.SEGURO,
                puntaje = 0,
                titular = "Contacto conocido",
                subtitulo = "Número guardado en su agenda telefónica.",
                recomendacion = "Llamada segura.",
                bloquearLlamada = false,
                silenciarLlamada = false,
                fuente = FuenteEvaluacion.CONTACTO_CONOCIDO
            )
        }

        // 2. Análisis heurístico offline inmediato (0 ms de red)
        val infoOffline = analizadorOffline.analizar(numeroLimpio)

        // 3. Revisión de lista negra local en SQLite
        val bloqueoLocal = withContext(Dispatchers.IO) {
            listaNegraDao.buscarPorNumero(infoOffline.numeroE164.ifEmpty { numeroLimpio })
        }
        if (bloqueoLocal != null) {
            return@withContext EvaluacionLlamada(
                numero = numeroLimpio,
                nivelRiesgo = NivelRiesgo.PELIGROSO,
                puntaje = 95,
                titular = "Número bloqueado previamente",
                subtitulo = bloqueoLocal.motivo,
                recomendacion = "Llamada bloqueada según su lista negra local.",
                bloquearLlamada = true,
                silenciarLlamada = true,
                fuente = FuenteEvaluacion.LISTA_NEGRA_LOCAL,
                infoTelefono = infoOffline
            )
        }

        // 4. Si la heurística detecta un prefijo Wangiri de alto costo satelital (+247, +881, etc.)
        if (infoOffline.esWangiri) {
            return@withContext EvaluacionLlamada(
                numero = numeroLimpio,
                nivelRiesgo = NivelRiesgo.PELIGROSO,
                puntaje = 85,
                titular = "Llamada sospechosa de fraude Wangiri",
                subtitulo = "${infoOffline.banderaEmoji} ${infoOffline.nombrePais}: ${infoOffline.explicacionPrefijo}",
                recomendacion = "PELIGRO: Si contesta o devuelve la llamada, pueden aplicarle cobro internacional abusivo por satélite.",
                bloquearLlamada = false, // Sugerencia de no contestar
                silenciarLlamada = true,
                fuente = FuenteEvaluacion.HEURISTICA_LOCAL_OFFLINE,
                infoTelefono = infoOffline
            )
        }

        // 5. Consulta al servidor de la empresa (con límite estricto para no demorar la llamada)
        cliente()?.let { api ->
            val evaluacionBackend = withTimeoutOrNull(1200L) { consultarBackend(api, numeroLimpio, infoOffline) }
            if (evaluacionBackend != null) {
                return@withContext evaluacionBackend
            }
        }

        // 6. Si no hay backend configurado, no hay internet o expiró el timeout,
        // entregamos con gracia el veredicto heurístico offline.
        val nivelOffline = when {
            infoOffline.esInternacional -> NivelRiesgo.INFORMATIVO
            !infoOffline.esValido -> NivelRiesgo.SOSPECHOSO
            else -> NivelRiesgo.SEGURO
        }

        val titular = when (nivelOffline) {
            NivelRiesgo.INFORMATIVO -> "${infoOffline.banderaEmoji} Llamada internacional (${infoOffline.nombrePais})"
            NivelRiesgo.SOSPECHOSO -> "⚠️ Número con formato inusual o no asignado"
            else -> "${infoOffline.banderaEmoji} ${infoOffline.nombrePais} (${infoOffline.tipoLinea})"
        }

        val recomendacion = when (nivelOffline) {
            NivelRiesgo.INFORMATIVO -> "Si no espera llamadas del extranjero, no comparta datos personales."
            NivelRiesgo.SOSPECHOSO -> "Precaución: número no estándar."
            else -> "Línea nacional."
        }

        return@withContext EvaluacionLlamada(
            numero = numeroLimpio,
            nivelRiesgo = nivelOffline,
            puntaje = if (infoOffline.esInternacional) 30 else 0,
            titular = titular,
            subtitulo = infoOffline.explicacionPrefijo,
            recomendacion = recomendacion,
            bloquearLlamada = false,
            silenciarLlamada = false,
            fuente = FuenteEvaluacion.HEURISTICA_LOCAL_OFFLINE,
            infoTelefono = infoOffline
        )
    }

    private suspend fun consultarBackend(
        api: ClienteMailSentry,
        numero: String,
        infoOffline: InformacionTelefono
    ): EvaluacionLlamada? = try {
        val b = api.verificarTelefono(numero)
        val nivel = when (b.optString("nivel").lowercase()) {
            "critico", "alto" -> NivelRiesgo.PELIGROSO
            "medio" -> NivelRiesgo.SOSPECHOSO
            "informativo" -> NivelRiesgo.INFORMATIVO
            else -> if (infoOffline.esInternacional) NivelRiesgo.INFORMATIVO else NivelRiesgo.SEGURO
        }
        val esWangiri = b.optBoolean("es_wangiri")
        EvaluacionLlamada(
            numero = numero,
            nivelRiesgo = nivel,
            puntaje = b.optInt("puntaje"),
            titular = "${b.optString("bandera")} ${b.optString("pais_nombre")}: ${b.optString("veredicto").uppercase()}",
            subtitulo = b.optString("resumen"),
            recomendacion = b.optString("recomendacion"),
            bloquearLlamada = nivel == NivelRiesgo.PELIGROSO && esWangiri,
            silenciarLlamada = nivel == NivelRiesgo.PELIGROSO,
            fuente = FuenteEvaluacion.REPUTACION_BACKEND,
            infoTelefono = infoOffline
        )
    } catch (_: Exception) {
        null // sin servidor o sin internet: vale el análisis offline
    }

    fun listaNegra() = listaNegraDao.obtenerTodos()

    suspend fun quitarDeListaNegra(numero: String) = withContext(Dispatchers.IO) { listaNegraDao.eliminar(numero) }

    suspend fun agregarAListaNegra(numero: String, motivo: String) = withContext(Dispatchers.IO) {
        listaNegraDao.insertar(
            NumeroBloqueado(
                numeroNormalizado = analizadorOffline.analizar(numero).numeroE164.ifBlank { numero.trim() },
                motivo = motivo,
                nivel = "manual"
            )
        )
    }
}
