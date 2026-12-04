package pe.mailsentry.mobile.dominio.gestor

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import pe.mailsentry.mobile.datos.locales.ContactosHelper
import pe.mailsentry.mobile.datos.locales.ListaNegraDao
import pe.mailsentry.mobile.datos.locales.LlamadaRegistrada
import pe.mailsentry.mobile.datos.locales.MensajeRevisado
import pe.mailsentry.mobile.datos.locales.NumeroBloqueado
import pe.mailsentry.mobile.datos.locales.RegistroDao
import pe.mailsentry.mobile.datos.remotos.ClienteMailSentry
import pe.mailsentry.mobile.dominio.modelo.EvaluacionLlamada
import pe.mailsentry.mobile.dominio.modelo.FuenteEvaluacion
import pe.mailsentry.mobile.dominio.modelo.InformacionTelefono
import pe.mailsentry.mobile.dominio.modelo.NivelRiesgo

class ReputacionRepositorio(
    private val context: Context,
    private val analizadorOffline: AnalizadorTelefonoOffline,
    private val listaNegraDao: ListaNegraDao,
    private val registroDao: RegistroDao,
    private val cliente: () -> ClienteMailSentry?,
) {

    /**
     * Identifica una llamada entrante, en este orden (lo primero que responde, gana):
     * 1. Agenda del teléfono (no sale del dispositivo): contacto conocido, sin aviso.
     * 2. Directorio de la empresa (copia local): «Gerencia», «Banco» o estafa reportada por el equipo.
     * 3. Lista de bloqueo personal.
     * 4. Prefijos de cobro internacional (Wangiri).
     * 5. Servidor de la empresa, con límite estricto de tiempo.
     * 6. Identificación sin conexión: país, región, operador original y tipo de línea.
     */
    suspend fun evaluarNumero(numeroEntrante: String): EvaluacionLlamada = withContext(Dispatchers.Default) {
        val numeroLimpio = numeroEntrante.trim()

        if (ContactosHelper.esNumeroEnContactos(context, numeroLimpio)) {
            return@withContext EvaluacionLlamada(
                numero = numeroLimpio, nivelRiesgo = NivelRiesgo.SEGURO, puntaje = 0,
                titular = "Contacto conocido", subtitulo = "Número guardado en su agenda.", recomendacion = "Llamada segura.",
                fuente = FuenteEvaluacion.CONTACTO_CONOCIDO,
            )
        }

        val info = analizadorOffline.analizar(numeroLimpio)
        val e164 = info.numeroE164.ifEmpty { numeroLimpio }
        val linea = descripcionLinea(info)

        withContext(Dispatchers.IO) { registroDao.numeroEmpresa(e164) }?.let { n ->
            return@withContext if (n.tipo == "confiable") EvaluacionLlamada(
                numero = numeroLimpio, nivelRiesgo = NivelRiesgo.SEGURO, puntaje = 0,
                titular = "🏢 ${n.nombre.ifBlank { "Número de su empresa" }}",
                subtitulo = "Registrado en el directorio de su empresa · $linea",
                recomendacion = "Es un número conocido de su empresa.",
                fuente = FuenteEvaluacion.DIRECTORIO_EMPRESA, infoTelefono = info,
            ) else EvaluacionLlamada(
                numero = numeroLimpio, nivelRiesgo = NivelRiesgo.PELIGROSO, puntaje = 95,
                titular = "Estafa reportada por su empresa",
                subtitulo = "${n.nombre.ifBlank { "Reportado por el equipo" }} · ${n.reportes} reporte(s) · $linea",
                recomendacion = "No conteste ni devuelva la llamada, y no entregue datos ni códigos.",
                bloquearLlamada = n.bloquear, silenciarLlamada = true,
                fuente = FuenteEvaluacion.DIRECTORIO_EMPRESA, infoTelefono = info,
            )
        }

        withContext(Dispatchers.IO) { listaNegraDao.buscarPorNumero(e164) }?.let { bloqueo ->
            return@withContext EvaluacionLlamada(
                numero = numeroLimpio, nivelRiesgo = NivelRiesgo.PELIGROSO, puntaje = 95,
                titular = "Número que usted bloqueó", subtitulo = "${bloqueo.motivo} · $linea",
                recomendacion = "Llamada rechazada según su lista de bloqueo.",
                bloquearLlamada = true, silenciarLlamada = true,
                fuente = FuenteEvaluacion.LISTA_NEGRA_LOCAL, infoTelefono = info,
            )
        }

        if (info.esWangiri) {
            return@withContext EvaluacionLlamada(
                numero = numeroLimpio, nivelRiesgo = NivelRiesgo.PELIGROSO, puntaje = 85,
                titular = "Posible estafa Wangiri · ${info.banderaEmoji} ${info.nombrePais}",
                subtitulo = info.explicacionPrefijo,
                recomendacion = "No conteste ni devuelva la llamada: le pueden cobrar tarifas internacionales muy altas.",
                silenciarLlamada = true, fuente = FuenteEvaluacion.HEURISTICA_LOCAL_OFFLINE, infoTelefono = info,
            )
        }

        cliente()?.let { api ->
            withTimeoutOrNull(1200L) { consultarBackend(api, numeroLimpio, info) }?.let { return@withContext it }
        }

        val nivel = when {
            info.esInternacional -> NivelRiesgo.INFORMATIVO
            !info.esValido -> NivelRiesgo.SOSPECHOSO
            else -> NivelRiesgo.SEGURO
        }
        EvaluacionLlamada(
            numero = numeroLimpio, nivelRiesgo = nivel, puntaje = if (info.esInternacional) 30 else 0,
            titular = when (nivel) {
                NivelRiesgo.SOSPECHOSO -> "⚠️ Número con formato inusual"
                else -> "${info.banderaEmoji} ${info.nombrePais}"
            },
            subtitulo = if (nivel == NivelRiesgo.SEGURO) "Número no guardado · $linea" else "$linea · ${info.explicacionPrefijo}",
            recomendacion = when (nivel) {
                NivelRiesgo.INFORMATIVO -> "Llamada del extranjero: si no la espera, no entregue datos personales ni códigos."
                NivelRiesgo.SOSPECHOSO -> "Precaución: el número no sigue el formato normal."
                else -> "Si dicen ser de su banco o de una empresa, cuelgue y llame usted al número oficial."
            },
            fuente = FuenteEvaluacion.HEURISTICA_LOCAL_OFFLINE, infoTelefono = info,
        )
    }

    /** «Línea móvil · Claro» o «Línea fija · Lima». El operador es el original: con portabilidad puede haber cambiado. */
    fun descripcionLinea(info: InformacionTelefono): String =
        listOf(info.tipoLinea, info.operador.ifBlank { info.region })
            .filter { it.isNotBlank() }.joinToString(" · ")

    private suspend fun consultarBackend(api: ClienteMailSentry, numero: String, info: InformacionTelefono): EvaluacionLlamada? = try {
        val b = api.verificarTelefono(numero)
        val nivel = when (b.optString("nivel").lowercase()) {
            "critico", "alto" -> NivelRiesgo.PELIGROSO
            "medio" -> NivelRiesgo.SOSPECHOSO
            else -> null
        }
        // El servidor solo cambia el resultado si ve un riesgo; si no, vale la identificación local (más completa).
        nivel?.let {
            EvaluacionLlamada(
                numero = numero, nivelRiesgo = it, puntaje = b.optInt("puntaje"),
                titular = "${b.optString("bandera")} ${b.optString("pais_nombre")}: ${b.optString("veredicto").uppercase()}",
                subtitulo = b.optString("resumen"), recomendacion = b.optString("recomendacion"),
                silenciarLlamada = it == NivelRiesgo.PELIGROSO, fuente = FuenteEvaluacion.REPUTACION_BACKEND, infoTelefono = info,
            )
        }
    } catch (_: Exception) {
        null // sin servidor o sin internet: vale el análisis local
    }

    // ---------------------------------------------------------------- historial

    suspend fun registrarLlamada(e: EvaluacionLlamada, accion: String) = withContext(Dispatchers.IO) {
        val info = e.infoTelefono
        registroDao.registrar(LlamadaRegistrada(
            numero = e.numero, numeroE164 = info?.numeroE164?.ifBlank { null } ?: e.numero,
            bandera = info?.banderaEmoji.orEmpty(), pais = info?.nombrePais.orEmpty(), // sin operador (fijos) se guarda la ciudad: «Línea fija · Lima»
            operador = info?.operador?.ifBlank { info.region }.orEmpty(),
            tipoLinea = info?.tipoLinea.orEmpty(), nivel = e.nivelRiesgo.name, titular = e.titular, detalle = e.subtitulo,
            accion = accion,
        ))
        registroDao.limpiarAntiguas(System.currentTimeMillis() - 30L * 24 * 3600 * 1000)
    }

    fun historial() = registroDao.historial()

    // ---------------------------------------------------------------- mensajes revisados al llegar

    fun mensajes() = registroDao.mensajes()

    suspend fun guardarMensaje(m: MensajeRevisado) = withContext(Dispatchers.IO) {
        registroDao.guardarMensaje(m)
        registroDao.limpiarMensajesAntiguos(System.currentTimeMillis() - 30L * 24 * 3600 * 1000)
    }

    suspend fun borrarMensajes() = withContext(Dispatchers.IO) { registroDao.borrarMensajes() }

    suspend fun borrarHistorial() = withContext(Dispatchers.IO) { registroDao.borrarHistorial() }

    // ---------------------------------------------------------------- empresa

    fun totalDirectorio() = registroDao.totalDirectorio()

    /** Descarga el directorio de la empresa. Devuelve cuántos números trae, o null si no se pudo. */
    suspend fun sincronizarDirectorio(): Int? {
        val api = cliente() ?: return null
        return try {
            val numeros = api.telefonos()
            withContext(Dispatchers.IO) { registroDao.reemplazarDirectorio(numeros) }
            numeros.size
        } catch (_: Exception) {
            null
        }
    }

    suspend fun olvidarDirectorio() = withContext(Dispatchers.IO) { registroDao.vaciarDirectorio() }

    /** Reporta el número a la empresa (si hay vínculo) y lo bloquea en este celular. */
    suspend fun reportarEstafa(numero: String, motivo: String): Boolean {
        agregarAListaNegra(numero, motivo)
        val api = cliente() ?: return false
        return try {
            api.reportarTelefono(analizadorOffline.analizar(numero).numeroE164.ifBlank { numero }, motivo)
            sincronizarDirectorio()
            true
        } catch (_: Exception) {
            false
        }
    }

    // ---------------------------------------------------------------- lista de bloqueo personal

    fun listaNegra() = listaNegraDao.obtenerTodos()

    suspend fun quitarDeListaNegra(numero: String) = withContext(Dispatchers.IO) { listaNegraDao.eliminar(numero) }

    suspend fun agregarAListaNegra(numero: String, motivo: String) = withContext(Dispatchers.IO) {
        listaNegraDao.insertar(
            NumeroBloqueado(
                numeroNormalizado = analizadorOffline.analizar(numero).numeroE164.ifBlank { numero.trim() },
                motivo = motivo,
                nivel = "manual",
            )
        )
    }
}
