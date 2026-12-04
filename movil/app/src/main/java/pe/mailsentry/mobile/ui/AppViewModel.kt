package pe.mailsentry.mobile.ui

import android.app.Application
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.launch
import pe.mailsentry.mobile.MailSentryApp
import pe.mailsentry.mobile.datos.remotos.Amenaza
import pe.mailsentry.mobile.datos.remotos.ClienteMailSentry
import pe.mailsentry.mobile.datos.remotos.DetalleCorreo
import pe.mailsentry.mobile.datos.remotos.ErrorServidor
import pe.mailsentry.mobile.datos.remotos.InfoServidor
import pe.mailsentry.mobile.datos.remotos.ResultadoArchivo
import pe.mailsentry.mobile.datos.remotos.ResultadoEnlace
import pe.mailsentry.mobile.dominio.gestor.AnalizadorArchivos
import pe.mailsentry.mobile.dominio.gestor.AnalizadorEnlaces
import pe.mailsentry.mobile.dominio.modelo.EvaluacionLlamada

enum class Pestana { INICIO, REVISAR, LLAMADAS, ASISTENTE }

data class MensajeChat(val deUsuario: Boolean, val texto: String, val nota: String = "")

class AppViewModel(aplicacion: Application) : AndroidViewModel(aplicacion) {

    private val app = aplicacion as MailSentryApp

    var pestana by mutableStateOf(Pestana.INICIO)
    var vinculado by mutableStateOf(app.boveda.leer() != null)
        private set
    var info by mutableStateOf<InfoServidor?>(null)
        private set
    var errorServidor by mutableStateOf<String?>(null)
        private set
    var amenazas by mutableStateOf<List<Amenaza>>(emptyList())
        private set
    var cargando by mutableStateOf(false)
        private set
    var detalle by mutableStateOf<DetalleCorreo?>(null)

    var entrada by mutableStateOf("")
    var revisando by mutableStateOf(false)
        private set
    var resultadoEnlace by mutableStateOf<ResultadoEnlace?>(null)
        private set
    var resultadoArchivo by mutableStateOf<ResultadoArchivo?>(null)
        private set
    var resultadoTelefono by mutableStateOf<EvaluacionLlamada?>(null)
        private set
    var avisoRevision by mutableStateOf<String?>(null)
        private set

    val chat = mutableStateListOf<MensajeChat>()
    var preguntando by mutableStateOf(false)
        private set

    var mensaje by mutableStateOf<String?>(null)

    var identificarTodas by mutableStateOf(app.identificarTodas)
        private set
    var rechazarWangiri by mutableStateOf(app.rechazarWangiri)
        private set

    init {
        if (vinculado) refrescar()
    }

    // ------------------------------------------------------------------ llamadas

    fun cambiarIdentificarTodas(valor: Boolean) {
        app.identificarTodas = valor
        identificarTodas = valor
    }

    fun cambiarRechazarWangiri(valor: Boolean) {
        app.rechazarWangiri = valor
        rechazarWangiri = valor
    }

    fun bloquear(numero: String) = viewModelScope.launch {
        app.repositorio.agregarAListaNegra(numero, "Bloqueado a mano")
        mensaje = "Número bloqueado en este celular."
    }

    fun quitarBloqueo(numero: String) = viewModelScope.launch { app.repositorio.quitarDeListaNegra(numero) }

    fun borrarHistorial() = viewModelScope.launch { app.repositorio.borrarHistorial() }

    /** Bloquea en este celular y, si está vinculado, lo reporta a la empresa para que llegue a todo el equipo. */
    fun reportarEstafa(numero: String) = viewModelScope.launch {
        val enviado = app.repositorio.reportarEstafa(numero, "Estafa reportada desde el celular")
        mensaje = when {
            enviado -> "Reportado a su empresa: los celulares del equipo lo silenciarán."
            vinculado -> "Bloqueado en este celular. No se pudo avisar a su empresa: inténtelo con conexión."
            else -> "Número bloqueado en este celular."
        }
    }

    // ------------------------------------------------------------------ vinculación

    fun vincular(textoQr: String) {
        ClienteMailSentry.leerVinculo(textoQr).fold(
            onSuccess = { (servidor, token) ->
                viewModelScope.launch {
                    cargando = true
                    try {
                        val datos = ClienteMailSentry(servidor, token).yo() // confirma que la llave funciona
                        app.boveda.guardar(servidor, token)
                        vinculado = true
                        info = datos
                        errorServidor = null
                        mensaje = "Listo: celular vinculado con ${datos.empresa}."
                        refrescar()
                    } catch (e: ErrorServidor) {
                        mensaje = e.message
                    } finally {
                        cargando = false
                    }
                }
            },
            onFailure = { mensaje = it.message },
        )
    }

    fun desvincular() {
        app.boveda.borrar()
        vinculado = false
        info = null
        amenazas = emptyList()
        chat.clear()
        viewModelScope.launch { app.repositorio.olvidarDirectorio() }
        mensaje = "Celular desvinculado. Para quitarle el acceso del todo, desvincúlelo también en el panel."
    }

    fun refrescar() {
        val cliente = app.cliente() ?: return
        viewModelScope.launch {
            cargando = true
            try {
                info = cliente.yo()
                amenazas = cliente.amenazas()
                errorServidor = null
                app.repositorio.sincronizarDirectorio()
            } catch (e: ErrorServidor) {
                errorServidor = e.message
                if (e.codigo == 401) {
                    app.boveda.borrar()
                    vinculado = false
                }
            } finally {
                cargando = false
            }
        }
    }

    fun abrirCorreo(id: Int) {
        val cliente = app.cliente() ?: return
        viewModelScope.launch {
            try {
                detalle = cliente.correo(id)
            } catch (e: ErrorServidor) {
                mensaje = e.message
            }
        }
    }

    // ------------------------------------------------------------------ revisar enlaces, números y archivos

    private fun limpiarResultados() {
        resultadoEnlace = null
        resultadoArchivo = null
        resultadoTelefono = null
        avisoRevision = null
    }

    private fun pareceTelefono(texto: String): Boolean {
        val t = texto.trim()
        return !t.contains("://") && !t.contains('.') && t.count { it.isDigit() } >= 6 && t.all { it.isDigit() || it in "+ -()" }
    }

    fun revisarTexto(texto: String = entrada) {
        val t = texto.trim()
        if (t.isBlank()) return
        entrada = t
        pestana = Pestana.REVISAR
        limpiarResultados()
        viewModelScope.launch {
            revisando = true
            try {
                if (pareceTelefono(t)) {
                    resultadoTelefono = app.repositorio.evaluarNumero(t)
                    return@launch
                }
                val enlace = AnalizadorEnlaces.extraerEnlace(t) ?: t
                val local = AnalizadorEnlaces.analizar(enlace)
                val cliente = app.cliente()
                resultadoEnlace = if (cliente == null) {
                    avisoRevision = "Revisión rápida en el celular. Vincúlelo con su empresa para el análisis completo."
                    local
                } else try {
                    val remoto = cliente.verificarEnlace(local.url)
                    // Se muestra el más grave: el servidor sabe más, pero la revisión local no se ignora
                    if (local.puntaje > remoto.puntaje) local else remoto
                } catch (e: ErrorServidor) {
                    avisoRevision = "${e.message} Se muestra la revisión rápida del celular."
                    local
                }
            } finally {
                revisando = false
            }
        }
    }

    fun revisarArchivo(nombre: String, datos: ByteArray?) {
        pestana = Pestana.REVISAR
        limpiarResultados()
        if (datos == null) {
            avisoRevision = "El archivo supera los 32 MB que se pueden revisar."
            return
        }
        viewModelScope.launch {
            revisando = true
            try {
                val local = AnalizadorArchivos.analizar(nombre, datos)
                val cliente = app.cliente()
                resultadoArchivo = if (cliente == null) {
                    avisoRevision = "Revisión rápida en el celular. Vincúlelo con su empresa para revisarlo con antivirus."
                    local
                } else try {
                    cliente.antivirus(nombre, datos)
                } catch (e: ErrorServidor) {
                    avisoRevision = "${e.message} Se muestra la revisión rápida del celular."
                    local
                }
            } finally {
                revisando = false
            }
        }
    }

    // ------------------------------------------------------------------ asistente

    fun preguntar(pregunta: String, correoId: Int? = null) {
        val p = pregunta.trim()
        val cliente = app.cliente()
        if (p.isBlank() || preguntando) return
        pestana = Pestana.ASISTENTE
        chat.add(MensajeChat(true, p))
        if (cliente == null) {
            chat.add(MensajeChat(false, "Para responderle necesito conectarme con el MailSentry de su empresa. " +
                "Vincule el celular desde la pestaña Inicio."))
            return
        }
        val historial = chat.dropLast(1).map { (if (it.deUsuario) "usuario" else "asistente") to it.texto }
        viewModelScope.launch {
            preguntando = true
            try {
                val r = cliente.preguntar(p, correoId, historial)
                val nota = if (r.fuente == "ia" && r.modelo != null) "IA local · ${r.modelo}" else "Análisis de MailSentry"
                chat.add(MensajeChat(false, r.texto, (listOf(nota) + r.avisos).joinToString(" · ")))
            } catch (e: ErrorServidor) {
                chat.add(MensajeChat(false, e.message ?: "No se pudo consultar al asistente."))
            } finally {
                preguntando = false
            }
        }
    }
}
