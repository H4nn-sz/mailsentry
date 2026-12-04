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
import pe.mailsentry.mobile.dominio.gestor.AnalizadorMensajes
import pe.mailsentry.mobile.dominio.gestor.AsistenteLocal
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

    var ventanaEnLlamadas by mutableStateOf(app.ventanaEnLlamadas)
        private set

    fun cambiarVentanaEnLlamadas(valor: Boolean) {
        app.ventanaEnLlamadas = valor
        ventanaEnLlamadas = valor
    }

    /** Pantalla de permisos: la primera vez como bienvenida, luego desde Inicio o el escudo de arriba. */
    var mostrarPermisos by mutableStateOf(!app.bienvenidaVista)

    fun cerrarPermisos() {
        app.bienvenidaVista = true
        mostrarPermisos = false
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

    /** Solo un enlace, sin más texto alrededor. */
    private fun esSoloEnlace(texto: String): Boolean {
        val enlace = AnalizadorEnlaces.extraerEnlace(texto) ?: return !texto.contains(' ') && texto.contains('.')
        return texto.replace(enlace, "").replace(enlace.removePrefix("https://"), "").isBlank()
    }

    /**
     * Revisa lo que se pegó o escaneó: un número, un enlace suelto o un mensaje completo (SMS, WhatsApp).
     * @param origen «qr» si viene de un código QR.
     */
    fun revisarTexto(texto: String = entrada, origen: String? = null) {
        val t = texto.trim()
        if (t.isBlank()) return
        entrada = t
        pestana = Pestana.REVISAR
        limpiarResultados()
        viewModelScope.launch {
            revisando = true
            try {
                if (origen == null && pareceTelefono(t)) {
                    resultadoTelefono = app.repositorio.evaluarNumero(t)
                    return@launch
                }
                val local = when {
                    origen == "qr" -> AnalizadorMensajes.analizar(t, "qr")
                    esSoloEnlace(t) -> AnalizadorEnlaces.analizar(t)
                    else -> AnalizadorMensajes.analizar(t, "mensaje")
                }
                val cliente = app.cliente()
                resultadoEnlace = if (cliente == null || !local.url.startsWith("http")) {
                    local
                } else try {
                    val remoto = cliente.verificarEnlace(local.url)
                    // Se muestra el más grave: el servidor sabe más, pero la revisión local no se ignora
                    if (local.puntaje >= remoto.puntaje) local
                    else remoto.copy(origen = local.origen, probabilidadIa = local.probabilidadIa,
                        senales = (remoto.senales + local.senales).distinctBy { it.titulo }.sortedByDescending { it.puntos })
                } catch (e: ErrorServidor) {
                    avisoRevision = "${e.message} Se muestra la revisión del celular."
                    local
                }
            } finally {
                revisando = false
            }
        }
    }

    fun borrarMensajes() = viewModelScope.launch { app.repositorio.borrarMensajes() }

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

    /**
     * Sin empresa, o si pega un mensaje para revisar: responde el asistente del celular (IA local, sin internet).
     * Con el celular vinculado, las preguntas van a la IA privada del servidor; si no responde, contesta el del celular.
     */
    fun preguntar(pregunta: String, correoId: Int? = null) {
        val p = pregunta.trim()
        val cliente = app.cliente()
        if (p.isBlank() || preguntando) return
        pestana = Pestana.ASISTENTE
        chat.add(MensajeChat(true, p))
        val esMensaje = correoId == null && (AnalizadorEnlaces.extraerEnlace(p) != null || p.length > 60 && !p.endsWith("?"))
        if (cliente == null || esMensaje) {
            val (texto, nota) = AsistenteLocal.responder(p)
            chat.add(MensajeChat(false, texto, nota))
            return
        }
        val historial = chat.dropLast(1).map { (if (it.deUsuario) "usuario" else "asistente") to it.texto }
        viewModelScope.launch {
            preguntando = true
            try {
                val r = cliente.preguntar(p, correoId, historial)
                val nota = if (r.fuente == "ia" && r.modelo != null) "IA de su empresa · ${r.modelo}" else "Análisis de MailSentry"
                chat.add(MensajeChat(false, r.texto, (listOf(nota) + r.avisos).joinToString(" · ")))
            } catch (e: ErrorServidor) {
                val (texto, nota) = AsistenteLocal.responder(p)
                chat.add(MensajeChat(false, texto, "$nota · el servidor no respondió"))
            } finally {
                preguntando = false
            }
        }
    }
}
