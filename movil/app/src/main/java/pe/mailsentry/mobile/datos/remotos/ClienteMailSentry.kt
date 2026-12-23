package pe.mailsentry.mobile.datos.remotos

import android.net.Uri
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.MultipartBody
import okhttp3.OkHttpClient
import pe.mailsentry.mobile.datos.locales.NumeroEmpresaLocal
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.net.InetAddress
import java.util.concurrent.TimeUnit

/** Error con un mensaje en español listo para mostrar. */
class ErrorServidor(mensaje: String, val codigo: Int = 0) : Exception(mensaje)

data class Senal(val titulo: String, val detalle: String, val puntos: Int, val severidad: String)

data class InfoServidor(
    val empresa: String,
    val dispositivo: String,
    val motores: Map<String, Boolean>,
    val buzones: Int,
)

data class Amenaza(
    val id: Int,
    val fecha: String,
    val remitente: String,
    val asunto: String,
    val veredicto: String,
    val puntaje: Int,
    val categoria: String,
    val marca: String?,
)

data class DetalleCorreo(val amenaza: Amenaza, val destinatario: String, val senales: List<Senal>)

data class ResultadoEnlace(
    val url: String,
    val veredicto: String, // legitimo | sospechoso | phishing
    val puntaje: Int,
    val resumen: String,
    val recomendacion: String,
    val senales: List<Senal>,
    val enServidor: Boolean,
    val origen: String = "enlace", // enlace | mensaje | qr
    val probabilidadIa: Int? = null, // % de fraude según la IA del celular (solo mensajes)
)

data class MotorArchivo(val motor: String, val estado: String, val detalle: String)

data class ResultadoArchivo(
    val nombre: String,
    val tamano: Long,
    val sha256: String,
    val tipoReal: String,
    val veredicto: String, // peligroso | sospechoso | sin_amenazas
    val resumen: String,
    val recomendacion: String,
    val motores: List<MotorArchivo>,
    val senales: List<Senal>,
    val enServidor: Boolean,
)

data class RespuestaAsistente(val texto: String, val fuente: String, val modelo: String?, val avisos: List<String>)

/**
 * Cliente de la API del servidor MailSentry de la empresa (/api/v1).
 *
 * Seguridad: con HTTPS la conexión va cifrada a cualquier dirección. Sin HTTPS solo se permite una red
 * privada (Wi-Fi de la oficina: 192.168.x.x, 10.x.x.x, 172.16-31.x.x): así la llave del celular nunca
 * viaja sin cifrar por internet.
 */
class ClienteMailSentry(private val servidor: String, private val token: String) {

    private val http = OkHttpClient.Builder()
        .connectTimeout(8, TimeUnit.SECONDS)
        .readTimeout(30, TimeUnit.SECONDS)
        .build()

    private val httpLento = http.newBuilder().readTimeout(150, TimeUnit.SECONDS).writeTimeout(60, TimeUnit.SECONDS).build()

    private fun url(ruta: String) = servidor.trimEnd('/') + "/api/v1/" + ruta

    private suspend fun pedir(peticion: Request, cliente: OkHttpClient = http): JSONObject = withContext(Dispatchers.IO) {
        val conAutorizacion = peticion.newBuilder().header("Authorization", "Bearer $token").build()
        try {
            cliente.newCall(conAutorizacion).execute().use { r ->
                val cuerpo = r.body?.string().orEmpty()
                val json = try { JSONObject(cuerpo) } catch (_: Exception) { JSONObject() }
                when {
                    r.code == 401 -> throw ErrorServidor("Este celular ya no está vinculado. Vuelva a vincularlo desde el panel.", 401)
                    r.code == 429 -> throw ErrorServidor(json.optString("error", "Demasiadas consultas seguidas. Espere unos minutos."), 429)
                    !r.isSuccessful -> throw ErrorServidor(json.optString("error", "El servidor respondió con error ${r.code}."), r.code)
                    else -> json
                }
            }
        } catch (e: ErrorServidor) {
            throw e
        } catch (_: IOException) {
            throw ErrorServidor("No se pudo conectar con el servidor de su empresa. ¿Está en el Wi-Fi de la oficina y MailSentry encendido?")
        }
    }

    private fun json(cuerpo: JSONObject): RequestBody = cuerpo.toString().toRequestBody(JSON)

    suspend fun yo(): InfoServidor {
        val j = pedir(Request.Builder().url(url("yo")).build())
        val motores = j.optJSONObject("motores") ?: JSONObject()
        return InfoServidor(
            empresa = j.optString("empresa", "Su empresa"),
            dispositivo = j.optJSONObject("dispositivo")?.optString("nombre").orEmpty(),
            motores = motores.keys().asSequence().associateWith { motores.optBoolean(it) },
            buzones = j.optInt("buzones"),
        )
    }

    suspend fun amenazas(dias: Int = 30): List<Amenaza> {
        val j = pedir(Request.Builder().url(url("amenazas?dias=$dias&limite=50")).build())
        return j.optJSONArray("correos").objetos().map(::amenaza)
    }

    suspend fun correo(id: Int): DetalleCorreo {
        val j = pedir(Request.Builder().url(url("correos/$id")).build())
        return DetalleCorreo(amenaza(j), j.optString("destinatario"), j.optJSONArray("indicadores").objetos().map(::senal))
    }

    suspend fun verificarEnlace(enlace: String): ResultadoEnlace {
        val j = pedir(Request.Builder().url(url("verificar")).post(json(JSONObject().put("url", enlace))).build())
        return ResultadoEnlace(
            url = j.optString("url_normalizada", enlace),
            veredicto = j.optString("veredicto", "sospechoso"),
            puntaje = j.optInt("puntaje"),
            resumen = j.optString("resumen"),
            recomendacion = j.optString("recomendacion"),
            senales = j.optJSONArray("indicadores").objetos().map(::senal).filter { it.puntos != 0 },
            enServidor = true,
        )
    }

    suspend fun verificarTelefono(numero: String): JSONObject =
        pedir(Request.Builder().url(url("verificar-telefono")).post(json(JSONObject().put("numero", numero))).build())

    /** Directorio telefónico de la empresa (confiables con nombre y estafas reportadas). */
    suspend fun telefonos(): List<NumeroEmpresaLocal> =
        pedir(Request.Builder().url(url("telefonos")).build()).optJSONArray("numeros").objetos().map {
            NumeroEmpresaLocal(it.optString("numero"), it.optString("tipo"), it.optString("nombre"),
                it.optInt("reportes"), it.optBoolean("bloquear"))
        }.filter { it.numeroE164.startsWith("+") }

    /** Reporta un número de estafa: llega a todos los celulares de la empresa. */
    suspend fun reportarTelefono(numero: String, motivo: String): NumeroEmpresaLocal {
        val j = pedir(Request.Builder().url(url("telefonos/reportar"))
            .post(json(JSONObject().put("numero", numero).put("motivo", motivo))).build())
        return NumeroEmpresaLocal(j.optString("numero"), j.optString("tipo"), j.optString("nombre"),
            j.optInt("reportes"), j.optBoolean("bloquear"))
    }

    suspend fun antivirus(nombre: String, datos: ByteArray): ResultadoArchivo {
        val cuerpo = MultipartBody.Builder().setType(MultipartBody.FORM)
            .addFormDataPart("archivo", nombre, datos.toRequestBody("application/octet-stream".toMediaType()))
            .build()
        val j = pedir(Request.Builder().url(url("antivirus")).post(cuerpo).build(), httpLento)
        return ResultadoArchivo(
            nombre = j.optString("nombre", nombre),
            tamano = j.optLong("tamano", datos.size.toLong()),
            sha256 = j.optString("sha256"),
            tipoReal = j.optString("tipo_real"),
            veredicto = j.optString("veredicto", "sospechoso"),
            resumen = j.optString("resumen"),
            recomendacion = j.optString("recomendacion"),
            motores = j.optJSONArray("motores").objetos().map {
                MotorArchivo(it.optString("motor"), it.optString("estado"), it.optString("detalle"))
            },
            senales = j.optJSONArray("indicadores").objetos().map(::senal),
            enServidor = true,
        )
    }

    suspend fun preguntar(pregunta: String, correoId: Int? = null, historial: List<Pair<String, String>> = emptyList()): RespuestaAsistente {
        val cuerpo = JSONObject().put("pregunta", pregunta).put("ia", true).put("modo", "rapido")
        if (correoId != null) cuerpo.put("correo_id", correoId)
        cuerpo.put("historial", JSONArray().apply {
            historial.takeLast(6).forEach { (rol, texto) -> put(JSONObject().put("rol", rol).put("texto", texto)) }
        })
        val j = pedir(Request.Builder().url(url("asistente")).post(json(cuerpo)).build(), httpLento)
        val avisos = j.optJSONArray("avisos")
        return RespuestaAsistente(
            texto = j.optString("respuesta"),
            fuente = j.optString("fuente"),
            modelo = j.optString("modelo").takeIf { it.isNotBlank() && it != "null" },
            avisos = (0 until (avisos?.length() ?: 0)).map { avisos!!.optString(it) },
        )
    }

    private fun amenaza(j: JSONObject) = Amenaza(
        id = j.optInt("id"),
        fecha = j.optString("recibido_en").take(16).replace("T", " "),
        remitente = j.optString("remitente"),
        asunto = j.optString("asunto").ifBlank { "(sin asunto)" },
        veredicto = j.optString("veredicto"),
        puntaje = j.optInt("puntaje"),
        categoria = j.optString("categoria_txt"),
        marca = j.optString("marca_suplantada").takeIf { it.isNotBlank() && it != "null" },
    )

    private fun senal(j: JSONObject) =
        Senal(j.optString("titulo"), j.optString("detalle"), j.optInt("puntos"), j.optString("severidad"))

    companion object {
        private val JSON = "application/json; charset=utf-8".toMediaType()

        /**
         * Lee el enlace del QR que muestra el panel (mailsentry://vincular?s=…&t=…).
         * Devuelve (servidor, llave) o un mensaje de error.
         */
        fun leerVinculo(texto: String): Result<Pair<String, String>> {
            val uri = try { Uri.parse(texto.trim()) } catch (_: Exception) { null }
            if (uri == null || uri.scheme != "mailsentry" || uri.host != "vincular") {
                return Result.failure(ErrorServidor("Ese código QR no es de vinculación de MailSentry."))
            }
            val servidor = uri.getQueryParameter("s").orEmpty().trimEnd('/')
            val token = uri.getQueryParameter("t").orEmpty()
            if (!token.startsWith("msm_") || token.length < 40) {
                return Result.failure(ErrorServidor("El código de vinculación está incompleto."))
            }
            return validarServidor(servidor).map { it to token }
        }

        /**
         * Solo https, o http dentro de la red privada de la oficina. Se valida con el mismo lector de
         * direcciones que usa la conexión (OkHttp), para que lo que se muestra sea a donde se conecta.
         */
        fun validarServidor(servidor: String): Result<String> {
            val url = servidor.toHttpUrlOrNull()
            // «https://empresa.pe@otro.com» conecta a otro.com: no se admiten usuario, parámetros ni «\\»
            if (url == null || '\\' in servidor || '@' in servidor || url.query != null || url.fragment != null) {
                return Result.failure(ErrorServidor("La dirección del servidor no es válida."))
            }
            if (!url.isHttps && !esRedPrivada(url.host)) {
                return Result.failure(ErrorServidor("Fuera de la oficina el servidor debe usar https:// para proteger su llave."))
            }
            return Result.success(url.toString().trimEnd('/'))
        }

        fun esRedPrivada(host: String): Boolean {
            if (!host.matches(Regex("""\d{1,3}(\.\d{1,3}){3}"""))) return host.endsWith(".local")
            return try {
                val ip = InetAddress.getByName(host) // literal numérico: no hace consultas DNS
                ip.isSiteLocalAddress || ip.isLoopbackAddress
            } catch (_: Exception) {
                false
            }
        }
    }
}

private fun JSONArray?.objetos(): List<JSONObject> =
    if (this == null) emptyList() else (0 until length()).mapNotNull { optJSONObject(it) }
