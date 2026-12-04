package pe.mailsentry.mobile.dominio.gestor

import pe.mailsentry.mobile.datos.remotos.ResultadoEnlace
import pe.mailsentry.mobile.datos.remotos.Senal
import pe.mailsentry.mobile.dominio.DatosAmenazas
import pe.mailsentry.mobile.dominio.Marca
import java.net.IDN
import java.net.URI

/**
 * Revisión de enlaces SIN conexión: funciona aunque el celular no esté vinculado o no tenga internet.
 * Es una versión compacta del verificador del servidor (mismas marcas y listas, generadas desde datos.py);
 * cuando hay servidor, la app usa el análisis completo de allá (listas de phishing, VirusTotal, URLhaus).
 */
object AnalizadorEnlaces {

    private val RE_URL = Regex("""(?i)(?:https?://|www\.)[^\s<>"'()\[\]{}]+""")
    private val RE_IP = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")
    private val RUTAS = listOf("login", "signin", "verify", "verificar", "validar", "secure", "account", "cuenta",
        "update", "actualizar", "confirm", "banking", "webscr", "token", "unlock", "desbloqueo", "recovery")

    /** Primer enlace de un texto pegado (mensaje de WhatsApp, SMS, correo). */
    fun extraerEnlace(texto: String): String? = RE_URL.find(texto)?.value?.trimEnd('.', ',', ';', ':', '!', '?', '»', '”')
        ?.let { if (it.startsWith("www.", ignoreCase = true)) "https://$it" else it }

    fun dominioRegistrable(host: String): String {
        val partes = host.lowercase().trimEnd('.').split('.')
        if (partes.size <= 2) return partes.joinToString(".")
        val dosUltimas = partes.takeLast(2).joinToString(".")
        return if (dosUltimas in DatosAmenazas.SUFIJOS_DOBLES || partes[partes.size - 2] in setOf("com", "gob", "edu", "org", "net", "nom"))
            partes.takeLast(3).joinToString(".") else dosUltimas
    }

    private fun esDeMarca(host: String, marca: Marca) =
        marca.dominios.any { host == it || host.endsWith(".$it") }

    private fun marcaOficial(host: String): Marca? = DatosAmenazas.MARCAS.firstOrNull { esDeMarca(host, it) }

    private fun distancia(a: String, b: String): Int {
        val fila = IntArray(b.length + 1) { it }
        for (i in 1..a.length) {
            var previo = fila[0]
            fila[0] = i
            for (j in 1..b.length) {
                val temp = fila[j]
                fila[j] = minOf(fila[j] + 1, fila[j - 1] + 1, previo + if (a[i - 1] == b[j - 1]) 0 else 1)
                previo = temp
            }
        }
        return fila[b.length]
    }

    /** Sustituciones típicas de typosquatting: micros0ft, paypa1, rn por m. */
    private fun normalizarParecido(s: String) = s.replace("0", "o").replace("1", "l").replace("3", "e")
        .replace("4", "a").replace("5", "s").replace("rn", "m").replace("vv", "w")

    private fun marcaImitada(host: String): Pair<Marca, String>? {
        val base = dominioRegistrable(host).substringBefore('.')
        val etiquetas = host.split('.', '-')
        for (marca in DatosAmenazas.MARCAS) {
            for (dominio in marca.dominios) {
                val oficial = dominio.substringBefore('.')
                if (oficial.length < 4) continue
                if (base != oficial && normalizarParecido(base) == normalizarParecido(oficial)) {
                    return marca to "cambia letras por números o símbolos parecidos"
                }
                if (base != oficial && base.length >= 5 && distancia(base, oficial) == 1) {
                    return marca to "se diferencia en una sola letra"
                }
            }
            for (palabra in marca.palabras) {
                val coincide = if (palabra.length <= 3) etiquetas.any { it == palabra } else etiquetas.any { it.contains(palabra) }
                if (coincide) return marca to "usa el nombre «$palabra» en un dominio que no es suyo"
            }
        }
        return null
    }

    fun analizar(entrada: String): ResultadoEnlace {
        val texto = entrada.trim()
        val enlace = extraerEnlace(texto) ?: if (texto.contains("://")) texto else "https://$texto"
        val uri = try { URI(enlace) } catch (_: Exception) { null }
        val hostCrudo = uri?.host?.lowercase()?.trimEnd('.')
        if (uri == null || hostCrudo.isNullOrBlank() || uri.scheme?.lowercase() !in setOf("http", "https")) {
            return ResultadoEnlace(enlace, "sospechoso", 40, "No es un enlace web válido.",
                "No lo abra; compruebe que sea una dirección http o https.", emptyList(), false)
        }
        val host = try { IDN.toUnicode(hostCrudo) } catch (_: Exception) { hostCrudo }
        val senales = mutableListOf<Senal>()
        fun senal(titulo: String, detalle: String, puntos: Int, severidad: String) =
            senales.add(Senal(titulo, detalle, puntos, severidad))

        val oficial = marcaOficial(hostCrudo)
        if (oficial != null) {
            senal("Sitio oficial de ${oficial.nombre}", "$hostCrudo pertenece a ${oficial.nombre}.", -30, "info")
        } else {
            marcaImitada(hostCrudo)?.let { (marca, como) ->
                senal("Imita a ${marca.nombre}", "${hostCrudo}: $como. El sitio real es ${marca.dominios.first()}.", 55, "critica")
            }
            if (hostCrudo.startsWith("xn--") || hostCrudo.contains(".xn--") || host != hostCrudo) {
                senal("Letras de otros alfabetos", "$host usa caracteres que parecen latinos pero no lo son.", 40, "alta")
            }
            if (RE_IP.matches(hostCrudo)) senal("Enlace a una dirección IP", "Los sitios serios usan nombres, no números.", 30, "alta")
            if (uri.rawUserInfo != null) senal("Truco con «@»", "Lo que va antes de «@» se ignora: el destino real es $hostCrudo.", 35, "alta")
            val registrable = dominioRegistrable(hostCrudo)
            if (registrable in DatosAmenazas.ACORTADORES) {
                senal("Enlace acortado", "$registrable oculta el destino real.", 15, "media")
            }
            if (DatosAmenazas.HOSTING_ABUSADO.any { hostCrudo == it || hostCrudo.endsWith(".$it") }) {
                senal("Página en hosting gratuito", "Cualquiera puede publicar en $registrable: muy usado para páginas falsas.", 20, "media")
            }
            val tld = hostCrudo.substringAfterLast('.')
            if (tld in DatosAmenazas.TLD_SOSPECHOSOS) senal("Terminación de alto riesgo (.$tld)", "Dominios muy baratos y frecuentes en fraudes.", 12, "baja")
            val palabras = DatosAmenazas.PALABRAS_CLAVE_DOMINIO.filter { hostCrudo.contains(it) }
            if (palabras.isNotEmpty()) senal("Palabras de señuelo en el dominio", palabras.take(3).joinToString(", "), if (palabras.size > 1) 25 else 15, "media")
            if (hostCrudo.count { it == '-' } >= 2) senal("Dominio con muchos guiones", "Encadena palabras para parecer oficial.", 12, "media")
            val ruta = (uri.rawPath.orEmpty() + "?" + uri.rawQuery.orEmpty()).lowercase()
            if (RUTAS.any { ruta.contains(it) }) senal("Ruta de captura de datos", "La dirección pide iniciar sesión o verificar algo.", 10, "baja")
            if (uri.scheme == "http" && RUTAS.any { ruta.contains(it) }) senal("Sin cifrado (http)", "Lo que escriba viajaría sin protección.", 15, "alta")
        }

        val suma = senales.sumOf { it.puntos }
        val critica = senales.any { it.severidad == "critica" }
        val puntaje = when {
            oficial != null && !critica -> suma.coerceIn(0, 20)
            critica -> maxOf(65, suma).coerceAtMost(100)
            else -> suma.coerceIn(0, 100)
        }
        val veredicto = when {
            puntaje >= 65 -> "phishing"
            puntaje >= 35 -> "sospechoso"
            else -> "legitimo"
        }
        val (resumen, recomendacion) = when (veredicto) {
            "phishing" -> "Riesgo alto: enlace con señales claras de fraude." to
                "No lo abra ni escriba contraseñas o datos de tarjeta. Si dice ser su banco, entre escribiendo usted mismo la dirección oficial."
            "sospechoso" -> "Riesgo medio: el enlace tiene detalles poco comunes." to
                "Ábralo solo si confirmó con quien se lo envió, y nunca escriba contraseñas desde ese enlace."
            else -> (if (oficial != null) "Sitio oficial de ${oficial.nombre}." else "No se encontraron señales de fraude.") to
                "Esta revisión rápida no garantiza al 100 %: si no esperaba el mensaje, desconfíe de pedidos de datos o pagos."
        }
        return ResultadoEnlace(enlace, veredicto, puntaje, resumen, recomendacion,
            senales.filter { it.puntos != 0 }.sortedByDescending { it.puntos }, false)
    }
}
