package pe.mailsentry.mobile.dominio.gestor

import pe.mailsentry.mobile.datos.remotos.ResultadoEnlace
import pe.mailsentry.mobile.datos.remotos.Senal
import pe.mailsentry.mobile.dominio.DatosAmenazas
import java.text.Normalizer
import kotlin.math.roundToInt

/**
 * Antismishing y antiquishing, sin conexión: revisa el mensaje completo (SMS, WhatsApp o el contenido de un
 * código QR), no solo el enlace. Junta tres cosas: el enlace, las frases típicas de estafa y la IA del celular.
 */
object AnalizadorMensajes {

    private class Patron(val titulo: String, val detalle: String, val puntos: Int, val severidad: String, val re: Regex)

    private fun p(titulo: String, detalle: String, puntos: Int, severidad: String, re: String) =
        Patron(titulo, detalle, puntos, severidad, Regex(re))

    // Se buscan sobre el texto en minúsculas y sin acentos.
    private val PATRONES = listOf(
        p("Le piden un código o su clave", "Ningún banco, Yape ni WhatsApp le pide por mensaje el código que le llegó ni su clave.", 45, "critica",
            """(dime|dimelo|dame|pasa|pasame|pasalo|comparte|compartem|envia|enviame|enviamelo|reenvia|indica|indiquenos|confirma|confirme|dicta|dictame|digame|escribe)\w*\b.{0,30}\b(codigo|clave|pin|token|contrasena|cvv)""" +
                """|\b(codigo|clave|pin|token)\b.{0,60}\b(pasamelo|pasalo|dimelo|compartelo|enviamelo|reenvialo|me lo pasas|me lo das|me lo dices|me lo envias)"""),
        p("Le piden datos de su tarjeta", "Nadie legítimo pide el número de tarjeta, la fecha y el CVV por mensaje.", 40, "critica",
            """(numero de (su |tu )?tarjeta|cvv|fecha de vencimiento|clave (web|digital|de internet)|usuario y clave)"""),
        p("Amenaza con bloquear o suspender", "Meter prisa con un bloqueo es el truco más usado para que no lo piense.", 22, "alta",
            """(sera|fue|ha sido|esta|seran|sera dado de|quedara) (bloquead|suspendid|desactivad|eliminad|cancelad|dado de baja|restringid)|bloqueo de su cuenta|perdera el acceso"""),
        p("Mete prisa", "«Hoy», «urgente» o «último aviso» buscan que actúe sin pensar.", 12, "media",
            """(urgente|inmediatamente|hoy mismo|vence hoy|ultimo aviso|en 24 horas|en las proximas \d+ horas|antes de las|de inmediato)"""),
        p("Premio o dinero fácil", "Premios, bonos y devoluciones que no pidió son el anzuelo de muchas estafas.", 22, "alta",
            """(ganaste|ganador|ha sido seleccionad|has sido seleccionad|premio|sorteo|bono del estado|reclame su|reclama tu|devolucion de impuestos|reembolso pendiente)"""),
        p("Paquete retenido o pago de envío", "Los avisos de paquetes que piden pagar «aduana» o «envío» por un enlace son falsos.", 25, "alta",
            """(paquete|envio|pedido|encomienda).{0,40}(retenid|pendiente de pago|aduana|no pudimos entregar|reprogram)|pague? .{0,20}(envio|aduana)"""),
        p("«Le deposité por error»", "Le hacen creer que recibió dinero para que «devuelva» plata que nunca llegó.", 40, "critica",
            """(yape|yapee|yapie|deposit|transferi|plin|mande).{0,30}por error|devuelvemel|me los puedes devolver|devuelveme la diferencia"""),
        p("«Cambié de número»", "Se hacen pasar por un familiar con un número nuevo para pedir dinero.", 35, "critica",
            """(cambie de numero|mi numero nuevo|este es mi nuevo numero|se me malogro el celular|guarda este (nuevo )?numero)"""),
        p("Trabajo o inversión fácil", "Ganar dinero dando likes o multiplicar una inversión en días es una estafa conocida.", 30, "alta",
            """(gana(r)? \d+ (soles|dolares)|dando likes|calificando productos|trabajo desde casa|sin experiencia.{0,20}gana|invierte .{0,30}recibe|criptomonedas|prestamo aprobado|sin revisar infocorp)"""),
        p("Pide dinero urgente", "Si alguien conocido le pide plata por mensaje, llámelo antes para confirmar.", 18, "media",
            """(hazme un yape|me (puedes|podrias) (prestar|yapear|depositar)|necesito (plata|dinero|que me hagas)|prestame \d+)"""),
    )

    private fun normalizar(texto: String) = Normalizer.normalize(texto.lowercase(), Normalizer.Form.NFD)
        .replace(Regex("\\p{Mn}+"), "")

    /** Marca que el mensaje dice ser (BCP, Yape, SUNAT…), o null. */
    private fun marcaMencionada(textoNormal: String) = DatosAmenazas.MARCAS.firstOrNull { marca ->
        marca.palabras.any { palabra -> Regex("""\b${Regex.escape(palabra)}\b""").containsMatchIn(textoNormal) }
    }

    /**
     * @param origen «mensaje» para SMS y WhatsApp, «qr» para lo que trae un código QR.
     */
    fun analizar(texto: String, origen: String = "mensaje"): ResultadoEnlace {
        val limpio = texto.trim()
        if (origen == "qr") qrEspecial(limpio)?.let { return it }

        val enlace = AnalizadorEnlaces.extraerEnlace(limpio)
        val delEnlace = enlace?.let { AnalizadorEnlaces.analizar(it) }
        val normal = normalizar(limpio)
        val senales = mutableListOf<Senal>()
        delEnlace?.senales?.let(senales::addAll)

        PATRONES.filter { it.re.containsMatchIn(normal) }.forEach { senales += Senal(it.titulo, it.detalle, it.puntos, it.severidad) }

        // Dice ser de una marca, pero el enlace no es de esa marca
        val marca = marcaMencionada(normal)
        if (marca != null && enlace != null) {
            val host = try { java.net.URI(enlace).host.orEmpty().lowercase() } catch (_: Exception) { "" }
            val esDeLaMarca = marca.dominios.any { host == it || host.endsWith(".$it") }
            if (host.isNotBlank() && !esDeLaMarca) {
                senales += Senal("Dice ser de ${marca.nombre}, pero el enlace no", "El enlace lleva a $host. El sitio real es ${marca.dominios.first()}.", 40, "critica")
            }
        }

        if (origen == "qr" && enlace != null) {
            senales += Senal("Enlace escondido en un código QR", "No se ve a dónde lleva hasta escanearlo: revise bien la dirección antes de pagar o entrar.", 5, "baja")
        }

        val probabilidad = if (origen == "qr") null else ClasificadorIa.probabilidadFraude(limpio)
        probabilidad?.let { prob ->
            val porcentaje = (prob * 100).roundToInt()
            val puntos = when {
                prob >= 0.9 -> 25
                prob >= 0.7 -> 15
                prob <= 0.15 -> -10
                else -> 0
            }
            if (puntos != 0) senales += Senal(
                if (puntos > 0) "La IA del celular lo reconoce como estafa ($porcentaje %)" else "La IA del celular lo ve como un mensaje normal",
                if (puntos > 0) "Se parece a los mensajes de fraude que conoce." else "Probabilidad de fraude: $porcentaje %.",
                puntos, if (puntos > 0) "alta" else "info")
        }

        val sumaTexto = senales.filter { s -> delEnlace?.senales?.contains(s) != true }.sumOf { it.puntos }
        val critica = senales.any { it.severidad == "critica" }
        val base = (delEnlace?.puntaje ?: 0) + sumaTexto
        val puntaje = if (critica) maxOf(65, base).coerceAtMost(100) else base.coerceIn(0, 100)
        val veredicto = when {
            puntaje >= 65 -> "phishing"
            puntaje >= 35 -> "sospechoso"
            else -> "legitimo"
        }
        val tipo = if (origen == "qr") "código QR" else "mensaje"
        val (resumen, recomendacion) = when (veredicto) {
            "phishing" -> "Riesgo alto: este $tipo tiene señales claras de estafa." to
                "No abra el enlace, no responda y no entregue códigos, claves ni dinero. Si dice ser su banco, llame usted al número oficial."
            "sospechoso" -> "Riesgo medio: este $tipo tiene detalles de estafa." to
                "Confirme por otro medio con quien dice escribirle antes de hacer algo, y nunca comparta códigos."
            else -> "No se encontraron señales de estafa." to
                "Ninguna revisión es 100 % segura: si le piden datos, códigos o pagos, desconfíe."
        }
        return ResultadoEnlace(
            url = enlace ?: if (origen == "qr") limpio.take(120) else "Mensaje sin enlaces",
            veredicto = veredicto, puntaje = puntaje, resumen = resumen, recomendacion = recomendacion,
            senales = senales.filter { it.puntos != 0 }.distinctBy { it.titulo }.sortedByDescending { it.puntos },
            enServidor = false, origen = origen, probabilidadIa = probabilidad?.let { (it * 100).roundToInt() },
        )
    }

    /** QR que no son enlaces: redes Wi-Fi, llamadas y SMS. */
    private fun qrEspecial(texto: String): ResultadoEnlace? {
        val mayus = texto.uppercase()
        return when {
            mayus.startsWith("WIFI:") -> {
                val ssid = Regex("""S:((?:\\.|[^;])*)""").find(texto)?.groupValues?.get(1).orEmpty()
                val abierta = Regex("""T:nopass""", RegexOption.IGNORE_CASE).containsMatchIn(texto) || !texto.contains("T:", ignoreCase = true)
                ResultadoEnlace("Red Wi-Fi «$ssid»", if (abierta) "sospechoso" else "legitimo", if (abierta) 35 else 0,
                    if (abierta) "Es una red Wi-Fi abierta: lo que haga ahí lo puede ver otro." else "Es una red Wi-Fi con contraseña.",
                    if (abierta) "No entre a su banco ni escriba claves conectado a esa red." else "Conéctese solo si confía en el lugar que la ofrece.",
                    if (abierta) listOf(Senal("Red sin contraseña", "Cualquiera cerca puede espiar el tráfico.", 35, "alta")) else emptyList(),
                    false, "qr")
            }
            mayus.startsWith("TEL:") || mayus.startsWith("SMSTO:") || mayus.startsWith("SMS:") -> {
                val numero = texto.substringAfter(':').substringBefore(':')
                ResultadoEnlace("Número $numero", "sospechoso", 35, "El código QR quiere que llame o escriba a $numero.",
                    "Antes de llamar, revise el número en la pestaña Revisar. Los QR pegados en la calle pueden ser cambiados por estafadores.",
                    listOf(Senal("QR que inicia una llamada o un SMS", "Puede llevarlo a un número de cobro especial.", 35, "media")), false, "qr")
            }
            else -> null
        }
    }
}
