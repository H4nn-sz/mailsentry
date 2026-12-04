package pe.mailsentry.mobile.dominio.gestor

import java.text.Normalizer

/**
 * Asistente antiestafas del celular: funciona sin internet y sin empresa. Si le pegan un mensaje o enlace,
 * lo revisa con la IA del celular; si le hacen una pregunta, responde con la guía de qué hacer en cada caso.
 * (Con el celular vinculado, las preguntas van a la IA privada del servidor de la empresa.)
 */
object AsistenteLocal {

    private class Tema(val claves: List<String>, val respuesta: String)

    private val TEMAS = listOf(
        Tema(listOf("clic", "click", "abri el enlace", "entre al enlace", "ingrese al enlace", "puse mis datos", "ingrese mis datos", "escribi mi clave"),
            "Si ya entró a un enlace falso o escribió sus datos:\n" +
            "1. Cambie ya la clave de esa cuenta, entrando usted mismo a la app o web oficial (no desde el enlace).\n" +
            "2. Si eran datos del banco o de la tarjeta, llame a su banco y pida bloquearla: BCP (01) 311-9898, Interbank (01) 311-9000, BBVA (01) 595-0000.\n" +
            "3. Active la verificación en dos pasos donde pueda.\n" +
            "4. Revise sus movimientos los próximos días y no responda a quien le escribió."),
        Tema(listOf("codigo", "comparti el codigo", "di el codigo", "verificacion de whatsapp", "robaron mi whatsapp", "perdi mi whatsapp"),
            "Si compartió un código de verificación:\n" +
            "1. WhatsApp: abra la app y vuelva a registrar su número; le llegará un código nuevo y la otra persona perderá el acceso. Active la verificación en dos pasos (Ajustes → Cuenta).\n" +
            "2. Avise a sus contactos que no respondan pedidos de dinero desde su número.\n" +
            "3. Si era un código del banco, llame al banco de inmediato para bloquear operaciones.\n" +
            "Recuerde: nadie legítimo le pide por mensaje el código que le llegó."),
        Tema(listOf("por error", "yapee", "yape por error", "deposito por error", "devolver"),
            "«Le yapeé por error» es una estafa muy común: le muestran una captura falsa para que «devuelva» dinero que nunca llegó.\n" +
            "1. Revise usted mismo en su app si de verdad recibió el dinero.\n" +
            "2. Si no aparece, no devuelva nada y bloquee el número.\n" +
            "3. Si sí aparece, dígale que pida la devolución a su banco: no la haga usted."),
        Tema(listOf("wangiri", "llamada perdida", "+247", "+881", "prefijo", "numero extranjero", "llamada internacional"),
            "Las llamadas de un solo timbre desde prefijos raros (+247, +269, +881, +882…) buscan que usted devuelva la llamada, que le cobran a precio de llamada internacional especial.\n" +
            "No devuelva esas llamadas. MailSentry las silencia y puede rechazarlas solas (Llamadas → Rechazar llamadas Wangiri)."),
        Tema(listOf("paquete", "envio", "aduana", "serpost", "olva", "dhl", "courier", "pedido retenido"),
            "Los mensajes de «paquete retenido» que piden pagar envío o aduana por un enlace son falsos.\n" +
            "Revise el pedido solo en la web o app de la tienda donde compró, y no pague nada desde un SMS."),
        Tema(listOf("qr", "codigo qr", "quishing"),
            "Los QR falsos (quishing) se pegan encima de los reales en parqueos, restaurantes o carteles, o llegan por correo.\n" +
            "Antes de pagar o iniciar sesión, escanéelo con MailSentry (Revisar → Escanear QR) y mire bien a qué web lleva."),
        Tema(listOf("apk", "instale", "aplicacion", "app rara", "virus", "malware", "archivo"),
            "Si instaló una app que le enviaron por mensaje (un .apk):\n" +
            "1. Active el modo avión y desinstálela (Ajustes → Aplicaciones).\n" +
            "2. Si le pidió permisos de accesibilidad o de administrador, quítelos primero.\n" +
            "3. Cambie las claves de su banco desde otro dispositivo y avise al banco.\n" +
            "Puede revisar cualquier archivo antes de abrirlo en Revisar → Antivirus."),
        Tema(listOf("banco", "me llamaron", "llamada del banco", "area de fraudes", "ejecutivo"),
            "Si alguien llama diciendo ser de su banco, cuelgue y llame usted al número que figura detrás de su tarjeta.\n" +
            "El banco nunca le pedirá su clave, el código que le llegó por SMS ni que «anule» una compra dictando datos."),
        Tema(listOf("cambie de numero", "numero nuevo", "familiar", "mi hijo", "mi mama", "mi papa"),
            "Si un «familiar» le escribe desde un número nuevo pidiendo dinero, llame a su número de siempre antes de hacer nada. " +
            "Haga una pregunta que solo esa persona sabría."),
        Tema(listOf("trabajo", "likes", "inversion", "cripto", "ganar dinero", "prestamo"),
            "Los trabajos de «dar likes», las inversiones que multiplican su dinero y los préstamos sin requisitos que piden un pago adelantado son estafas.\n" +
            "Al principio le pagan poco para ganar su confianza y luego le piden depósitos cada vez mayores."),
    )

    private fun normalizar(t: String) = Normalizer.normalize(t.lowercase(), Normalizer.Form.NFD).replace(Regex("\\p{Mn}+"), "")

    private fun pareceMensajeParaRevisar(texto: String): Boolean {
        val t = texto.trim()
        return AnalizadorEnlaces.extraerEnlace(t) != null || (t.length > 60 && !t.trimEnd().endsWith("?"))
    }

    /** Respuesta y una nota de dónde salió. */
    fun responder(pregunta: String): Pair<String, String> {
        val p = pregunta.trim()
        if (pareceMensajeParaRevisar(p)) {
            val r = AnalizadorMensajes.analizar(p, "mensaje")
            val veredicto = when (r.veredicto) {
                "phishing" -> "🔴 Es una estafa (riesgo ${r.puntaje}/100)."
                "sospechoso" -> "🟡 Tiene señales de estafa (riesgo ${r.puntaje}/100)."
                else -> "🟢 No encontré señales de estafa (riesgo ${r.puntaje}/100)."
            }
            val motivos = r.senales.filter { it.puntos > 0 }.take(4).joinToString("\n") { "• ${it.titulo}" }
            return buildString {
                append(veredicto)
                if (motivos.isNotBlank()) append("\n\n").append(motivos)
                append("\n\nQué hacer: ").append(r.recomendacion)
            } to ("IA del celular" + (r.probabilidadIa?.let { " · $it % de parecido con estafas" } ?: ""))
        }
        val n = normalizar(p)
        val tema = TEMAS.maxByOrNull { t -> t.claves.count { n.contains(it) } }?.takeIf { t -> t.claves.any { n.contains(it) } }
        return (tema?.respuesta ?: ("Puedo ayudarle con estafas por SMS, WhatsApp, llamadas, códigos QR, apps y enlaces falsos.\n\n" +
            "• Pegue aquí un mensaje o enlace y le digo si es una estafa.\n" +
            "• O pregunte, por ejemplo: «¿Qué hago si compartí un código?» o «¿Qué es una llamada Wangiri?»")) to "Asistente del celular, sin internet"
    }
}
