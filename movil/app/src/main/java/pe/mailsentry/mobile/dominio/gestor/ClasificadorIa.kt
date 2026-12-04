package pe.mailsentry.mobile.dominio.gestor

import java.text.Normalizer
import kotlin.math.exp
import kotlin.math.ln

/**
 * IA del celular: un clasificador de texto (Bayes ingenuo) que aprende, al abrir la app, de ejemplos de
 * mensajes de estafa y de mensajes normales en español del Perú. Funciona sin internet y sin enviar nada:
 * el mensaje nunca sale del teléfono. Da la probabilidad de que un SMS o WhatsApp sea un intento de fraude.
 */
object ClasificadorIa {

    private const val FRAUDE = 0
    private const val NORMAL = 1

    private val RE_URL = Regex("""(?i)(?:https?://|www\.)\S+|\b[a-z0-9-]+\.(?:com|pe|xyz|top|click|info|net|org|link|online|site|io|ly|me)\b\S*""")
    private val RE_NUM = Regex("""\d+""")
    private val RE_PALABRA = Regex("""[a-zñ_]{3,}""")

    /** Palabras sin acentos, con los enlaces y los números como fichas propias. */
    fun fichas(texto: String): List<String> {
        val sinAcentos = Normalizer.normalize(texto.lowercase(), Normalizer.Form.NFD)
            .replace(Regex("\\p{Mn}+"), "").replace('ñ', 'n')
        val conFichas = RE_NUM.replace(RE_URL.replace(sinAcentos, " _enlace_ "), " _num_ ")
        val palabras = RE_PALABRA.findAll(conFichas).map { it.value }.filter { it !in VACIAS }.toList()
        // Pares de palabras seguidas: «su cuenta», «cuenta bloqueada» dicen más que cada palabra suelta
        return palabras + palabras.zipWithNext { a, b -> "$a $b" }
    }

    private class Modelo(val conteos: Array<HashMap<String, Int>>, val totales: IntArray, val documentos: IntArray, val vocabulario: Int)

    private val modelo: Modelo by lazy {
        val conteos = arrayOf(HashMap<String, Int>(), HashMap<String, Int>())
        val totales = IntArray(2)
        val documentos = IntArray(2)
        listOf(FRAUDE to EJEMPLOS_FRAUDE, NORMAL to EJEMPLOS_NORMALES).forEach { (clase, ejemplos) ->
            ejemplos.forEach { ejemplo ->
                documentos[clase]++
                fichas(ejemplo).forEach { f ->
                    conteos[clase][f] = (conteos[clase][f] ?: 0) + 1
                    totales[clase]++
                }
            }
        }
        Modelo(conteos, totales, documentos, (conteos[0].keys + conteos[1].keys).size)
    }

    /** Probabilidad (0 a 1) de que el texto sea un intento de fraude. Con muy poco texto devuelve null. */
    fun probabilidadFraude(texto: String): Double? {
        val m = modelo
        val f = fichas(texto).filter { m.conteos[0].containsKey(it) || m.conteos[1].containsKey(it) }
        if (f.size < 3) return null
        val puntajes = DoubleArray(2) { clase ->
            ln(m.documentos[clase].toDouble() / m.documentos.sum()) +
                f.sumOf { ln(((m.conteos[clase][it] ?: 0) + 1.0) / (m.totales[clase] + m.vocabulario)) }
        }
        val diferencia = (puntajes[NORMAL] - puntajes[FRAUDE]).coerceIn(-50.0, 50.0)
        return 1.0 / (1.0 + exp(diferencia))
    }

    private val VACIAS = setOf("que", "del", "los", "las", "por", "con", "una", "uno", "para", "como", "pero", "mas", "este", "esta",
        "ese", "esa", "son", "fue", "hay", "muy", "sus", "les", "nos", "ya", "todo", "toda")

    // Ejemplos de entrenamiento (inventados, con las formas típicas de cada estafa en Perú).
    private val EJEMPLOS_FRAUDE = listOf(
        "BCP: Su cuenta ha sido bloqueada por seguridad. Ingrese a bcp-desbloqueo.click para reactivarla hoy",
        "Estimado cliente su tarjeta fue suspendida temporalmente, valide sus datos en el siguiente enlace",
        "Interbank: detectamos un consumo no reconocido de S/ 1,250.00. Si no fue usted ingrese a https://interbank-seguro.xyz",
        "Su clave digital vence hoy. Actualice sus datos para evitar el bloqueo de su cuenta https://bit.ly/3xYzAb",
        "YAPE: tu cuenta sera desactivada en 24 horas. Confirma tu identidad aqui",
        "Hola, te yapee 150 soles por error, me los puedes devolver por favor? es para mi mama que esta enferma",
        "Disculpa te hice un deposito por error de 300 soles, devuelvemelo a este numero por favor",
        "Hola soy de soporte de WhatsApp, te envie un codigo de 6 digitos por SMS, dimelo para verificar tu cuenta",
        "Hola amigo me llego un codigo a tu numero por error, me lo pasas porfa",
        "Compárteme el código que te llegó por mensaje, es urgente",
        "SERPOST: su paquete esta retenido en aduanas. Pague S/ 12.90 para liberar el envio en serpost-pe.top",
        "Olva Courier: no pudimos entregar su pedido. Reprograme la entrega y pague el envio aqui",
        "DHL: su envio esta pendiente de pago de impuestos, ingrese a dhl-entregas.info",
        "Felicidades! Ha sido seleccionado ganador de un sorteo de S/ 5,000. Reclame su premio ahora",
        "Ganaste un iPhone 15 en el sorteo de aniversario. Ingresa tus datos para recibirlo",
        "SUNAT: tiene una devolucion de impuestos pendiente de S/ 820. Registre su cuenta para el reembolso",
        "SUNAT le informa que tiene una deuda tributaria y su RUC sera dado de baja hoy. Regularice aqui",
        "Hola mama cambie de numero, guarda este nuevo. Necesito que me hagas un yape urgente",
        "Hola papa se me malogro el celular este es mi numero nuevo, me puedes prestar plata urgente",
        "Trabajo desde casa: gana 300 soles diarios dando likes a videos de TikTok. Escribenos por WhatsApp",
        "Oferta de empleo de Amazon, gana dinero facil solo calificando productos, sin experiencia",
        "Invierte 500 soles y recibe 2000 en una semana con nuestra plataforma de criptomonedas",
        "Prestamo aprobado de S/ 10,000 sin revisar Infocorp, solo paga la comision de apertura",
        "Su numero ha sido elegido para recibir un bono del estado de 760 soles. Cobre aqui",
        "Bono Yanapay: consulte si es beneficiario e ingrese su DNI y numero de tarjeta",
        "Netflix: su suscripcion fue suspendida por un problema de pago. Actualice su tarjeta",
        "Su cuenta de correo alcanzo el limite. Verifique su contrasena para no perder sus mensajes",
        "BBVA: se registro un nuevo dispositivo. Si no fue usted cancele aqui con su clave",
        "Ultimo aviso: su linea sera suspendida por falta de pago. Pague ahora para evitar el corte",
        "Movistar: ganaste 50 GB gratis, activalos ingresando tus datos y clave aqui",
        "Estimado usuario su cuenta de Facebook sera eliminada por infringir normas, apele aqui",
        "Hola, soy el gerente del banco, necesito que me confirmes tu clave de 6 digitos para anular el cargo",
        "Le llamamos del area de fraudes, para bloquear la compra indiquenos el codigo que le enviamos",
        "Recibiste una transferencia pendiente, para aceptarla ingresa tu usuario y clave web",
        "Su tarjeta de credito tiene puntos por vencer. Canjealos hoy ingresando a puntos-bcp.online",
        "Validacion obligatoria de datos: ingrese su numero de tarjeta, fecha de vencimiento y CVV",
        "Urgente: actualice su informacion bancaria inmediatamente o perdera el acceso",
        "Tienes un mensaje de voz pendiente, escuchalo aqui bit.ly",
        "Tu pedido de Shein fue retenido, paga la tarifa de aduana para recibirlo hoy",
        "Hola, vi tu anuncio, te deposite de mas, devuelveme la diferencia por plin",
    )

    private val EJEMPLOS_NORMALES = listOf(
        "Hola, ¿a qué hora nos vemos mañana para el almuerzo?",
        "Ya llegué a la casa, gracias por todo",
        "Mamá, compra pan cuando vengas por favor",
        "Te paso la dirección de la reunión: Av. Arequipa 1234, oficina 502",
        "Feliz cumpleaños! que la pases bonito con tu familia",
        "La clase de mañana se pasa a las 4 de la tarde",
        "Ok, nos vemos en el parque a las 6",
        "Te mandé el informe por correo, revísalo cuando puedas",
        "¿Llevaste a los chicos al colegio?",
        "Ya pagué la luz y el agua de este mes",
        "BCP: Tu codigo de verificacion es 482913. No lo compartas con nadie. El BCP nunca te lo pedira",
        "Interbank: Usaste tu tarjeta en Plaza Vea por S/ 45.90. Si no reconoces el consumo llama al 311-9000",
        "Yape: recibiste S/ 20.00 de Juan Perez",
        "Tu pedido de Rappi está en camino, llegará en 15 minutos",
        "Claro: Tu recarga de S/ 10 fue exitosa. Tienes 2 GB para navegar",
        "Su cita médica es el lunes 9 a las 10 am en el consultorio 3. Responda SI para confirmar",
        "Recordatorio: mañana vence tu recibo de internet, puedes pagar en la app o en agentes",
        "Gracias por tu compra en Saga Falabella, tu boleta electronica fue enviada a tu correo",
        "Hola, soy Carla de contabilidad, ¿me envías las facturas del mes cuando puedas?",
        "El partido es el sábado a las 8, lleva la camiseta azul",
        "Llegó tu paquete, lo dejé con el portero",
        "Ya te deposité lo del almuerzo, revisa",
        "¿Me pasas el número del gasfitero?",
        "Buenas noches, mañana no hay clases por feriado",
        "Ya estoy saliendo del trabajo, llego en media hora",
        "Te espero en la puerta del cine",
        "¿Cómo sigue tu papá? Espero que mejor",
        "Movistar: tu factura de diciembre ya está disponible en Mi Movistar",
        "SUNAT: se presentó tu declaración mensual del periodo 11-2026. Número de orden 123456",
        "Hola, confirmo la reunión del jueves a las 3 en la oficina",
        "Te comparto las fotos del paseo",
        "Gracias por avisar, ya lo reviso",
        "Mañana hay reunión de padres en el colegio a las 7",
        "Préstame tu cargador cuando llegues porfa",
        "La tienda abre a las 9, te espero ahí",
        "¿Ya comiste? Hay arroz con pollo en la refri",
        "Tu cita en el banco quedó para el martes a las 11, lleva tu DNI",
        "Hola, soy el técnico, mañana paso a revisar el internet entre 9 y 12",
        "Te dejo el link de la reunión de Zoom de mañana, empieza a las 10",
        "Tu turno en la clínica fue confirmado para el viernes",
    )
}
