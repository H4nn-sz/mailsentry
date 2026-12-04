package pe.mailsentry.mobile.dominio.gestor

import pe.mailsentry.mobile.datos.remotos.MotorArchivo
import pe.mailsentry.mobile.datos.remotos.ResultadoArchivo
import pe.mailsentry.mobile.datos.remotos.Senal
import pe.mailsentry.mobile.dominio.DatosAmenazas
import java.security.MessageDigest

/**
 * Revisión de archivos SIN servidor: reconoce qué es el archivo por sus primeros bytes (no por su nombre) y
 * detecta las trampas más comunes. Con el celular vinculado, el archivo se revisa además en el servidor con
 * Microsoft Defender, MalwareBazaar y VirusTotal.
 */
object AnalizadorArchivos {

    private data class Firma(val bytes: ByteArray, val descripcion: String, val ejecutable: Boolean)

    private val FIRMAS = listOf(
        Firma(byteArrayOf(0x4D, 0x5A), "programa de Windows (.exe/.dll)", true),
        Firma(byteArrayOf(0x7F, 0x45, 0x4C, 0x46), "programa de Linux", true),
        Firma(byteArrayOf(0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00), "acceso directo de Windows (.lnk)", true),
        Firma(byteArrayOf(0xE4.toByte(), 0x52, 0x5C, 0x7B, 0x8C.toByte(), 0xD8.toByte(), 0xA7.toByte(), 0x4D), "cuaderno de OneNote (.one)", true),
        Firma("%PDF-".toByteArray(), "documento PDF", false),
        Firma(byteArrayOf(0xD0.toByte(), 0xCF.toByte(), 0x11, 0xE0.toByte()), "documento de Office antiguo (.doc/.xls)", false),
        Firma(byteArrayOf(0x50, 0x4B, 0x03, 0x04), "comprimido ZIP, APK o documento de Office moderno", false),
        Firma("Rar!".toByteArray(), "comprimido RAR", false),
        Firma(byteArrayOf(0x37, 0x7A, 0xBC.toByte(), 0xAF.toByte(), 0x27, 0x1C), "comprimido 7-Zip", false),
        Firma(byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47), "imagen PNG", false),
        Firma(byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte()), "imagen JPG", false),
        Firma("GIF8".toByteArray(), "imagen GIF", false),
    )

    fun tipoReal(datos: ByteArray): Pair<String, Boolean> {
        FIRMAS.firstOrNull { f -> datos.size >= f.bytes.size && f.bytes.indices.all { datos[it] == f.bytes[it] } }
            ?.let { return it.descripcion to it.ejecutable }
        return "no reconocido" to false
    }

    fun sha256(datos: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(datos).joinToString("") { "%02x".format(it) }

    fun analizar(nombre: String, datos: ByteArray): ResultadoArchivo {
        val ext = nombre.substringAfterLast('.', "").lowercase()
        val partes = nombre.lowercase().split('.')
        val (descripcion, ejecutable) = tipoReal(datos)
        val senales = mutableListOf<Senal>()
        val esApk = ext == "apk" || (datos.size > 30 && String(datos.copyOfRange(0, minOf(datos.size, 4096)), Charsets.ISO_8859_1).contains("AndroidManifest.xml"))

        if (nombre.contains('‮')) senal(senales, "Nombre con inversión de texto", "Usa un carácter invisible para disfrazar la extensión.", 40, "critica")
        if (partes.size >= 3 && partes[partes.size - 2] in DatosAmenazas.EXT_DOCUMENTO && (ext in DatosAmenazas.EXT_EJECUTABLES || ext in DatosAmenazas.EXT_HTML)) {
            senal(senales, "Doble extensión engañosa", "Aparenta ser .${partes[partes.size - 2]} pero es .$ext.", 35, "critica")
        }
        when {
            esApk -> senal(senales, "Aplicación de Android (APK)",
                "Instalar apps fuera de Play Store es la forma más común de infectar celulares (robo de cuentas bancarias y de WhatsApp).", 45, "critica")
            ext in DatosAmenazas.EXT_EJECUTABLES -> senal(senales, "Programa o script", "Los archivos .$ext pueden tomar el control de una computadora.", 45, "critica")
            ejecutable -> senal(senales, "Programa disfrazado", "Aunque se llame «$nombre», en realidad es un $descripcion.", 45, "critica")
        }
        if (ext in DatosAmenazas.EXT_MACROS) senal(senales, "Documento con macros", "Las macros de Office son el método clásico para instalar virus.", 30, "alta")
        if (ext in DatosAmenazas.EXT_IMAGEN_DISCO) senal(senales, "Imagen de disco", "Los .$ext se usan para saltarse las protecciones de Windows.", 30, "alta")
        if (ext in DatosAmenazas.EXT_HTML) senal(senales, "Página web adjunta", "Suelen ser páginas falsas de inicio de sesión.", 25, "alta")

        val peligroso = senales.any { it.severidad == "critica" }
        val sospechoso = !peligroso && senales.any { it.puntos >= 20 }
        val veredicto = if (peligroso) "peligroso" else if (sospechoso) "sospechoso" else "sin_amenazas"
        val (resumen, recomendacion) = when (veredicto) {
            "peligroso" -> "Archivo peligroso." to "No lo abra ni lo instale. Bórrelo y avise a quien se lo envió por otro medio."
            "sospechoso" -> "Archivo de riesgo." to "Ábralo solo si confirmó por teléfono con quien lo envió."
            else -> "Sin señales de peligro en la revisión rápida." to
                "Vincule el celular con su empresa para revisarlo también con antivirus (Defender, MalwareBazaar, VirusTotal)."
        }
        return ResultadoArchivo(
            nombre = nombre, tamano = datos.size.toLong(), sha256 = sha256(datos), tipoReal = descripcion,
            veredicto = veredicto, resumen = resumen, recomendacion = recomendacion,
            motores = listOf(MotorArchivo("Revisión del celular", if (veredicto == "sin_amenazas") "limpio" else "sospechoso", resumen)),
            senales = senales.sortedByDescending { it.puntos }, enServidor = false,
        )
    }

    private fun senal(lista: MutableList<Senal>, titulo: String, detalle: String, puntos: Int, severidad: String) {
        lista.add(Senal(titulo, detalle, puntos, severidad))
    }
}
