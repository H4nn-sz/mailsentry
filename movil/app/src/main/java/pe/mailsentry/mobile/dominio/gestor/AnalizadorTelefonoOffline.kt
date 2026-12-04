package pe.mailsentry.mobile.dominio.gestor

import android.content.Context
import com.google.i18n.phonenumbers.PhoneNumberToCarrierMapper
import com.google.i18n.phonenumbers.PhoneNumberUtil
import com.google.i18n.phonenumbers.PhoneNumberUtil.PhoneNumberType
import com.google.i18n.phonenumbers.Phonenumber.PhoneNumber
import com.google.i18n.phonenumbers.geocoding.PhoneNumberOfflineGeocoder
import pe.mailsentry.mobile.dominio.modelo.InformacionTelefono
import pe.mailsentry.mobile.dominio.modelo.NivelRiesgo
import java.util.Locale

class AnalizadorTelefonoOffline(private val context: Context) {

    private val phoneUtil = PhoneNumberUtil.getInstance()
    private val geocoder = PhoneNumberOfflineGeocoder.getInstance()
    private val carrierMapper = PhoneNumberToCarrierMapper.getInstance()
    private val localeEs = Locale("es", "PE")

    // Prefijos de altísimo riesgo de estafas tipo Wangiri (Llamadas de cobro satelital y timbrado único)
    private val prefijosWangiri = mapOf(
        247 to Pair("Isla Ascensión", "Estafa de llamada perdida con tarificación por satélite."),
        269 to Pair("Comoras", "Cobro internacional elevado por llamada devuelta."),
        232 to Pair("Sierra Leona", "Campañas repetitivas de llamada fantasma."),
        216 to Pair("Túnez", "Llamada de un solo timbre para inducir rellamada."),
        222 to Pair("Mauritania", "Campañas de timbrado masivo internacional."),
        225 to Pair("Costa de Marfil", "Llamadas de extorsión y contactos de engaño."),
        234 to Pair("Nigeria", "Suplantación de soporte, herencias y robo de WhatsApp."),
        237 to Pair("Camerún", "Ofertas engañosas de préstamos fantasma."),
        375 to Pair("Bielorrusia", "Campañas de timbrado rápido para inducir cobro."),
        678 to Pair("Vanuatu", "Tarificación satelital internacional abusiva."),
        881 to Pair("Sistema Satelital Global", "Cobro extremo por minuto al devolver la llamada."),
        882 to Pair("Red Internacional Satelital", "Red satelital no asignada a país: costo muy alto.")
    )

    // Prefijos extranjeros comunes en mensajes de captación engañosa por WhatsApp en Latinoamérica
    private val prefijosMensajeriaEnganosa = mapOf(
        1 to Pair("Estados Unidos / Canadá", "Prefijo +1. Muy usado en ofertas de trabajo falsas ('gana dinero dando likes a videos')."),
        44 to Pair("Reino Unido", "Prefijo +44. Utilizado para simular reclutadores de empresas como Amazon, TikTok o Shein."),
        91 to Pair("India", "Prefijo +91. Centros de mensajería no solicitada o soporte falso."),
        92 to Pair("Pakistán", "Prefijo +92. Mensajes masivos de inversión en criptomonedas o pirámides."),
        27 to Pair("Sudáfrica", "Prefijo +27. Empleos falsos o notificaciones de supuestos paquetes retenidos."),
        62 to Pair("Indonesia", "Prefijo +62. Mensajería masiva simulando plataformas comerciales.")
    )

    fun analizar(numeroTexto: String, paisPredeterminado: String = "PE"): InformacionTelefono {
        val limpio = numeroTexto.trim()
        val proto: PhoneNumber? = try {
            phoneUtil.parse(limpio, paisPredeterminado)
        } catch (_: Exception) {
            null
        }

        if (proto == null) {
            return InformacionTelefono(
                numeroOriginal = limpio,
                numeroE164 = limpio,
                formatoInternacional = limpio,
                formatoNacional = limpio,
                codigoPais = 0,
                codigoIso = "",
                nombrePais = "Formato no válido",
                banderaEmoji = "⚠️",
                region = "",
                operador = "",
                tipoLinea = "Desconocido",
                esValido = false,
                esInternacional = false,
                esWangiri = false,
                explicacionPrefijo = "El número no corresponde a la norma telefónica internacional."
            )
        }

        val esValido = phoneUtil.isValidNumber(proto)
        val codigoPais = proto.countryCode
        val codigoIso = phoneUtil.getRegionCodeForNumber(proto) ?: ""
        val bandera = obtenerBanderaEmoji(codigoIso)

        // El geocodificador da a veces la ciudad («Washington D.C.»): el país sale del código ISO y la ciudad va en región
        val descripcion = geocoder.getDescriptionForNumber(proto, localeEs).orEmpty()
        val nombrePais = when {
            codigoIso.isNotBlank() && codigoIso != "001" -> Locale("", codigoIso).getDisplayCountry(localeEs)
            descripcion.isNotBlank() -> descripcion
            else -> "+$codigoPais"
        }
        val region = descripcion.takeIf { it != nombrePais }.orEmpty()
        val operador = carrierMapper.getNameForNumber(proto, localeEs) ?: ""
        val tipo = phoneUtil.getNumberType(proto)
        val tipoLineaStr = mapearTipoLinea(tipo)

        val esInternacional = codigoIso.isNotBlank() && !codigoIso.equals(paisPredeterminado, ignoreCase = true)
        val esWangiri = prefijosWangiri.containsKey(codigoPais) || tipo == PhoneNumberType.PREMIUM_RATE

        val explicacion = when {
            esWangiri -> prefijosWangiri[codigoPais]?.second ?: "Número con tarificación especial o de alto costo."
            prefijosMensajeriaEnganosa.containsKey(codigoPais) -> prefijosMensajeriaEnganosa[codigoPais]?.second ?: ""
            esInternacional -> "Llamada o mensaje procedente de $nombrePais (+$codigoPais)."
            else -> "Línea nacional ($nombrePais)."
        }

        val formatoE164 = phoneUtil.format(proto, PhoneNumberUtil.PhoneNumberFormat.E164)
        val formatoInt = phoneUtil.format(proto, PhoneNumberUtil.PhoneNumberFormat.INTERNATIONAL)
        val formatoNac = phoneUtil.format(proto, PhoneNumberUtil.PhoneNumberFormat.NATIONAL)

        return InformacionTelefono(
            numeroOriginal = limpio,
            numeroE164 = formatoE164,
            formatoInternacional = formatoInt,
            formatoNacional = formatoNac,
            codigoPais = codigoPais,
            codigoIso = codigoIso,
            nombrePais = nombrePais,
            banderaEmoji = bandera,
            region = region,
            operador = operador,
            tipoLinea = tipoLineaStr,
            esValido = esValido,
            esInternacional = esInternacional,
            esWangiri = esWangiri,
            explicacionPrefijo = explicacion
        )
    }

    private fun mapearTipoLinea(tipo: PhoneNumberType): String {
        return when (tipo) {
            PhoneNumberType.FIXED_LINE -> "Línea fija"
            PhoneNumberType.MOBILE -> "Línea móvil"
            PhoneNumberType.FIXED_LINE_OR_MOBILE -> "Línea fija/móvil"
            PhoneNumberType.TOLL_FREE -> "Línea gratuita (Toll-Free)"
            PhoneNumberType.PREMIUM_RATE -> "Tarificación especial (Premium)"
            PhoneNumberType.SHARED_COST -> "Costo compartido"
            PhoneNumberType.VOIP -> "Voz sobre IP (VoIP / Virtual)"
            PhoneNumberType.PERSONAL_NUMBER -> "Número personal"
            PhoneNumberType.PAGER -> "Buscapersonas"
            PhoneNumberType.UAN -> "Número universal (UAN)"
            PhoneNumberType.VOICEMAIL -> "Buzón de voz"
            else -> "Línea estándar"
        }
    }

    private fun obtenerBanderaEmoji(codigoIso: String): String {
        if (codigoIso.length != 2) return "🌐"
        val firstChar = Character.codePointAt(codigoIso.uppercase(Locale.ROOT), 0) - 0x41 + 0x1F1E6
        val secondChar = Character.codePointAt(codigoIso.uppercase(Locale.ROOT), 1) - 0x41 + 0x1F1E6
        return String(Character.toChars(firstChar)) + String(Character.toChars(secondChar))
    }
}
