package pe.mailsentry.mobile.dominio.modelo

data class InformacionTelefono(
    val numeroOriginal: String,
    val numeroE164: String,
    val formatoInternacional: String,
    val formatoNacional: String,
    val codigoPais: Int,
    val codigoIso: String,
    val nombrePais: String,
    val banderaEmoji: String,
    val region: String,
    val operador: String,
    val tipoLinea: String,
    val esValido: Boolean,
    val esInternacional: Boolean,
    val esWangiri: Boolean,
    val explicacionPrefijo: String
)
