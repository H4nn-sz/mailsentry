package pe.mailsentry.mobile.dominio.modelo

enum class NivelRiesgo(val etiqueta: String) {
    SEGURO("Seguro"),
    INFORMATIVO("Internacional / Inusual"),
    SOSPECHOSO("Sospechoso"),
    PELIGROSO("Alto Riesgo / Fraude")
}
