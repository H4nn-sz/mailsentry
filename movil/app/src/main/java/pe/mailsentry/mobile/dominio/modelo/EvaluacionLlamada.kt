package pe.mailsentry.mobile.dominio.modelo

enum class FuenteEvaluacion {
    CONTACTO_CONOCIDO,
    DIRECTORIO_EMPRESA,
    LISTA_NEGRA_LOCAL,
    HEURISTICA_LOCAL_OFFLINE,
    REPUTACION_BACKEND
}

data class EvaluacionLlamada(
    val numero: String,
    val nivelRiesgo: NivelRiesgo,
    val puntaje: Int, // 0 a 100
    val titular: String,
    val subtitulo: String,
    val recomendacion: String,
    val bloquearLlamada: Boolean = false,
    val silenciarLlamada: Boolean = false,
    val fuente: FuenteEvaluacion = FuenteEvaluacion.HEURISTICA_LOCAL_OFFLINE,
    val infoTelefono: InformacionTelefono? = null
)
