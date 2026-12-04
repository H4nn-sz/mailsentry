package pe.mailsentry.mobile.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import pe.mailsentry.mobile.datos.remotos.Senal
import pe.mailsentry.mobile.ui.tema.AmarilloAviso
import pe.mailsentry.mobile.ui.tema.RojoPeligro
import pe.mailsentry.mobile.ui.tema.SuperficieOscura
import pe.mailsentry.mobile.ui.tema.SuperficieVariante
import pe.mailsentry.mobile.ui.tema.TextoPrincipal
import pe.mailsentry.mobile.ui.tema.TextoSecundario
import pe.mailsentry.mobile.ui.tema.VerdeSeguro

/** Color e icono de texto según el veredicto (correos, enlaces y archivos usan nombres distintos). */
fun colorVeredicto(veredicto: String): Color = when (veredicto) {
    "phishing", "peligroso", "amenaza" -> RojoPeligro
    "sospechoso" -> AmarilloAviso
    "legitimo", "limpio", "sin_amenazas" -> VerdeSeguro
    else -> TextoSecundario // sin reportes, no disponible, sin respuesta: no es una señal de seguridad
}

fun textoVeredicto(veredicto: String): String = when (veredicto) {
    "phishing" -> "Phishing"
    "peligroso" -> "Peligroso"
    "sospechoso" -> "Sospechoso"
    "amenaza" -> "Malware"
    "sin_amenazas" -> "Sin amenazas"
    "limpio" -> "Limpio"
    "desconocido" -> "Sin reportes"
    "no_disponible" -> "No disponible"
    "error" -> "No respondió"
    "legitimo" -> "Seguro"
    else -> veredicto.replace('_', ' ').replaceFirstChar { it.uppercase() }
}

@Composable
fun Tarjeta(modifier: Modifier = Modifier, contenido: @Composable ColumnScope.() -> Unit) {
    Card(
        modifier = modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = SuperficieOscura),
        shape = RoundedCornerShape(14.dp),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp), content = contenido)
    }
}

@Composable
fun Titulo(texto: String, subtitulo: String? = null) {
    Column {
        Text(texto, fontWeight = FontWeight.SemiBold, fontSize = 16.sp, color = TextoPrincipal)
        if (subtitulo != null) Text(subtitulo, fontSize = 13.sp, color = TextoSecundario, lineHeight = 18.sp)
    }
}

@Composable
fun Insignia(veredicto: String, texto: String = textoVeredicto(veredicto)) {
    val color = colorVeredicto(veredicto)
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier.clip(RoundedCornerShape(99.dp)).background(color.copy(alpha = 0.16f))
            .padding(horizontal = 10.dp, vertical = 3.dp),
    ) {
        Box(Modifier.size(8.dp).clip(CircleShape).background(color))
        Spacer(Modifier.width(6.dp))
        Text(texto, color = TextoPrincipal, fontSize = 12.5.sp, fontWeight = FontWeight.Medium)
    }
}

/** Resultado de una revisión: veredicto, resumen, qué hacer y las señales encontradas. */
@Composable
fun TarjetaResultado(veredicto: String, titulo: String, resumen: String, recomendacion: String,
                     senales: List<Senal>, pie: String? = null, extra: @Composable ColumnScope.() -> Unit = {}) {
    Column(
        Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(SuperficieVariante).padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Insignia(veredicto)
        Text(titulo, color = TextoPrincipal, fontWeight = FontWeight.SemiBold, fontSize = 15.sp)
        if (resumen.isNotBlank()) Text(resumen, color = TextoSecundario, fontSize = 13.sp, lineHeight = 18.sp)
        Text("Qué hacer: $recomendacion", color = TextoPrincipal, fontSize = 13.sp, lineHeight = 18.sp)
        extra()
        ListaSenales(senales)
        if (pie != null) Text(pie, color = TextoSecundario, fontSize = 11.5.sp)
    }
}

@Composable
fun ListaSenales(senales: List<Senal>) {
    if (senales.isEmpty()) return
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text("Por qué", color = TextoSecundario, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
        senales.take(8).forEach { s ->
            Row {
                Text(if (s.puntos > 0) "+${s.puntos}" else "${s.puntos}", color = colorVeredicto(
                    if (s.severidad == "critica") "phishing" else if (s.puntos >= 15) "sospechoso" else "legitimo"),
                    fontSize = 12.sp, fontWeight = FontWeight.Bold, modifier = Modifier.width(36.dp))
                Column {
                    Text(s.titulo, color = TextoPrincipal, fontSize = 13.sp, fontWeight = FontWeight.Medium)
                    if (s.detalle.isNotBlank()) Text(s.detalle, color = TextoSecundario, fontSize = 12.sp, lineHeight = 16.sp)
                }
            }
        }
    }
}
