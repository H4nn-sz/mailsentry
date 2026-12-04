package pe.mailsentry.mobile.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Error
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import pe.mailsentry.mobile.datos.remotos.Senal
import pe.mailsentry.mobile.ui.tema.AmarilloAviso
import pe.mailsentry.mobile.ui.tema.AzulInformativo
import pe.mailsentry.mobile.ui.tema.BordeOscuro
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
    "informativo" -> AzulInformativo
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
    "informativo" -> "Del extranjero"
    else -> veredicto.replace('_', ' ').replaceFirstChar { it.uppercase() }
}

private fun iconoVeredicto(veredicto: String): ImageVector = when (colorVeredicto(veredicto)) {
    RojoPeligro -> Icons.Default.Error
    AmarilloAviso -> Icons.Default.Warning
    VerdeSeguro -> Icons.Default.CheckCircle
    else -> Icons.Default.Info
}

@Composable
fun Tarjeta(modifier: Modifier = Modifier, contenido: @Composable ColumnScope.() -> Unit) {
    Column(
        modifier.fillMaxWidth().clip(RoundedCornerShape(20.dp)).background(SuperficieOscura)
            .border(1.5.dp, BordeOscuro, RoundedCornerShape(20.dp)).padding(18.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp), content = contenido,
    )
}

@Composable
fun Titulo(texto: String, subtitulo: String? = null) {
    Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
        Text(texto, fontWeight = FontWeight.ExtraBold, fontSize = 18.sp, color = TextoPrincipal)
        if (subtitulo != null) Text(subtitulo, fontSize = 14.sp, color = TextoSecundario, lineHeight = 20.sp, fontWeight = FontWeight.Medium)
    }
}

/** Encabezado de sección: «REVISAR AHORA». */
@Composable
fun Seccion(texto: String, modifier: Modifier = Modifier) {
    Text(texto.uppercase(), color = TextoSecundario, fontSize = 13.sp, fontWeight = FontWeight.ExtraBold, letterSpacing = 1.4.sp,
        modifier = modifier.padding(start = 4.dp, top = 8.dp))
}

/** Icono dentro de un cuadrado redondeado del color de su función. */
@Composable
fun IconoColor(icono: ImageVector, color: Color, tamano: Dp = 44.dp) {
    Box(Modifier.size(tamano).clip(RoundedCornerShape(tamano * 0.3f)).background(color.copy(alpha = 0.16f)), contentAlignment = Alignment.Center) {
        Icon(icono, null, tint = color, modifier = Modifier.size(tamano * 0.52f))
    }
}

/** Fila tocable con icono de color, título, detalle y algo a la derecha. */
@Composable
fun FilaAccion(icono: ImageVector, color: Color, titulo: String, detalle: String?, onClick: (() -> Unit)? = null,
               derecha: @Composable () -> Unit = {}) {
    Row(
        Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).then(if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier)
            .padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        IconoColor(icono, color, 48.dp)
        Spacer(Modifier.width(14.dp))
        Column(Modifier.weight(1f)) {
            Text(titulo, color = TextoPrincipal, fontSize = 16.sp, fontWeight = FontWeight.Bold)
            if (detalle != null) Text(detalle, color = TextoSecundario, fontSize = 13.5.sp, lineHeight = 18.sp, fontWeight = FontWeight.Medium)
        }
        Spacer(Modifier.width(8.dp))
        derecha()
    }
}

@Composable
fun Insignia(veredicto: String, texto: String = textoVeredicto(veredicto)) {
    val color = colorVeredicto(veredicto)
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier.clip(RoundedCornerShape(99.dp)).background(color.copy(alpha = 0.16f))
            .padding(horizontal = 10.dp, vertical = 4.dp),
    ) {
        Box(Modifier.size(7.dp).clip(CircleShape).background(color))
        Spacer(Modifier.width(6.dp))
        Text(texto, color = TextoPrincipal, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
    }
}

/** Anillo de progreso: cuántas protecciones están activas. */
@Composable
fun Anillo(fraccion: Float, color: Color, tamano: Dp, grosor: Dp = 8.dp, contenido: @Composable () -> Unit) {
    Box(Modifier.size(tamano), contentAlignment = Alignment.Center) {
        Canvas(Modifier.size(tamano)) {
            val g = grosor.toPx()
            val lado = size.minDimension - g
            val esquina = Offset(g / 2, g / 2)
            drawArc(Color.White.copy(alpha = 0.12f), 0f, 360f, false, esquina, Size(lado, lado), style = Stroke(g))
            drawArc(color, -90f, 360f * fraccion.coerceIn(0f, 1f), false, esquina, Size(lado, lado), style = Stroke(g, cap = StrokeCap.Round))
        }
        contenido()
    }
}

/** Medidor horizontal del puntaje de riesgo (0-100). */
@Composable
fun Medidor(puntaje: Int, color: Color) {
    Box(Modifier.fillMaxWidth().height(6.dp).clip(RoundedCornerShape(99.dp)).background(Color.White.copy(alpha = 0.08f))) {
        Box(Modifier.fillMaxWidth(puntaje.coerceIn(3, 100) / 100f).height(6.dp).clip(RoundedCornerShape(99.dp))
            .background(Brush.horizontalGradient(listOf(color.copy(alpha = 0.6f), color))))
    }
}

/** Resultado de una revisión: veredicto, resumen, qué hacer y las señales encontradas. */
@Composable
fun TarjetaResultado(veredicto: String, titulo: String, resumen: String, recomendacion: String,
                     senales: List<Senal>, pie: String? = null, puntaje: Int? = null, etiqueta: String? = null,
                     extra: @Composable ColumnScope.() -> Unit = {}) {
    val color = colorVeredicto(veredicto)
    Column(
        Modifier.fillMaxWidth().clip(RoundedCornerShape(20.dp)).background(SuperficieOscura)
            .border(1.dp, color.copy(alpha = 0.45f), RoundedCornerShape(20.dp)),
    ) {
        // Cabecera de color con el veredicto
        Row(
            Modifier.fillMaxWidth().background(Brush.verticalGradient(listOf(color.copy(alpha = 0.22f), color.copy(alpha = 0.06f))))
                .padding(18.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(iconoVeredicto(veredicto), null, tint = color, modifier = Modifier.size(40.dp))
            Spacer(Modifier.width(14.dp))
            Column(Modifier.weight(1f)) {
                Text(textoVeredicto(veredicto), color = color, fontSize = 22.sp, fontWeight = FontWeight.Bold)
                if (etiqueta != null) Text(etiqueta, color = TextoSecundario, fontSize = 12.5.sp)
            }
            if (puntaje != null) Column(horizontalAlignment = Alignment.End) {
                Text("$puntaje", color = TextoPrincipal, fontSize = 22.sp, fontWeight = FontWeight.Bold)
                Text("riesgo /100", color = TextoSecundario, fontSize = 11.sp)
            }
        }
        Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            if (puntaje != null) Medidor(puntaje, color)
            Text(titulo, color = TextoPrincipal, fontWeight = FontWeight.SemiBold, fontSize = 15.sp, maxLines = 3, overflow = TextOverflow.Ellipsis)
            if (resumen.isNotBlank()) Text(resumen, color = TextoSecundario, fontSize = 13.5.sp, lineHeight = 19.sp)
            Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(SuperficieVariante).padding(12.dp)) {
                Text("Qué hacer", color = color, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                Text(recomendacion, color = TextoPrincipal, fontSize = 13.5.sp, lineHeight = 19.sp)
            }
            extra()
            ListaSenales(senales)
            if (pie != null) Text(pie, color = TextoSecundario, fontSize = 11.5.sp)
        }
    }
}

@Composable
fun ListaSenales(senales: List<Senal>) {
    if (senales.isEmpty()) return
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("Por qué", color = TextoSecundario, fontSize = 12.sp, fontWeight = FontWeight.Bold)
        senales.take(8).forEach { s ->
            val color = colorVeredicto(if (s.severidad == "critica") "phishing" else if (s.puntos >= 15) "sospechoso" else "legitimo")
            Row(verticalAlignment = Alignment.Top) {
                Box(Modifier.padding(top = 6.dp).size(8.dp).clip(CircleShape).background(color))
                Spacer(Modifier.width(10.dp))
                Column {
                    Text(s.titulo, color = TextoPrincipal, fontSize = 13.5.sp, fontWeight = FontWeight.Medium)
                    if (s.detalle.isNotBlank()) Text(s.detalle, color = TextoSecundario, fontSize = 12.5.sp, lineHeight = 17.sp)
                }
            }
        }
    }
}
