package pe.mailsentry.mobile.ui.pantallas

import android.text.format.DateUtils
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Flag
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import pe.mailsentry.mobile.datos.locales.LlamadaRegistrada
import pe.mailsentry.mobile.datos.locales.NumeroBloqueado
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import pe.mailsentry.mobile.ui.IconoColor
import pe.mailsentry.mobile.ui.tema.AcentoFondo
import pe.mailsentry.mobile.ui.tema.ColorLlamadas
import pe.mailsentry.mobile.ui.tema.SuperficieOscura
import pe.mailsentry.mobile.ui.Insignia
import pe.mailsentry.mobile.ui.Tarjeta
import pe.mailsentry.mobile.ui.Titulo
import pe.mailsentry.mobile.ui.tema.AmarilloAviso
import pe.mailsentry.mobile.ui.tema.BordeOscuro
import pe.mailsentry.mobile.ui.tema.Acento
import pe.mailsentry.mobile.ui.tema.TextoPrincipal
import pe.mailsentry.mobile.ui.tema.TextoSecundario
import pe.mailsentry.mobile.ui.tema.VerdeSeguro

@Composable
fun PantallaLlamadas(
    tieneRol: Boolean,
    identificarTodas: Boolean,
    rechazarWangiri: Boolean,
    historial: List<LlamadaRegistrada>,
    bloqueados: List<NumeroBloqueado>,
    vinculado: Boolean,
    empresa: String?,
    totalDirectorio: Int,
    onActivar: () -> Unit,
    onPermisos: () -> Unit,
    onIdentificarTodas: (Boolean) -> Unit,
    onRechazarWangiri: (Boolean) -> Unit,
    onReportar: (String) -> Unit,
    onBloquear: (String) -> Unit,
    onQuitar: (String) -> Unit,
    onBorrarHistorial: () -> Unit,
    ahora: Long = System.currentTimeMillis(),
    ventanaEnLlamadas: Boolean = true,
    puedeVentana: Boolean = true,
    onVentana: (Boolean) -> Unit = {},
) {
    var nuevo by remember { mutableStateOf("") }
    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        val color = if (tieneRol) ColorLlamadas else AmarilloAviso
        Column(
            Modifier.fillMaxWidth().clip(RoundedCornerShape(24.dp))
                .background(Brush.linearGradient(listOf(color.copy(alpha = 0.35f), SuperficieOscura)))
                .border(1.dp, color.copy(alpha = 0.35f), RoundedCornerShape(24.dp)).padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                IconoColor(if (tieneRol) Icons.Default.Shield else Icons.Default.Warning, color, 52.dp)
                Spacer(Modifier.width(14.dp))
                Column(Modifier.weight(1f)) {
                    Text(if (tieneRol) "Identificador activo" else "Identificador apagado", color = TextoPrincipal,
                        fontSize = 20.sp, fontWeight = FontWeight.Bold)
                    Text(if (tieneRol) "Cada número desconocido muestra país, línea, operador y riesgo mientras suena."
                        else "Active MailSentry como app de identificador de llamadas y spam.",
                        color = TextoSecundario, fontSize = 13.5.sp, lineHeight = 19.sp)
                }
            }
            if (!tieneRol) {
                Button(onClick = onActivar, modifier = Modifier.fillMaxWidth().height(48.dp), shape = RoundedCornerShape(14.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = AcentoFondo, contentColor = TextoPrincipal)) {
                    Text("Activar identificador de llamadas", fontWeight = FontWeight.Bold)
                }
            }
        }

        Tarjeta {
            Titulo("Ajustes")
            Ajuste("Ficha sobre la llamada", if (puedeVentana) "Como Truecaller: aparece encima de la pantalla de llamada."
                else "Falta el permiso «Mostrar sobre otras apps».", ventanaEnLlamadas && puedeVentana) {
                if (puedeVentana) onVentana(it) else onPermisos()
            }
            Ajuste("Identificar todas las llamadas desconocidas", "Si lo apaga, solo avisa de las sospechosas.",
                identificarTodas, onIdentificarTodas)
            Ajuste("Rechazar llamadas Wangiri", "Por defecto solo se silencian (+247, +881 y otros prefijos de cobro).",
                rechazarWangiri, onRechazarWangiri)
            OutlinedButton(onClick = onPermisos, modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(12.dp)) {
                Text("Revisar permisos", color = Acento)
            }
            Text("Sus contactos se consultan solo dentro del teléfono para no avisarle de números conocidos. Nunca se suben. " +
                "Si la revisión tarda, la llamada entra igual.", color = TextoSecundario, fontSize = 12.sp, lineHeight = 16.sp)
        }

        if (vinculado) {
            Tarjeta {
                Titulo("Directorio de ${empresa ?: "su empresa"}",
                    if (totalDirectorio == 0) "Su empresa aún no registró números. Los administradores los agregan en el panel → Celulares."
                    else "$totalDirectorio número${if (totalDirectorio == 1) "" else "s"}: los confiables aparecen con su nombre y las estafas reportadas se silencian.")
                Text("Si recibe una llamada de estafa, repórtela desde el historial: llegará a todos los celulares de la empresa.",
                    color = TextoSecundario, fontSize = 12.5.sp, lineHeight = 17.sp)
            }
        }

        Tarjeta {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) { Titulo("Últimas llamadas", "Números desconocidos de los últimos 30 días.") }
                if (historial.isNotEmpty()) TextButton(onClick = onBorrarHistorial) { Text("Borrar", color = TextoSecundario) }
            }
            if (historial.isEmpty()) Text("Todavía no hay llamadas identificadas.", color = TextoSecundario, fontSize = 13.sp)
            historial.forEachIndexed { i, l ->
                if (i > 0) HorizontalDivider(color = BordeOscuro)
                FilaLlamada(l, ahora, vinculado, onReportar)
            }
        }

        Tarjeta {
            Titulo("Números bloqueados", "Estas llamadas se rechazan automáticamente.")
            Row(verticalAlignment = Alignment.CenterVertically) {
                OutlinedTextField(nuevo, { nuevo = it }, Modifier.weight(1f), singleLine = true,
                    placeholder = { Text("+51 9…") })
                TextButton(onClick = { if (nuevo.isNotBlank()) { onBloquear(nuevo); nuevo = "" } }) {
                    Text("Añadir", color = Acento, fontSize = 14.sp)
                }
            }
            if (bloqueados.isEmpty()) Text("Ninguno todavía.", color = TextoSecundario, fontSize = 13.sp)
            bloqueados.forEach { b ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(b.numeroNormalizado, color = TextoPrincipal, fontSize = 14.sp)
                        Text(b.motivo, color = TextoSecundario, fontSize = 12.sp)
                    }
                    IconButton(onClick = { onQuitar(b.numeroNormalizado) }) { Icon(Icons.Default.Delete, "Quitar", tint = TextoSecundario) }
                }
            }
        }
    }
}

@Composable
private fun Ajuste(titulo: String, detalle: String, valor: Boolean, onCambio: (Boolean) -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f).padding(end = 12.dp)) {
            Text(titulo, color = TextoPrincipal, fontSize = 14.sp, fontWeight = FontWeight.Medium)
            Text(detalle, color = TextoSecundario, fontSize = 12.sp, lineHeight = 16.sp)
        }
        Switch(valor, onCambio, colors = SwitchDefaults.colors(checkedTrackColor = Acento))
    }
}

@Composable
private fun FilaLlamada(
    l: LlamadaRegistrada, ahora: Long, vinculado: Boolean, onReportar: (String) -> Unit,
) {
    val veredicto = when (l.nivel) {
        "PELIGROSO" -> "peligroso"
        "SOSPECHOSO" -> "sospechoso"
        "INFORMATIVO" -> "informativo"
        else -> "legitimo"
    }
    Row(Modifier.fillMaxWidth().padding(vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(l.bandera.ifBlank { "🌐" }, fontSize = 26.sp)
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            // La bandera ya va a la izquierda: no se repite en el título
            val titulo = if (l.bandera.isBlank()) l.titular
                else l.titular.replace(l.bandera, "").replace(Regex("\\s{2,}"), " ").trim()
            Text(titulo, color = TextoPrincipal, fontSize = 14.sp, fontWeight = FontWeight.Medium,
                maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(listOf(l.numeroE164, l.tipoLinea, l.operador).filter { it.isNotBlank() }.joinToString(" · "),
                color = TextoSecundario, fontSize = 12.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Row(verticalAlignment = Alignment.CenterVertically) {
                Insignia(veredicto, when (l.accion) {
                    "rechazada" -> "Rechazada"
                    "silenciada" -> "Silenciada"
                    else -> if (veredicto == "legitimo") "Sin riesgo" else "Atención"
                })
                Spacer(Modifier.width(8.dp))
                Text(if (ahora - l.fecha < 60_000L) "Ahora"
                    else DateUtils.getRelativeTimeSpanString(l.fecha, ahora, DateUtils.MINUTE_IN_MILLIS).toString(),
                    color = TextoSecundario, fontSize = 11.5.sp)
            }
        }
        if (l.titular.startsWith("🏢")) return@Row
        // Reportar = bloquear en este celular y, si está vinculado, avisar a toda la empresa
        IconButton(onClick = { onReportar(l.numeroE164) }) {
            Icon(Icons.Default.Flag, if (vinculado) "Reportar estafa a mi empresa" else "Bloquear como estafa", tint = Acento)
        }
    }
}
