package pe.mailsentry.mobile.ui.pantallas

import android.text.format.DateUtils
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.BugReport
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import pe.mailsentry.mobile.datos.locales.MensajeRevisado
import pe.mailsentry.mobile.datos.remotos.ResultadoArchivo
import pe.mailsentry.mobile.datos.remotos.ResultadoEnlace
import pe.mailsentry.mobile.dominio.modelo.EvaluacionLlamada
import pe.mailsentry.mobile.dominio.modelo.NivelRiesgo
import pe.mailsentry.mobile.ui.Insignia
import pe.mailsentry.mobile.ui.Seccion
import pe.mailsentry.mobile.ui.Tarjeta
import pe.mailsentry.mobile.ui.TarjetaResultado
import pe.mailsentry.mobile.ui.Titulo
import pe.mailsentry.mobile.ui.colorVeredicto
import pe.mailsentry.mobile.ui.tema.AcentoFondo
import pe.mailsentry.mobile.ui.tema.AmarilloAviso
import pe.mailsentry.mobile.ui.tema.BordeOscuro
import pe.mailsentry.mobile.ui.tema.ColorArchivos
import pe.mailsentry.mobile.ui.tema.ColorQr
import pe.mailsentry.mobile.ui.tema.Acento
import pe.mailsentry.mobile.ui.tema.SuperficieVariante
import pe.mailsentry.mobile.ui.tema.TextoPrincipal
import pe.mailsentry.mobile.ui.tema.TextoSecundario

@Composable
fun PantallaRevisar(
    entrada: String,
    onEntrada: (String) -> Unit,
    revisando: Boolean,
    aviso: String?,
    enlace: ResultadoEnlace?,
    archivo: ResultadoArchivo?,
    telefono: EvaluacionLlamada?,
    onRevisar: () -> Unit,
    onEscanearQr: () -> Unit,
    onElegirArchivo: () -> Unit,
    vinculado: Boolean = false,
    onReportarNumero: (String) -> Unit = {},
    mensajes: List<MensajeRevisado> = emptyList(),
    onAbrirMensaje: (String) -> Unit = {},
    onBorrarMensajes: () -> Unit = {},
    ahora: Long = System.currentTimeMillis(),
) {
    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        Tarjeta {
            Titulo("¿Es una estafa?", "Pegue un enlace, un SMS o mensaje de WhatsApp completo, o un número de teléfono.")
            OutlinedTextField(
                value = entrada, onValueChange = onEntrada, modifier = Modifier.fillMaxWidth(), minLines = 3, maxLines = 6,
                placeholder = { Text("Ej.: «BCP: su cuenta fue bloqueada, ingrese a bcp-seguro.xyz» o +234 803 123 4567", color = TextoSecundario) },
                shape = RoundedCornerShape(14.dp),
                colors = OutlinedTextFieldDefaults.colors(focusedBorderColor = Acento, unfocusedBorderColor = BordeOscuro,
                    cursorColor = Acento, focusedContainerColor = SuperficieVariante, unfocusedContainerColor = SuperficieVariante),
            )
            Button(onClick = onRevisar, enabled = !revisando && entrada.isNotBlank(), modifier = Modifier.fillMaxWidth().height(50.dp),
                shape = RoundedCornerShape(14.dp), colors = ButtonDefaults.buttonColors(containerColor = AcentoFondo, contentColor = TextoPrincipal)) {
                if (revisando) CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp, color = TextoPrincipal)
                else {
                    Icon(Icons.Default.Search, null)
                    Spacer(Modifier.width(8.dp))
                    Text("Revisar", fontWeight = FontWeight.Bold, fontSize = 15.sp)
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                BotonFuente(Icons.Default.QrCodeScanner, ColorQr, "Escanear QR", !revisando, onEscanearQr, Modifier.weight(1f))
                BotonFuente(Icons.Default.BugReport, ColorArchivos, "Antivirus", !revisando, onElegirArchivo, Modifier.weight(1f))
            }
            Text("Los archivos nunca se abren ni se instalan: se revisan y se descartan.", color = TextoSecundario, fontSize = 12.sp)
        }

        if (aviso != null) Text(aviso, color = AmarilloAviso, fontSize = 13.sp, modifier = Modifier.padding(horizontal = 4.dp))

        enlace?.let { r ->
            val etiqueta = when (r.origen) {
                "mensaje" -> "Mensaje revisado" + (r.probabilidadIa?.let { " · IA: $it % de fraude" } ?: "")
                "qr" -> "Código QR revisado"
                else -> "Enlace revisado"
            }
            TarjetaResultado(r.veredicto, r.url, r.resumen, r.recomendacion, r.senales, puntaje = r.puntaje, etiqueta = etiqueta,
                pie = if (r.enServidor) "Análisis completo del servidor de su empresa" else "Revisado dentro del celular, sin enviar nada")
        }
        archivo?.let { r ->
            TarjetaResultado(r.veredicto, r.nombre, r.resumen, r.recomendacion, r.senales, etiqueta = "Antivirus",
                pie = "Huella SHA-256: ${r.sha256}") {
                Text("Qué es en realidad: ${r.tipoReal}", color = TextoSecundario, fontSize = 12.5.sp)
                r.motores.forEach { m ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(m.motor, color = TextoPrincipal, fontSize = 13.sp, fontWeight = FontWeight.Medium, modifier = Modifier.weight(1f))
                        Insignia(m.estado)
                    }
                    if (m.detalle.isNotBlank() && m.estado == "amenaza") {
                        Text(m.detalle, color = TextoSecundario, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                    }
                }
            }
        }
        telefono?.let { t ->
            val veredicto = when (t.nivelRiesgo) {
                NivelRiesgo.PELIGROSO -> "peligroso"
                NivelRiesgo.SOSPECHOSO -> "sospechoso"
                NivelRiesgo.INFORMATIVO -> "informativo"
                NivelRiesgo.SEGURO -> "legitimo"
            }
            TarjetaResultado(veredicto, t.titular, t.subtitulo, t.recomendacion, emptyList(), puntaje = t.puntaje, etiqueta = "Número de teléfono",
                pie = t.infoTelefono?.let { "${it.formatoInternacional} · ${it.tipoLinea}${if (it.operador.isNotBlank()) " · " + it.operador else ""}" }) {
                if (!t.titular.startsWith("🏢")) {
                    OutlinedButton(onClick = { onReportarNumero(t.infoTelefono?.numeroE164?.ifBlank { null } ?: t.numero) },
                        modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(12.dp)) {
                        Text(if (vinculado) "Reportar como estafa a mi empresa" else "Bloquear como estafa", color = Acento)
                    }
                }
            }
        }

        Seccion("Detectados al llegar")
        Tarjeta {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Titulo("SMS y WhatsApp peligrosos", "Mensajes con estafas que MailSentry encontró en los últimos 30 días.")
                }
                if (mensajes.isNotEmpty()) TextButton(onClick = onBorrarMensajes) { Text("Borrar", color = TextoSecundario) }
            }
            if (mensajes.isEmpty()) Text("Ninguno por ahora. Si llega un mensaje con una estafa, le avisaremos al instante.",
                color = TextoSecundario, fontSize = 13.sp, lineHeight = 18.sp)
            mensajes.forEachIndexed { i, m ->
                if (i > 0) HorizontalDivider(color = BordeOscuro.copy(alpha = 0.6f))
                FilaMensaje(m, ahora) { onAbrirMensaje(m.extracto) }
            }
        }
    }
}

@Composable
private fun BotonFuente(icono: ImageVector, color: Color, texto: String, activo: Boolean, onClick: () -> Unit, modifier: Modifier) {
    Row(
        modifier.clip(RoundedCornerShape(14.dp)).background(color.copy(alpha = 0.12f))
            .border(1.dp, color.copy(alpha = 0.3f), RoundedCornerShape(14.dp))
            .clickable(enabled = activo, onClick = onClick).padding(vertical = 13.dp),
        horizontalArrangement = Arrangement.Center, verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(icono, null, tint = color, modifier = Modifier.size(20.dp))
        Spacer(Modifier.width(8.dp))
        Text(texto, color = TextoPrincipal, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
    }
}

@Composable
private fun FilaMensaje(m: MensajeRevisado, ahora: Long, onClick: () -> Unit) {
    Column(Modifier.fillMaxWidth().clickable(onClick = onClick).padding(vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Insignia(m.veredicto)
            Spacer(Modifier.width(8.dp))
            Text("${m.aplicacion} · ${m.remitente}", color = TextoPrincipal, fontSize = 13.sp, fontWeight = FontWeight.Medium,
                maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
            Text(if (ahora - m.fecha < 60_000L) "Ahora" else DateUtils.getRelativeTimeSpanString(m.fecha, ahora, DateUtils.MINUTE_IN_MILLIS).toString(),
                color = TextoSecundario, fontSize = 11.5.sp)
        }
        Text(m.motivo, color = colorVeredicto(m.veredicto), fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold)
        Text("«${m.extracto}»", color = TextoSecundario, fontSize = 12.5.sp, lineHeight = 17.sp, maxLines = 2, overflow = TextOverflow.Ellipsis,
            modifier = Modifier.clip(RoundedCornerShape(10.dp)).background(SuperficieVariante).padding(horizontal = 10.dp, vertical = 6.dp))
    }
}
