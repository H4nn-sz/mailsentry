package pe.mailsentry.mobile.ui.pantallas

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AttachFile
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import pe.mailsentry.mobile.datos.remotos.ResultadoArchivo
import pe.mailsentry.mobile.datos.remotos.ResultadoEnlace
import pe.mailsentry.mobile.dominio.modelo.EvaluacionLlamada
import pe.mailsentry.mobile.dominio.modelo.NivelRiesgo
import pe.mailsentry.mobile.ui.Insignia
import pe.mailsentry.mobile.ui.Tarjeta
import pe.mailsentry.mobile.ui.TarjetaResultado
import pe.mailsentry.mobile.ui.Titulo
import pe.mailsentry.mobile.ui.tema.AmarilloAviso
import pe.mailsentry.mobile.ui.tema.NaranjaAcento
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
) {
    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        Tarjeta {
            Titulo("¿Es seguro?", "Pegue un enlace, un mensaje de WhatsApp o SMS, o un número de teléfono.")
            OutlinedTextField(
                value = entrada, onValueChange = onEntrada, modifier = Modifier.fillMaxWidth(), minLines = 2, maxLines = 5,
                placeholder = { Text("https://viabcp-seguridad.xyz/login o +234 803 123 4567") },
                colors = OutlinedTextFieldDefaults.colors(focusedBorderColor = NaranjaAcento, cursorColor = NaranjaAcento),
            )
            Button(onClick = onRevisar, enabled = !revisando && entrada.isNotBlank(), modifier = Modifier.fillMaxWidth(),
                colors = ButtonDefaults.buttonColors(containerColor = NaranjaAcento)) {
                if (revisando) CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp) else Text("Revisar")
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = onEscanearQr, enabled = !revisando, modifier = Modifier.weight(1f)) {
                    Icon(Icons.Default.QrCodeScanner, null, Modifier.size(18.dp)); Spacer(Modifier.width(6.dp)); Text("Código QR")
                }
                OutlinedButton(onClick = onElegirArchivo, enabled = !revisando, modifier = Modifier.weight(1f)) {
                    Icon(Icons.Default.AttachFile, null, Modifier.size(18.dp)); Spacer(Modifier.width(6.dp)); Text("Archivo")
                }
            }
            Text("Los archivos nunca se abren ni se instalan: se revisan y se descartan.", color = TextoSecundario, fontSize = 12.sp)
        }

        if (aviso != null) Text(aviso, color = AmarilloAviso, fontSize = 13.sp)

        enlace?.let { r ->
            TarjetaResultado(r.veredicto, r.url, r.resumen, r.recomendacion, r.senales,
                pie = if (r.enServidor) "Análisis completo del servidor de su empresa" else "Revisión rápida en el celular")
        }
        archivo?.let { r ->
            TarjetaResultado(r.veredicto, r.nombre, r.resumen, r.recomendacion, r.senales,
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
            TarjetaResultado(veredicto, t.titular, t.subtitulo, t.recomendacion, emptyList(),
                pie = t.infoTelefono?.let { "${it.formatoInternacional} · ${it.tipoLinea}${if (it.operador.isNotBlank()) " · " + it.operador else ""}" }) {
                if (!t.titular.startsWith("🏢")) {
                    OutlinedButton(onClick = { onReportarNumero(t.infoTelefono?.numeroE164?.ifBlank { null } ?: t.numero) },
                        modifier = Modifier.fillMaxWidth()) {
                        Text(if (vinculado) "Reportar como estafa a mi empresa" else "Bloquear como estafa", color = NaranjaAcento)
                    }
                }
            }
        }
    }
}
