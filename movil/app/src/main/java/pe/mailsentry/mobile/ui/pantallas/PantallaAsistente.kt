package pe.mailsentry.mobile.ui.pantallas

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material3.AssistChip
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import pe.mailsentry.mobile.ui.MensajeChat
import pe.mailsentry.mobile.ui.Tarjeta
import pe.mailsentry.mobile.ui.Titulo
import pe.mailsentry.mobile.ui.tema.NaranjaAcento
import pe.mailsentry.mobile.ui.tema.SuperficieOscura
import pe.mailsentry.mobile.ui.tema.TextoPrincipal
import pe.mailsentry.mobile.ui.tema.TextoSecundario

private val SUGERENCIAS = listOf(
    "¿Qué hago si ya hice clic en un enlace falso?",
    "¿Cómo reconozco un correo falso del banco?",
    "¿Qué ataques recibimos este mes?",
)

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun PantallaAsistente(chat: List<MensajeChat>, preguntando: Boolean, vinculado: Boolean, onPreguntar: (String) -> Unit) {
    var texto by remember { mutableStateOf("") }
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        if (chat.isEmpty()) {
            Tarjeta {
                Titulo("Asistente de seguridad", if (vinculado)
                    "Responde con lo que MailSentry sabe de los correos de su empresa. La IA corre en el servidor de su empresa: nada va a ChatGPT."
                else "El asistente usa la IA privada del servidor de su empresa. Si su empresa usa MailSentry, vincule el celular desde Inicio. " +
                    "Mientras tanto, la pestaña Revisar le dice si un enlace, mensaje o archivo es peligroso.")
                if (vinculado) FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    SUGERENCIAS.forEach { s -> AssistChip(onClick = { onPreguntar(s) }, label = { Text(s, fontSize = 12.sp) }) }
                }
            }
        }
        chat.forEach { m ->
            Row(Modifier.fillMaxWidth(), horizontalArrangement = if (m.deUsuario) Arrangement.End else Arrangement.Start) {
                Column(
                    Modifier.widthIn(max = 320.dp).clip(RoundedCornerShape(14.dp))
                        .background(if (m.deUsuario) NaranjaAcento.copy(alpha = 0.22f) else SuperficieOscura).padding(12.dp),
                ) {
                    Text(m.texto, color = TextoPrincipal, fontSize = 14.sp, lineHeight = 20.sp)
                    if (m.nota.isNotBlank()) Text(m.nota, color = TextoSecundario, fontSize = 11.sp)
                }
            }
        }
        if (preguntando) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 2.dp)
                Text("  Pensando (hasta 15 segundos)…", color = TextoSecundario, fontSize = 13.sp)
            }
        }
        if (vinculado) Row(verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(texto, { texto = it }, Modifier.weight(1f), placeholder = { Text("Escriba su pregunta") }, maxLines = 4)
            IconButton(onClick = { onPreguntar(texto); texto = "" }, enabled = texto.isNotBlank() && !preguntando) {
                Icon(Icons.AutoMirrored.Filled.Send, "Enviar", tint = NaranjaAcento)
            }
        }
    }
}
