package pe.mailsentry.mobile.ui.pantallas

import pe.mailsentry.mobile.R
import androidx.compose.ui.res.vectorResource
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.AutoAwesome
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.IconButtonDefaults
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import pe.mailsentry.mobile.ui.IconoColor
import pe.mailsentry.mobile.ui.MensajeChat
import pe.mailsentry.mobile.ui.tema.AcentoFondo
import pe.mailsentry.mobile.ui.tema.FondoOscuro
import pe.mailsentry.mobile.ui.tema.BordeOscuro
import pe.mailsentry.mobile.ui.tema.ColorIa
import pe.mailsentry.mobile.ui.tema.Acento
import pe.mailsentry.mobile.ui.tema.SuperficieOscura
import pe.mailsentry.mobile.ui.tema.SuperficieVariante
import pe.mailsentry.mobile.ui.tema.TextoPrincipal
import pe.mailsentry.mobile.ui.tema.TextoSecundario

private val SUGERENCIAS_PERSONALES = listOf(
    "¿Qué hago si compartí un código?",
    "Me yapearon «por error», ¿qué hago?",
    "¿Qué es una llamada Wangiri?",
    "¿Cómo reconozco un QR falso?",
)
private val SUGERENCIAS_EMPRESA = listOf(
    "¿Qué ataques recibimos este mes?",
    "¿Cómo reconozco un correo falso del banco?",
)

@Composable
fun PantallaAsistente(chat: List<MensajeChat>, preguntando: Boolean, vinculado: Boolean, onPreguntar: (String) -> Unit) {
    var texto by remember { mutableStateOf("") }
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        if (chat.isEmpty()) {
            Column(
                Modifier.fillMaxWidth().clip(RoundedCornerShape(24.dp))
                    .background(Brush.linearGradient(listOf(ColorIa.copy(alpha = 0.30f), SuperficieOscura)))
                    .border(1.dp, ColorIa.copy(alpha = 0.3f), RoundedCornerShape(24.dp)).padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                IconoColor(ImageVector.vectorResource(R.drawable.ic_ojo), ColorIa, 52.dp)
                Text("Asistente antiestafas", color = TextoPrincipal, fontSize = 22.sp, fontWeight = FontWeight.Bold)
                Text(if (vinculado) "Pegue un mensaje para revisarlo con la IA del celular, o pregunte: le responde la IA privada del servidor de su empresa (nada va a ChatGPT)."
                    else "Pegue un SMS, WhatsApp o enlace y la IA del celular le dice si es una estafa. También le explica qué hacer si ya cayó. Funciona sin internet.",
                    color = TextoSecundario, fontSize = 13.5.sp, lineHeight = 19.sp)
            }
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                (SUGERENCIAS_PERSONALES + if (vinculado) SUGERENCIAS_EMPRESA else emptyList()).forEach { s ->
                    Text(s, color = TextoPrincipal, fontSize = 14.sp,
                        modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(SuperficieOscura)
                            .border(1.dp, BordeOscuro, RoundedCornerShape(14.dp)).clickable { onPreguntar(s) }
                            .padding(horizontal = 16.dp, vertical = 13.dp))
                }
            }
        }
        chat.forEach { m ->
            Row(Modifier.fillMaxWidth(), horizontalArrangement = if (m.deUsuario) Arrangement.End else Arrangement.Start,
                verticalAlignment = Alignment.Top) {
                if (!m.deUsuario) {
                    Icon(ImageVector.vectorResource(R.drawable.ic_ojo), null, tint = ColorIa,
                        modifier = Modifier.size(30.dp).clip(CircleShape).background(ColorIa.copy(alpha = 0.15f)).padding(4.dp))
                    Spacer(Modifier.width(8.dp))
                }
                Column(
                    Modifier.widthIn(max = 300.dp).clip(RoundedCornerShape(
                        topStart = 18.dp, topEnd = 18.dp, bottomStart = if (m.deUsuario) 18.dp else 4.dp, bottomEnd = if (m.deUsuario) 4.dp else 18.dp))
                        .background(if (m.deUsuario) AcentoFondo else SuperficieOscura).padding(horizontal = 14.dp, vertical = 10.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(m.texto, color = TextoPrincipal, fontSize = 14.5.sp, lineHeight = 21.sp)
                    if (m.nota.isNotBlank()) Text(m.nota, color = if (m.deUsuario) TextoPrincipal.copy(alpha = 0.7f) else TextoSecundario, fontSize = 11.sp)
                }
            }
        }
        if (preguntando) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 2.dp, color = ColorIa)
                Text("  Pensando…", color = TextoSecundario, fontSize = 13.sp)
            }
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(texto, { texto = it }, Modifier.weight(1f), placeholder = { Text("Pregunte o pegue un mensaje", color = TextoSecundario) },
                maxLines = 5, shape = RoundedCornerShape(18.dp),
                colors = OutlinedTextFieldDefaults.colors(focusedBorderColor = ColorIa, unfocusedBorderColor = BordeOscuro, cursorColor = ColorIa,
                    focusedContainerColor = SuperficieVariante, unfocusedContainerColor = SuperficieVariante))
            Spacer(Modifier.width(8.dp))
            IconButton(onClick = { onPreguntar(texto); texto = "" }, enabled = texto.isNotBlank() && !preguntando,
                colors = IconButtonDefaults.iconButtonColors(containerColor = AcentoFondo, contentColor = TextoPrincipal,
                    disabledContainerColor = SuperficieVariante), modifier = Modifier.size(52.dp)) {
                Icon(Icons.AutoMirrored.Filled.Send, "Enviar")
            }
        }
    }
}
