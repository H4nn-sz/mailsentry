package pe.mailsentry.mobile.ui.pantallas

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import pe.mailsentry.mobile.datos.locales.NumeroBloqueado
import pe.mailsentry.mobile.ui.Tarjeta
import pe.mailsentry.mobile.ui.Titulo
import pe.mailsentry.mobile.ui.tema.AmarilloAviso
import pe.mailsentry.mobile.ui.tema.NaranjaAcento
import pe.mailsentry.mobile.ui.tema.TextoPrincipal
import pe.mailsentry.mobile.ui.tema.TextoSecundario
import pe.mailsentry.mobile.ui.tema.VerdeSeguro

@Composable
fun PantallaLlamadas(
    tieneRol: Boolean,
    bloqueados: List<NumeroBloqueado>,
    onActivar: () -> Unit,
    onPermisos: () -> Unit,
    onBloquear: (String) -> Unit,
    onQuitar: (String) -> Unit,
) {
    var nuevo by remember { mutableStateOf("") }
    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        Tarjeta {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Titulo("Filtro de llamadas", if (tieneRol) "Activo: revisa cada llamada de un número desconocido."
                    else "Inactivo: Android pide su permiso para identificar llamadas.")
                }
                Icon(if (tieneRol) Icons.Default.Shield else Icons.Default.Warning, null,
                    tint = if (tieneRol) VerdeSeguro else AmarilloAviso, modifier = Modifier.size(30.dp))
            }
            if (!tieneRol) {
                Button(onClick = onActivar, modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.buttonColors(containerColor = NaranjaAcento)) { Text("Activar identificador de llamadas") }
            }
            Text("Silencia las llamadas de cobro internacional (Wangiri: +247, +881…) y avisa de dónde viene cada número. " +
                "Si el análisis tarda, la llamada entra igual: nunca pierde una llamada legítima.",
                color = TextoSecundario, fontSize = 12.5.sp, lineHeight = 17.sp)
        }
        Tarjeta {
            Titulo("Privacidad estricta", "Sus contactos solo se consultan dentro del teléfono para no molestarle con números conocidos. Nunca se suben ni se guardan.")
            OutlinedButton(onClick = onPermisos, modifier = Modifier.fillMaxWidth()) { Text("Permitir contactos y notificaciones") }
        }
        Tarjeta {
            Titulo("Números bloqueados", "Estas llamadas se rechazan automáticamente.")
            Row(verticalAlignment = Alignment.CenterVertically) {
                OutlinedTextField(nuevo, { nuevo = it }, Modifier.weight(1f), singleLine = true,
                    placeholder = { Text("+51 9…") })
                TextButton(onClick = { if (nuevo.isNotBlank()) { onBloquear(nuevo); nuevo = "" } }) {
                    Text("Añadir", color = NaranjaAcento, fontSize = 14.sp)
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
