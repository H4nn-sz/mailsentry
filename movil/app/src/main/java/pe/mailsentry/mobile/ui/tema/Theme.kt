package pe.mailsentry.mobile.ui.tema

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

private val EsquemaColoresOscuro = darkColorScheme(
    primary = Acento,
    onPrimary = TextoPrincipal,
    secondary = Acento,
    background = FondoOscuro,
    surface = SuperficieOscura,
    surfaceVariant = SuperficieVariante,
    surfaceContainer = SuperficieOscura,
    surfaceContainerHigh = SuperficieVariante,
    onBackground = TextoPrincipal,
    onSurface = TextoPrincipal,
    onSurfaceVariant = TextoSecundario,
    outline = BordeOscuro,
    outlineVariant = BordeOscuro,
    error = RojoPeligro,
)


private val Tipografia = Typography(
    headlineSmall = TextStyle(fontSize = 24.sp, fontWeight = FontWeight.Bold, lineHeight = 30.sp),
    titleLarge = TextStyle(fontSize = 20.sp, fontWeight = FontWeight.Bold, lineHeight = 26.sp),
    titleMedium = TextStyle(fontSize = 16.sp, fontWeight = FontWeight.SemiBold, lineHeight = 22.sp),
    bodyMedium = TextStyle(fontSize = 14.sp, lineHeight = 20.sp),
    labelLarge = TextStyle(fontSize = 14.sp, fontWeight = FontWeight.SemiBold),
)

@Composable
fun MailSentryTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = EsquemaColoresOscuro, typography = Tipografia, content = content)
}
