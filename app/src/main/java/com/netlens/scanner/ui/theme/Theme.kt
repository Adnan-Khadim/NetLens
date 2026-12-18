package com.netlens.scanner.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp
import com.netlens.scanner.core.capture.model.Protocol
import com.netlens.scanner.core.model.ThemeMode

@Immutable
data class NetLensPalette(
    val background: Color,
    val surfaceCard: Color,
    val borderHairline: Color,
    val textPrimary: Color,
    val textSecondary: Color,
    val sageAccent: Color,
    val sageContainer: Color,
    val statusOnlineDot: Color,
    val ochreAccent: Color,
    val portChipBg: Color,
    val portChipText: Color,
    val riskChipBg: Color,
    val riskChipText: Color,
    val errorCritical: Color
)

val DarkNetLensPalette = NetLensPalette(
    background = Color(0xFF111215),
    surfaceCard = Color(0xFF181A1F),
    borderHairline = Color(0xFF272A30),
    textPrimary = Color(0xFFF4F4F5),
    textSecondary = Color(0xFF9CA3AF),
    sageAccent = Color(0xFF4D8B68),
    sageContainer = Color(0xFF243A2E),
    statusOnlineDot = Color(0xFF22C55E),
    ochreAccent = Color(0xFFD4A373),
    portChipBg = Color(0xFF23262D),
    portChipText = Color(0xFFD1D5DB),
    riskChipBg = Color(0xFF4A3319),
    riskChipText = Color(0xFFF59E0B),
    errorCritical = Color(0xFFEF4444)
)

val LightNetLensPalette = NetLensPalette(
    background = Color(0xFFF5F5F4),
    surfaceCard = Color(0xFFFFFFFF),
    borderHairline = Color(0xFFE5E7EB),
    textPrimary = Color(0xFF18181B),
    textSecondary = Color(0xFF71717A),
    sageAccent = Color(0xFF2F6B4B),
    sageContainer = Color(0xFFD8EAE0),
    statusOnlineDot = Color(0xFF22C55E),
    ochreAccent = Color(0xFFA86B32),
    portChipBg = Color(0xFFF1F2F4),
    portChipText = Color(0xFF3F3F46),
    riskChipBg = Color(0xFFFEF3C7),
    riskChipText = Color(0xFFB45309),
    errorCritical = Color(0xFFDC2626)
)

val LocalNetLensPalette = staticCompositionLocalOf { DarkNetLensPalette }

val MonoStyle = TextStyle(
    fontFamily = FontFamily.Monospace,
    fontFeatureSettings = "tnum"
)

private val NetLensTypography = Typography(
    titleLarge = TextStyle(fontSize = 22.sp, fontWeight = FontWeight.SemiBold),
    titleMedium = TextStyle(fontSize = 16.sp, fontWeight = FontWeight.SemiBold),
    bodyLarge = TextStyle(fontSize = 15.sp, fontWeight = FontWeight.Normal),
    bodyMedium = TextStyle(fontSize = 13.sp, fontWeight = FontWeight.Normal),
    labelMedium = TextStyle(fontSize = 12.sp, fontWeight = FontWeight.Medium),
    labelSmall = TextStyle(fontSize = 11.sp, fontWeight = FontWeight.Medium)
)

@Composable
fun NetLensTheme(
    themeMode: ThemeMode = ThemeMode.DARK,
    content: @Composable () -> Unit
) {
    val isDark = when (themeMode) {
        ThemeMode.DARK -> true
        ThemeMode.LIGHT -> false
        ThemeMode.SYSTEM -> isSystemInDarkTheme()
    }
    val palette = if (isDark) DarkNetLensPalette else LightNetLensPalette

    val m3Scheme = if (isDark) {
        darkColorScheme(
            primary = palette.sageAccent,
            onPrimary = Color.White,
            secondaryContainer = palette.sageContainer,
            onSecondaryContainer = palette.textPrimary,
            background = palette.background,
            onBackground = palette.textPrimary,
            surface = palette.surfaceCard,
            onSurface = palette.textPrimary,
            surfaceVariant = palette.surfaceCard,
            onSurfaceVariant = palette.textSecondary,
            outline = palette.borderHairline,
            error = palette.errorCritical
        )
    } else {
        lightColorScheme(
            primary = palette.sageAccent,
            onPrimary = Color.White,
            secondaryContainer = palette.sageContainer,
            onSecondaryContainer = palette.sageAccent,
            background = palette.background,
            onBackground = palette.textPrimary,
            surface = palette.surfaceCard,
            onSurface = palette.textPrimary,
            surfaceVariant = palette.surfaceCard,
            onSurfaceVariant = palette.textSecondary,
            outline = palette.borderHairline,
            error = palette.errorCritical
        )
    }

    CompositionLocalProvider(LocalNetLensPalette provides palette) {
        MaterialTheme(
            colorScheme = m3Scheme,
            typography = NetLensTypography,
            content = content
        )
    }
}

/**
 * Returns muted Flat Matte (background, text) colors for Wireshark protocol pills.
 */
fun protocolPillColors(
    protocol: Protocol,
    isDark: Boolean,
    isError: Boolean = false
): Pair<Color, Color> {
    if (isError) {
        return if (isDark) Color(0xFF3A1F24) to Color(0xFFFCA5A5)
        else Color(0xFFFDE8EA) to Color(0xFFB91C1C)
    }
    return when (protocol) {
        Protocol.TLS, Protocol.QUIC -> if (isDark) Color(0xFF2B243B) to Color(0xFFC4B5FD)
        else Color(0xFFEDE9FE) to Color(0xFF5B21B6)

        Protocol.DNS, Protocol.MDNS -> if (isDark) Color(0xFF1B3327) to Color(0xFF6EE7B7)
        else Color(0xFFD8EAE0) to Color(0xFF2F6B4B)

        Protocol.TCP -> if (isDark) Color(0xFF1E293B) to Color(0xFF93C5FD)
        else Color(0xFFE0ECFF) to Color(0xFF1E40AF)

        Protocol.UDP, Protocol.SSDP, Protocol.DHCP -> if (isDark) Color(0xFF1A3134) to Color(0xFF67E8F9)
        else Color(0xFFDDF4F6) to Color(0xFF0E7490)

        Protocol.HTTP -> if (isDark) Color(0xFF3A2A1A) to Color(0xFFFCD34D)
        else Color(0xFFF6E9D8) to Color(0xFFA86B32)

        Protocol.ICMP, Protocol.ICMPV6, Protocol.ARP -> if (isDark) Color(0xFF262930) to Color(0xFFD1D5DB)
        else Color(0xFFF1F2F4) to Color(0xFF3F3F46)

        Protocol.UNKNOWN -> if (isDark) Color(0xFF23262D) to Color(0xFF9CA3AF)
        else Color(0xFFF1F2F4) to Color(0xFF71717A)
    }
}
