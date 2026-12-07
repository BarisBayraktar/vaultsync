package org.vaultsync.app.ui

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.platform.LocalContext

private const val DARK_SURFACE_DARKEN_FRACTION = 0.10f

private fun Color.darken(fraction: Float): Color = lerp(this, Color.Black, fraction)

private fun ColorScheme.darkenDarkSurfaces(fraction: Float = DARK_SURFACE_DARKEN_FRACTION): ColorScheme =
    copy(
        background = background.darken(fraction),
        surface = surface.darken(fraction),
        surfaceDim = surfaceDim.darken(fraction),
        surfaceBright = surfaceBright.darken(fraction),
        surfaceContainerLowest = surfaceContainerLowest.darken(fraction),
        surfaceContainerLow = surfaceContainerLow.darken(fraction),
        surfaceContainer = surfaceContainer.darken(fraction),
        surfaceContainerHigh = surfaceContainerHigh.darken(fraction),
        surfaceContainerHighest = surfaceContainerHighest.darken(fraction),
        surfaceVariant = surfaceVariant.darken(fraction)
    )

private val ObsidianDarkScheme = darkColorScheme(
    primary = Color(0xFFC4B5FD),
    onPrimary = Color(0xFF2E1065),
    primaryContainer = Color(0xFF4C1D95),
    onPrimaryContainer = Color(0xFFEDE9FE),
    secondary = Color(0xFF7DD3FC),
    onSecondary = Color(0xFF082F49),
    secondaryContainer = Color(0xFF0C4A6E),
    onSecondaryContainer = Color(0xFFE0F2FE),
    background = Color(0xFF0F111A),
    onBackground = Color(0xFFE2E8F0),
    surface = Color(0xFF151824),
    onSurface = Color(0xFFE2E8F0),
    surfaceVariant = Color(0xFF1E2233),
    onSurfaceVariant = Color(0xFFCBD5E1)
)

private val ObsidianLightScheme = lightColorScheme(
    primary = Color(0xFF6D28D9),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFEDE9FE),
    onPrimaryContainer = Color(0xFF2E1065),
    secondary = Color(0xFF0284C7),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFE0F2FE),
    onSecondaryContainer = Color(0xFF082F49),
    background = Color(0xFFF8FAFC),
    onBackground = Color(0xFF0F172A),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF0F172A),
    surfaceVariant = Color(0xFFF1F5F9),
    onSurfaceVariant = Color(0xFF334155)
)

@Composable
fun VaultSyncTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    dynamicColor: Boolean = true,
    content: @Composable () -> Unit
) {
    val context = LocalContext.current
    val baseScheme = when {
        dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
            if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        }
        darkTheme -> ObsidianDarkScheme
        else -> ObsidianLightScheme
    }
    val colorScheme = if (darkTheme) baseScheme.darkenDarkSurfaces() else baseScheme
    MaterialTheme(
        colorScheme = colorScheme,
        content = content
    )
}
