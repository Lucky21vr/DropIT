package com.dropit.app.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val DropItBlue = Color(0xFF2563EB)
private val DropItBlueLight = Color(0xFF60A5FA)

private val DarkColors = darkColorScheme(
    primary = DropItBlueLight,
    onPrimary = Color.Black,
    secondary = DropItBlue,
    background = Color(0xFF09090B),
    surface = Color(0xFF141418),
    surfaceVariant = Color(0xFF1A1A20),
    onBackground = Color(0xFFF4F4F5),
    onSurface = Color(0xFFF4F4F5),
    outline = Color(0xFF24242B),
)

private val LightColors = lightColorScheme(
    primary = DropItBlue,
    onPrimary = Color.White,
    secondary = Color(0xFF1D4ED8),
    background = Color(0xFFF8FAFC),
    surface = Color.White,
)

@Composable
fun DropItTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    MaterialTheme(
        colorScheme = if (darkTheme) DarkColors else LightColors,
        content = content,
    )
}
