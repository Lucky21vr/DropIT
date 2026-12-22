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
    onPrimary = Color(0xFF0A192F),
    secondary = DropItBlue,
    background = Color(0xFF0F172A),
    surface = Color(0xFF1E293B),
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
