package com.qscrypt.app.ui

import android.content.Context
import android.os.Build
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipRect
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.drawscope.translate
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.dp
import com.qscrypt.app.R
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlin.math.cos
import kotlin.math.sin

/** A short tick of the phone's vibrator: light at each stop of the dial, strong at the last. */
private fun tick(context: Context, strong: Boolean) {
    runCatching {
        val v: Vibrator? = if (Build.VERSION.SDK_INT >= 31) {
            (context.getSystemService(Context.VIBRATOR_MANAGER_SERVICE) as? VibratorManager)?.defaultVibrator
        } else {
            @Suppress("DEPRECATION")
            context.getSystemService(Context.VIBRATOR_SERVICE) as? Vibrator
        }
        if (v == null || !v.hasVibrator()) return
        if (Build.VERSION.SDK_INT >= 26) {
            v.vibrate(VibrationEffect.createOneShot(if (strong) 45L else 18L, if (strong) 255 else 90))
        } else {
            @Suppress("DEPRECATION")
            v.vibrate(if (strong) 45L else 18L)
        }
    }
}

/** A gear outline around (0, 0). */
private fun gear(teeth: Int, r: Float, tip: Float): Path = Path().apply {
    val step = (2 * Math.PI / teeth).toFloat()
    for (i in 0 until teeth) {
        val a = i * step
        listOf(0f to r, 0.18f to tip, 0.5f to tip, 0.68f to r).forEachIndexed { j, (f, rad) ->
            val t = a + f * step
            val x = cos(t) * rad
            val y = sin(t) * rad
            if (i == 0 && j == 0) moveTo(x, y) else lineTo(x, y)
        }
    }
    close()
}

/**
 * After the right code: the emblem turns like a safe's dial (right, left,
 * right) with gears turning around it, a tick of the vibrator at each stop
 * (stronger at the last), then it opens onto the app. About 1.4 s; off in
 * Settings.
 */
@Composable
fun UnlockAnimation(onDone: () -> Unit) {
    val context = LocalContext.current
    val dial = remember { Animatable(0f) }
    val part = remember { Animatable(0f) }
    val veil = remember { Animatable(1f) }
    val easing = CubicBezierEasing(0.55f, 0f, 0.25f, 1f)
    LaunchedEffect(Unit) {
        dial.animateTo(80f, tween(300, easing = easing)); tick(context, false)
        dial.animateTo(-40f, tween(350, easing = easing)); tick(context, false)
        dial.animateTo(30f, tween(300, easing = easing)); tick(context, true)
        delay(50)
        coroutineScope {
            val a = async { part.animateTo(1f, tween(380)) }
            val b = async { delay(60); veil.animateTo(0f, tween(360)) }
            a.await(); b.await()
        }
        onDone()
    }
    val brass = Color(0xFFC9A45A)
    val gears = remember { listOf(gear(14, 40f, 48f), gear(10, 24f, 31f), gear(8, 16f, 22f)) }
    Box(
        Modifier.fillMaxSize().graphicsLayer(alpha = veil.value)
            .background(Brush.radialGradient(listOf(Color(0xFF10241D), Color(0xFF061410)))),
        contentAlignment = Alignment.Center,
    ) {
        Canvas(Modifier.size(260.dp).graphicsLayer(alpha = 1f - part.value)) {
            val k = size.minDimension / 260f
            val c = Offset(size.width / 2, size.height / 2)
            listOf(Triple(Offset(-74f, -52f), -0.75f, 0), Triple(Offset(82f, -30f), 1.6f, 1), Triple(Offset(40f, 78f), -2.2f, 2)).forEach { (o, ratio, i) ->
                val at = c + o * k
                rotate(dial.value * ratio, at) {
                    translate(at.x, at.y) {
                        scale(k, k, Offset.Zero) {
                            drawPath(gears[i], brass.copy(alpha = 0.12f))
                            drawPath(gears[i], brass.copy(alpha = 0.55f), style = Stroke(width = 1.2f))
                        }
                    }
                }
            }
            drawCircle(brass.copy(alpha = 0.35f), radius = 66f * k, center = c, style = Stroke(width = 1.2f * k))
        }
        // The emblem: its two halves turn together, then part.
        Box(Modifier.size(104.dp).graphicsLayer(rotationZ = dial.value)) {
            listOf(-1f, 1f).forEach { side ->
                Image(
                    painterResource(R.drawable.qs_emblem),
                    contentDescription = null,
                    modifier = Modifier.fillMaxSize()
                        .graphicsLayer(translationX = side * 46f * part.value * 3f, rotationZ = side * 8f * part.value, alpha = 1f - part.value)
                        .drawWithContent {
                            val half = size.width / 2
                            clipRect(left = if (side < 0) 0f else half, right = if (side < 0) half else size.width) { this@drawWithContent.drawContent() }
                        },
                )
            }
        }
    }
}
