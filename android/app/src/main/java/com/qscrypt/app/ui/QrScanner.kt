package com.qscrypt.app.ui

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.content.pm.PackageManager
import android.util.Size
import android.view.WindowManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.Camera
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.core.resolutionselector.ResolutionSelector
import androidx.camera.core.resolutionselector.ResolutionStrategy
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.DialogWindowProvider
import androidx.core.content.ContextCompat
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.GlobalHistogramBinarizer
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.qscrypt.app.AppState
import com.qscrypt.app.Diag
import com.qscrypt.app.R
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Reads a QR code live with the camera, inside the app: no photo is saved,
 * the app is never left (so nothing locks it or lets the system close it on
 * the way), and a dense code (an identity card holds ~1.9 KB) is tried again
 * on every frame until it reads. Needs the camera permission; without it,
 * [onSystemCamera] (when given) takes a photo with the phone's camera app,
 * as before.
 *
 * [accept] runs on a background thread for every code read; the first one
 * it accepts goes to [onResult], on the main thread.
 *
 * With [more] (a message over several codes, shown in turn on the other
 * device), every new code goes to it on the main thread instead: it returns
 * what to show while the scanner keeps looking, or null when the last code
 * is in, which then goes to [onResult].
 */
@Composable
fun QrScanner(
    title: String,
    hint: String,
    accept: (String) -> Boolean,
    onResult: (String) -> Unit,
    onDismiss: () -> Unit,
    onSystemCamera: (() -> Unit)? = null,
    more: ((String) -> ScanProgress?)? = null,
) {
    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        ScannerBody(title, hint, accept, onResult, onDismiss, onSystemCamera, more)
    }
}

/** Codes of a message read so far: a line of text and which of [count] are in. */
data class ScanProgress(val text: String, val count: Int, val have: Set<Int>)

@Composable
private fun ScannerBody(
    title: String,
    hint: String,
    accept: (String) -> Boolean,
    onResult: (String) -> Unit,
    onDismiss: () -> Unit,
    onSystemCamera: (() -> Unit)?,
    more: ((String) -> ScanProgress?)?,
) {
    val context = LocalContext.current
    val owner = androidx.compose.ui.platform.LocalLifecycleOwner.current
    val haptics = LocalHapticFeedback.current
    var granted by remember { mutableStateOf(ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) }
    var refused by remember { mutableStateOf(false) }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
        granted = it
        refused = !it
    }
    var camera by remember { mutableStateOf<Camera?>(null) }
    var failed by remember { mutableStateOf(false) }
    var torch by remember { mutableStateOf(false) }
    val preview = remember {
        PreviewView(context).apply {
            scaleType = PreviewView.ScaleType.FILL_CENTER
            // A TextureView: drawn inside this window, so the screenshot block covers it too.
            implementationMode = PreviewView.ImplementationMode.COMPATIBLE
        }
    }
    val currentAccept by rememberUpdatedState(accept)
    val currentResult by rememberUpdatedState(onResult)
    val currentMore by rememberUpdatedState(more)
    var progress by remember { mutableStateOf<ScanProgress?>(null) }

    LaunchedEffect(Unit) {
        if (!granted) {
            AppState.pickerOpen = true
            ask.launch(Manifest.permission.CAMERA)
        }
    }
    DisposableEffect(granted) {
        if (!granted) return@DisposableEffect onDispose {}
        val done = AtomicBoolean(false)
        // Codes already handed over: one shown in turn comes round again.
        val seen = java.util.Collections.newSetFromMap(java.util.concurrent.ConcurrentHashMap<String, Boolean>())
        val worker = Executors.newSingleThreadExecutor()
        val main = ContextCompat.getMainExecutor(context)
        val reader = FrameReader()
        val analysis = ImageAnalysis.Builder()
            .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
            // Dense codes need pixels: about 1080 lines across the frame.
            .setResolutionSelector(
                ResolutionSelector.Builder()
                    .setResolutionStrategy(ResolutionStrategy(Size(1920, 1080), ResolutionStrategy.FALLBACK_RULE_CLOSEST_HIGHER_THEN_LOWER))
                    .build(),
            )
            .build()
        analysis.setAnalyzer(worker) { image ->
            try {
                if (!done.get()) {
                    val text = reader.read(image)
                    if (text != null && currentAccept(text)) {
                        if (currentMore == null) {
                            if (done.compareAndSet(false, true)) {
                                main.execute {
                                    haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                                    currentResult(text)
                                }
                            }
                        } else if (seen.add(text)) {
                            main.execute {
                                val collect = currentMore
                                if (!done.get()) {
                                    val p = collect?.invoke(text)
                                    if (p == null) {
                                        if (done.compareAndSet(false, true)) {
                                            haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                                            currentResult(text)
                                        }
                                    } else {
                                        haptics.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                        progress = p
                                    }
                                }
                            }
                        }
                    }
                }
            } catch (_: Exception) {
                // A frame that cannot be read is skipped; the next one is tried.
            } finally {
                image.close()
            }
        }
        val p = Preview.Builder().build().also { it.setSurfaceProvider(preview.surfaceProvider) }
        val future = ProcessCameraProvider.getInstance(context)
        future.addListener({
            runCatching {
                val provider = future.get()
                provider.unbindAll()
                // The back camera; a tablet or a laptop-like device may only have the front one.
                val back = runCatching { provider.hasCamera(CameraSelector.DEFAULT_BACK_CAMERA) }.getOrDefault(false)
                val selector = if (back) CameraSelector.DEFAULT_BACK_CAMERA else CameraSelector.DEFAULT_FRONT_CAMERA
                camera = provider.bindToLifecycle(owner, selector, p, analysis)
            }.onFailure {
                Diag.error("qr camera", it)
                failed = true
            }
        }, main)
        onDispose {
            done.set(true)
            runCatching { future.get().unbind(p, analysis) }
            analysis.clearAnalyzer()
            worker.shutdown()
            camera = null
        }
    }
    LaunchedEffect(torch, camera) {
        camera?.let { c -> runCatching { c.cameraControl.enableTorch(torch) } }
    }

    Box(Modifier.fillMaxSize().background(Color.Black)) {
        if (granted && !failed) {
            AndroidView(factory = { preview }, modifier = Modifier.fillMaxSize())
            // Where to hold the code: the middle square, which is the part read.
            Canvas(Modifier.fillMaxSize()) {
                val side = size.minDimension * 0.74f
                val left = (size.width - side) / 2
                val top = (size.height - side) / 2
                val arm = side * 0.14f
                val stroke = 4.dp.toPx()
                for ((x, y, dx, dy) in listOf(
                    floatArrayOf(left, top, 1f, 1f),
                    floatArrayOf(left + side, top, -1f, 1f),
                    floatArrayOf(left, top + side, 1f, -1f),
                    floatArrayOf(left + side, top + side, -1f, -1f),
                )) {
                    drawLine(Qs.brass, Offset(x, y), Offset(x + dx * arm, y), stroke, StrokeCap.Round)
                    drawLine(Qs.brass, Offset(x, y), Offset(x, y + dy * arm), stroke, StrokeCap.Round)
                }
            }
            val p = progress
            Column(
                Modifier
                    .align(Alignment.BottomCenter)
                    .fillMaxWidth()
                    .padding(horizontal = 28.dp, vertical = 36.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(Color(0x99000000))
                    .padding(12.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Text(p?.text ?: hint, style = T.small.copy(color = Color.White), textAlign = TextAlign.Center)
                if (p != null && p.count > 1) {
                    Spacer(Modifier.height(8.dp))
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(3.dp)) {
                        for (k in 1..p.count) {
                            Box(Modifier.weight(1f).height(5.dp).clip(RoundedCornerShape(3.dp)).background(if (k in p.have) Qs.mint else Color(0x33FFFFFF)))
                        }
                    }
                }
            }
        } else {
            Column(Modifier.align(Alignment.Center).padding(32.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                QsIcon(R.drawable.ic_camera, Qs.brass, 40.dp)
                Gap(12.dp)
                Text(
                    when {
                        failed -> "تعذّر تشغيل الكاميرا هنا."
                        refused -> "لم يُسمح بالكاميرا. يمكنك التصوير بتطبيق الكاميرا بدلاً من ذلك."
                        else -> "قراءة الرمز داخل QsCrypt تحتاج إذن الكاميرا، ولا تُحفظ أي صورة."
                    },
                    style = T.body.copy(color = Qs.ivory),
                    textAlign = TextAlign.Center,
                )
                Gap(16.dp)
                if (!granted) {
                    PrimaryButton("اسمح بالكاميرا", icon = R.drawable.ic_camera) {
                        AppState.pickerOpen = true
                        ask.launch(Manifest.permission.CAMERA)
                    }
                }
                if (onSystemCamera != null) {
                    Gap(10.dp)
                    SecondaryButton("صوّر بتطبيق الكاميرا", icon = R.drawable.ic_image) { onSystemCamera() }
                }
            }
        }
        // Top: close, what is being read, the light.
        Row(Modifier.fillMaxWidth().padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
            IconBtn(R.drawable.ic_close, "إغلاق", tint = Color.White) { onDismiss() }
            Spacer(Modifier.width(8.dp))
            Text(title, style = T.item.copy(color = Color.White), modifier = Modifier.weight(1f))
            if (camera?.cameraInfo?.hasFlashUnit() == true) {
                IconBtn(R.drawable.ic_flash, if (torch) "إطفاء الضوء" else "تشغيل الضوء", tint = if (torch) Qs.brass else Color.White) { torch = !torch }
            }
        }
    }
}

/**
 * Reads QR codes from camera frames: the luminance plane of the middle square
 * (where the frame on screen asks for the code), alternating a quick pass
 * with a thorough one and two ways of telling dark from light.
 */
private class FrameReader {
    private val reader = QRCodeReader()
    private val quick = mapOf(DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE))
    private val thorough = mapOf(DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE), DecodeHintType.TRY_HARDER to true)
    private var buffer = ByteArray(0)
    private var count = 0

    fun read(image: ImageProxy): String? {
        val plane = image.planes[0]
        val stride = plane.rowStride
        val w = image.width
        val h = image.height
        if (buffer.size < stride * h) buffer = ByteArray(stride * h)
        val src = plane.buffer
        src.rewind()
        src.get(buffer, 0, minOf(src.remaining(), stride * h))
        val side = minOf(w, h)
        val source = PlanarYUVLuminanceSource(buffer, stride, h, (w - side) / 2, (h - side) / 2, side, side, false)
        count++
        val binarizer = if (count % 4 == 3) GlobalHistogramBinarizer(source) else HybridBinarizer(source)
        return try {
            reader.decode(BinaryBitmap(binarizer), if (count % 2 == 0) thorough else quick).text
        } catch (_: Exception) {
            null
        } finally {
            reader.reset()
        }
    }
}

/** Full brightness while shown, so a QR code on this screen reads easily from another phone. */
@Composable
fun KeepScreenBright() {
    val view = LocalView.current
    val context = LocalContext.current
    DisposableEffect(view) {
        val window = (view as? DialogWindowProvider)?.window
            ?: (view.parent as? DialogWindowProvider)?.window
            ?: context.findActivity()?.window
        val before = window?.attributes?.screenBrightness ?: WindowManager.LayoutParams.BRIGHTNESS_OVERRIDE_NONE
        window?.let { w -> w.attributes = w.attributes.apply { screenBrightness = WindowManager.LayoutParams.BRIGHTNESS_OVERRIDE_FULL } }
        onDispose {
            window?.let { w -> w.attributes = w.attributes.apply { screenBrightness = before } }
        }
    }
}

private fun Context.findActivity(): Activity? {
    var c: Context? = this
    while (c is ContextWrapper) {
        if (c is Activity) return c
        c = c.baseContext
    }
    return null
}
