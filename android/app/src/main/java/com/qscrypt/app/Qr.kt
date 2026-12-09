package com.qscrypt.app

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.EncodeHintType
import com.google.zxing.LuminanceSource
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.GlobalHistogramBinarizer
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.multi.qrcode.QRCodeMultiReader
import com.google.zxing.qrcode.QRCodeReader
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import kotlin.math.max

/**
 * QR codes for identity cards. Cards are base45 (the QR alphanumeric set), so
 * they encode compactly. Scanning uses a photo from the system camera app,
 * so QsCrypt needs no camera permission.
 */
object Qr {
    fun encode(text: String, target: Int = 900): Bitmap {
        // A linked identity's card (two devices) only fits at level L.
        val level = if (text.length > 3000) ErrorCorrectionLevel.L else ErrorCorrectionLevel.M
        val hints = mapOf(EncodeHintType.ERROR_CORRECTION to level, EncodeHintType.MARGIN to 2)
        val m = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 0, 0, hints)
        val scale = max(1, target / m.width)
        val w = m.width * scale
        val h = m.height * scale
        val px = IntArray(w * h)
        val dark = 0xFF0A2A20.toInt()
        val light = 0xFFFFFFFF.toInt()
        for (y in 0 until m.height) {
            for (x in 0 until m.width) {
                val c = if (m[x, y]) dark else light
                for (dy in 0 until scale) {
                    val row = (y * scale + dy) * w + x * scale
                    px.fill(c, row, row + scale)
                }
            }
        }
        return Bitmap.createBitmap(px, w, h, Bitmap.Config.ARGB_8888)
    }

    private fun scaled(b: Bitmap, maxSide: Int): Bitmap {
        val side = max(b.width, b.height)
        if (side <= maxSide) return b
        val f = maxSide.toFloat() / side
        return Bitmap.createScaledBitmap(b, (b.width * f).toInt().coerceAtLeast(1), (b.height * f).toInt().coerceAtLeast(1), true)
    }

    private fun tryDecode(source: LuminanceSource): String? {
        val hints = mapOf(DecodeHintType.TRY_HARDER to true, DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE))
        for (s in listOf(source, source.invert())) {
            for (bin in listOf(HybridBinarizer(s), GlobalHistogramBinarizer(s))) {
                try {
                    return QRCodeReader().decode(BinaryBitmap(bin), hints).text
                } catch (_: Exception) {
                }
            }
        }
        return null
    }

    fun decode(bitmap: Bitmap): String? {
        for (side in intArrayOf(1600, 2400, 1000, 3200)) {
            val b = scaled(bitmap, side)
            val px = IntArray(b.width * b.height)
            b.getPixels(px, 0, b.width, 0, 0, b.width, b.height)
            tryDecode(RGBLuminanceSource(b.width, b.height, px))?.let { return it }
            if (max(bitmap.width, bitmap.height) <= side) break
        }
        return null
    }

    /** Every QR code in a picture: a sheet of a message's codes, a screenshot of several. */
    fun decodeAll(bitmap: Bitmap): List<String> {
        val out = LinkedHashSet<String>()
        val hints = mapOf(DecodeHintType.TRY_HARDER to true, DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE))
        for (side in intArrayOf(4000, 2400, 1600)) {
            val b = scaled(bitmap, side)
            val px = IntArray(b.width * b.height)
            b.getPixels(px, 0, b.width, 0, 0, b.width, b.height)
            val src = RGBLuminanceSource(b.width, b.height, px)
            for (bin in listOf(HybridBinarizer(src), GlobalHistogramBinarizer(src))) {
                try {
                    QRCodeMultiReader().decodeMultiple(BinaryBitmap(bin), hints).forEach { r -> r.text?.let { out.add(it) } }
                } catch (_: Exception) {
                }
            }
            if (out.isNotEmpty() || max(bitmap.width, bitmap.height) <= side) break
        }
        if (out.isEmpty()) decode(bitmap)?.let { out.add(it) }
        return out.toList()
    }

    fun decodeAll(context: Context, uri: Uri): List<String> = runCatching {
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        context.contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, bounds) }
        var sample = 1
        while (max(bounds.outWidth, bounds.outHeight) / sample > 4000) sample *= 2
        val opts = BitmapFactory.Options().apply { inSampleSize = sample }
        val bmp = context.contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, opts) } ?: return emptyList()
        decodeAll(bmp)
    }.getOrDefault(emptyList())

    /** All the codes of a message on one picture, numbered: to print, or to
     *  send as one image (QsCrypt reads every code in it). */
    fun sheet(parts: List<String>, title: String, subtitle: String): Bitmap {
        val n = parts.size
        val target = when {
            n <= 12 -> 560
            n <= 30 -> 420
            else -> 300
        }
        val codes = parts.map { encode(it, target) }
        val side = codes.maxOf { it.width }
        val cols = when {
            n <= 3 -> n
            n <= 6 -> 3
            n <= 16 -> 4
            else -> 5
        }
        val rows = (n + cols - 1) / cols
        val gap = 36
        val label = 46
        val head = 110
        val w = cols * side + (cols + 1) * gap
        val h = head + rows * (side + label) + (rows + 1) * gap
        val out = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
        val c = android.graphics.Canvas(out)
        c.drawColor(android.graphics.Color.WHITE)
        val ink = android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG).apply {
            color = 0xFF0A2A20.toInt()
            textSize = 34f
            textAlign = android.graphics.Paint.Align.RIGHT
            isFakeBoldText = true
        }
        c.drawText(title, (w - gap).toFloat(), 58f, ink)
        ink.textSize = 22f
        ink.isFakeBoldText = false
        ink.color = 0xFF4A6458.toInt()
        c.drawText(subtitle, (w - gap).toFloat(), 94f, ink)
        val num = android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG).apply {
            color = 0xFF0A2A20.toInt()
            textSize = 26f
            textAlign = android.graphics.Paint.Align.CENTER
            typeface = android.graphics.Typeface.MONOSPACE
            isFakeBoldText = true
        }
        codes.forEachIndexed { i, q ->
            val col = i % cols
            val row = i / cols
            val x = w - gap - (col + 1) * side - col * gap
            val y = head + gap + row * (side + label + gap)
            c.drawBitmap(q, (x + (side - q.width) / 2).toFloat(), y.toFloat(), null)
            c.drawText("${i + 1} / $n", (x + side / 2).toFloat(), (y + side + 32).toFloat(), num)
            q.recycle()
        }
        return out
    }

    /** Reads a QR code from an image (a camera photo, a screenshot). */
    fun decode(context: Context, uri: Uri): String? = runCatching {
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        context.contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, bounds) }
        var sample = 1
        while (max(bounds.outWidth, bounds.outHeight) / sample > 3200) sample *= 2
        val opts = BitmapFactory.Options().apply { inSampleSize = sample }
        val bmp = context.contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, opts) } ?: return null
        decode(bmp)
    }.getOrNull()
}
