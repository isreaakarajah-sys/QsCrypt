package com.qscrypt.app.ui

import android.graphics.BitmapFactory
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.gestures.calculateZoom
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.BaselineShift
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.qscrypt.app.AppState
import com.qscrypt.app.Call
import com.qscrypt.app.R
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

// The simple document viewer: Word, Excel, PowerPoint and CSV drawn here
// from the engine's reading (doc.view), in memory, straight from the vault.
// Nothing in a document runs. "Open in another app" hands the same file to
// MobiOffice, Office… through QsCrypt's provider, without copying it.

/** What the viewer reads; old .doc/.xls/.ppt go to another app. */
private val DOC_VIEW = setOf("docx", "docm", "dotx", "dotm", "xlsx", "xlsm", "xltx", "xltm", "pptx", "pptm", "ppsx", "ppsm", "potx", "csv", "tsv")

fun isDocViewable(name: String) = name.substringAfterLast('.', "").lowercase() in DOC_VIEW

private fun docError(code: String) = when (code) {
    "too_large" -> "الملف أكبر من أن يعرضه العارض البسيط."
    "old_format" -> "هذه صيغة Office القديمة (.doc أو .xls أو .ppt) أو مستند محمي بكلمة مرور، والعارض البسيط يقرأ الصيغ الحديثة فقط."
    "unsupported" -> "لا يقرأ العارض البسيط هذا النوع من الملفات."
    "unreadable" -> "تعذّرت قراءة الملف من الخزنة."
    else -> "تعذّرت قراءة المستند، وقد يكون تالفاً."
}

private val Paper = Color(0xFFFBFAF6)
private val Ink = Color(0xFF1E211F)
private val Rule = Color(0xFFD7D2C4)
private val HeadInk = Color(0xFF0E3B2C)
private val Faint = Color(0xFF8E8A7D)
private val Shade = Color(0xFFEDE9DF)

// ------------------------------------------------------------------ the model

private sealed interface DBlock
private class DRun(val t: String, val f: Int, val color: Int?, val z: Int)
private class DPara(val runs: List<DRun>, val h: Int, val a: String, val d: String, val li: String, val lv: Int) : DBlock
private class DCell(val span: Int, val blocks: List<DBlock>)
private class DTable(val rows: List<List<DCell>>, val rtl: Boolean) : DBlock
private class DPic(val i: Int, val w: Int, val h: Int) : DBlock
private class DNoPic(val why: String) : DBlock
private object DPage : DBlock
private class DSlide(val n: Int, val blocks: List<DBlock>)
private class DSheet(val name: String, val rtl: Boolean, val rows: List<List<String>>, val cols: Int, val more: Boolean)

/** The engine's reply: `QSDV`, the JSON's length, the JSON, then the pictures. */
private class DocModel(val kind: String, val format: String, val blocks: List<DBlock>, val slides: List<DSlide>, val sheets: List<DSheet>, val more: Boolean, private val data: ByteArray, private val tail: Int, private val pics: JSONArray?) {
    fun picture(i: Int, maxSide: Int): ImageBitmap? = runCatching {
        val p = pics?.optJSONObject(i) ?: return null
        val off = tail + p.optInt("o", -1)
        val n = p.optInt("n", 0)
        if (off < tail || n <= 0 || off + n > data.size) return null
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(data, off, n, bounds)
        var sample = 1
        while (maxOf(bounds.outWidth, bounds.outHeight) / sample > maxSide) sample *= 2
        BitmapFactory.decodeByteArray(data, off, n, BitmapFactory.Options().apply { inSampleSize = sample })?.asImageBitmap()
    }.getOrNull()

    companion object {
        /** The model, or the engine's refusal code. */
        fun of(b: ByteArray?): Pair<DocModel?, String> {
            if (b == null || b.size < 8 || b[0] != 'Q'.code.toByte() || b[1] != 'S'.code.toByte()) return null to "unreadable"
            val n = (b[4].toInt() and 0xFF) or ((b[5].toInt() and 0xFF) shl 8) or ((b[6].toInt() and 0xFF) shl 16) or ((b[7].toInt() and 0xFF) shl 24)
            if (n <= 0 || 8L + n > b.size) return null to "damaged"
            val j = runCatching { JSONObject(String(b, 8, n, Charsets.UTF_8)) }.getOrNull() ?: return null to "damaged"
            if (!j.optBoolean("ok")) return null to j.optString("code", "damaged")
            val kind = j.optString("kind")
            val format = j.optString("format")
            val blocks = blocksOf(j.optJSONArray("blocks"))
            val slides = mutableListOf<DSlide>()
            if (format == "pptx") {
                val arr = j.optJSONArray("blocks") ?: JSONArray()
                var cur: Pair<Int, MutableList<DBlock>>? = null
                for (i in 0 until arr.length()) {
                    val o = arr.optJSONObject(i) ?: continue
                    if (o.has("sl")) {
                        cur?.let { slides.add(DSlide(it.first, it.second)) }
                        cur = Pair(o.optInt("sl"), mutableListOf<DBlock>())
                    } else {
                        blockOf(o)?.let { cur?.second?.add(it) }
                    }
                }
                cur?.let { slides.add(DSlide(it.first, it.second)) }
            }
            val sheets = mutableListOf<DSheet>()
            val sa = j.optJSONArray("sheets")
            if (sa != null) for (i in 0 until sa.length()) {
                val s = sa.optJSONObject(i) ?: continue
                val ra = s.optJSONArray("r") ?: JSONArray()
                var cols = 1
                val rows = List(ra.length()) { r ->
                    val row = ra.optJSONArray(r) ?: JSONArray()
                    cols = maxOf(cols, row.length())
                    List(row.length()) { c -> row.optString(c) }
                }
                sheets.add(DSheet(s.optString("n"), s.optString("d") == "r", rows, cols, s.optBoolean("more")))
            }
            return DocModel(kind, format, blocks, slides, sheets, j.optBoolean("more"), b, 8 + n, j.optJSONArray("pics")) to ""
        }

        private fun blocksOf(a: JSONArray?): List<DBlock> {
            if (a == null) return emptyList()
            return (0 until a.length()).mapNotNull { i -> a.optJSONObject(i)?.let { blockOf(it) } }
        }

        private fun blockOf(o: JSONObject): DBlock? = when {
            o.has("p") -> {
                val ra = o.optJSONArray("p") ?: JSONArray()
                val runs = (0 until ra.length()).mapNotNull { i ->
                    val r = ra.optJSONArray(i) ?: return@mapNotNull null
                    val c = r.optString(2, "").takeIf { it.startsWith("#") && it.length == 7 }?.substring(1)?.toIntOrNull(16)
                    DRun(r.optString(0), r.optInt(1), c, r.optInt(3, 0))
                }
                DPara(runs, o.optInt("h"), o.optString("a"), o.optString("d"), o.optString("li"), o.optInt("lv"))
            }
            o.has("t") -> {
                val rows = o.optJSONArray("t") ?: JSONArray()
                DTable(List(rows.length()) { r ->
                    val row = rows.optJSONArray(r) ?: JSONArray()
                    List(row.length()) { c ->
                        val cell = row.optJSONObject(c) ?: JSONObject()
                        DCell(cell.optInt("s", 1).coerceIn(1, 64), blocksOf(cell.optJSONArray("b")))
                    }
                }, o.optString("d") == "r")
            }
            o.has("i") -> DPic(o.optInt("i"), o.optInt("w"), o.optInt("h"))
            o.has("x") -> DNoPic(o.optString("x"))
            o.has("pg") -> DPage
            else -> null
        }
    }
}

private fun rtlText(s: String): Boolean {
    for (c in s) {
        val u = c.code
        if (u in 0x0590..0x08FF || u in 0xFB1D..0xFDFF || u in 0xFE70..0xFEFF) return true
        if (Character.isLetter(c)) return false
    }
    return false
}

private val NUMERIC = Regex("^([-+]?[\\d٠-٩][\\d٠-٩,]*(\\.\\d+)?%?|[-+]?\\d(\\.\\d+)?E[-+]\\d+|\\d{4}-\\d\\d-\\d\\d( \\d\\d:\\d\\d)?|\\d\\d:\\d\\d(:\\d\\d)?)$")

private fun colName(i: Int): String {
    val sb = StringBuilder()
    var n = i + 1
    while (n > 0) {
        sb.insert(0, ('A' + (n - 1) % 26))
        n = (n - 1) / 26
    }
    return sb.toString()
}

/** Two fingers change the size; one finger is left to scrolling. */
private fun Modifier.pinch(onZoom: (Float) -> Unit) = pointerInput(Unit) {
    awaitEachGesture {
        awaitFirstDown(requireUnconsumed = false)
        do {
            val event = awaitPointerEvent(PointerEventPass.Initial)
            if (event.changes.count { it.pressed } >= 2) {
                val z = event.calculateZoom()
                if (z != 1f) {
                    onZoom(z)
                    event.changes.forEach { it.consume() }
                }
            }
        } while (event.changes.any { it.pressed })
    }
}

// ------------------------------------------------------------------ the screen

@Composable
fun DocScreen(handle: Long, path: String, name: String, size: Long) {
    val context = LocalContext.current
    val session = AppState.sessions.firstOrNull { it.handle == handle }
    val viewOnly = session?.info?.extra?.optJSONObject("policy")?.optBoolean("viewOnly") == true
    var model by remember { mutableStateOf<DocModel?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var scale by remember { mutableFloatStateOf(1f) }

    LaunchedEffect(path) {
        withContext(Dispatchers.IO) {
            val bytes = Call("doc.view").put("src", JSONObject().put("handle", handle).put("path", path)).put("name", name).bytes()
            val (m, code) = DocModel.of(bytes)
            if (m != null) model = m else error = docError(code)
        }
    }
    val external: (() -> Unit)? = if (!viewOnly && session != null) ({ openWithApp(context, session, path, name) }) else null

    Column(Modifier.fillMaxSize()) {
        Box(Modifier.padding(start = 20.dp, end = 12.dp, top = 12.dp, bottom = 8.dp)) {
            TopBar(name, onBack = { AppState.pop() }) {
                if (external != null) Pill("تطبيق آخر", Qs.brass, icon = R.drawable.ic_share, onClick = external)
            }
        }
        Box(Modifier.weight(1f).fillMaxWidth().background(Color(0xFF061A14)).pinch { z -> scale = (scale * z).coerceIn(0.7f, 2.4f) }, contentAlignment = Alignment.Center) {
            val m = model
            when {
                error != null -> Column(Modifier.padding(28.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                    Tile(R.drawable.ic_doc, Qs.brass, size = 60.dp, radius = 20.dp, iconSize = 28.dp)
                    Gap(14.dp)
                    Text("لا يعرضه العارض البسيط", style = T.title)
                    Gap(6.dp)
                    Text(error!!, style = T.body.copy(color = Qs.muted), textAlign = TextAlign.Center)
                    if (external != null) {
                        Gap(18.dp)
                        PrimaryButton("فتح بتطبيق آخر (دون نسخ)", icon = R.drawable.ic_share, onClick = external)
                        Gap(8.dp)
                        Text("مثل MobiOffice: يقرؤه من الخزنة مباشرة، وما تحفظه فيه يعود إليها.", style = T.small, textAlign = TextAlign.Center)
                    }
                }
                m == null -> Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    CircularProgressIndicator(color = Qs.brass, strokeWidth = 2.dp, modifier = Modifier.size(32.dp))
                    Gap(12.dp)
                    Text("جارٍ قراءة المستند…", style = T.small)
                }
                m.kind == "sheet" -> SheetView(m, scale, secure = viewOnly)
                else -> DocView(m, scale, secure = viewOnly)
            }
        }
    }
}

// ------------------------------------------------------------------ documents and slides

@Composable
private fun DocView(m: DocModel, scale: Float, secure: Boolean) {
    BoxWithConstraints(Modifier.fillMaxSize()) {
        // A Word page is about 624 px wide at 96 dpi: pictures keep their share of it.
        val page = maxWidth - 24.dp
        val px = (page - 36.dp) / 624f
        val content: @Composable () -> Unit = {
            LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(horizontal = 12.dp, vertical = 14.dp)) {
                if (m.more) item("more") { MoreNote("المستند طويل: يعرض العارض البسيط جزأه الأول فقط. افتحه بتطبيق آخر لرؤيته كاملاً.") }
                if (m.format == "pptx") {
                    items(m.slides, key = { "s" + it.n }) { s ->
                        Column(Modifier.fillMaxWidth().padding(bottom = 14.dp).clip(RoundedCornerShape(12.dp)).background(Paper).padding(horizontal = 18.dp, vertical = 14.dp)) {
                            Text("الشريحة ${s.n}", style = T.mono.copy(color = Faint))
                            Gap(10.dp)
                            s.blocks.forEach { BlockView(it, m, scale, px, page - 36.dp, 0) }
                            if (s.blocks.isEmpty()) Gap(40.dp)
                        }
                    }
                } else {
                    item("top") { Spacer(Modifier.fillMaxWidth().height(22.dp).clip(RoundedCornerShape(topStart = 6.dp, topEnd = 6.dp)).background(Paper)) }
                    items(m.blocks.size) { i ->
                        Box(Modifier.fillMaxWidth().background(Paper).padding(horizontal = 18.dp)) {
                            BlockView(m.blocks[i], m, scale, px, page - 36.dp, 0)
                        }
                    }
                    item("bottom") { Spacer(Modifier.fillMaxWidth().height(28.dp).clip(RoundedCornerShape(bottomStart = 6.dp, bottomEnd = 6.dp)).background(Paper)) }
                }
            }
        }
        if (secure) content() else SelectionContainer { content() }
    }
}

@Composable
private fun MoreNote(text: String) {
    Text(
        text,
        style = T.small.copy(color = Color(0xFFE9CD82)),
        modifier = Modifier.fillMaxWidth().padding(bottom = 12.dp).clip(RoundedCornerShape(10.dp)).background(Color(0x24C9A24A)).padding(12.dp),
    )
}

@Composable
private fun BlockView(b: DBlock, m: DocModel, scale: Float, px: Dp, width: Dp, depth: Int) {
    when (b) {
        is DPara -> ParaView(b, scale)
        is DTable -> TableView(b, m, scale, px, width, depth)
        is DPic -> {
            val bmp by produceState<ImageBitmap?>(null, b.i) { value = withContext(Dispatchers.IO) { m.picture(b.i, 1600) } }
            val w = if (b.w > 0) minOf(width, px * b.w.toFloat()) else width
            val ratio = when {
                b.w > 0 && b.h > 0 -> b.w.toFloat() / b.h
                bmp != null -> bmp!!.width.toFloat() / bmp!!.height.coerceAtLeast(1)
                else -> 1.6f
            }
            Box(Modifier.fillMaxWidth().padding(vertical = 8.dp), contentAlignment = Alignment.Center) {
                Box(Modifier.width(w).aspectRatio(ratio.coerceIn(0.1f, 10f)).background(if (bmp == null) Shade else Color.Transparent)) {
                    bmp?.let { Image(it, null, contentScale = ContentScale.Fit, modifier = Modifier.fillMaxSize()) }
                }
            }
        }
        is DNoPic -> Box(Modifier.fillMaxWidth().padding(vertical = 8.dp), contentAlignment = Alignment.Center) {
            Row(Modifier.border(1.dp, Rule, RoundedCornerShape(10.dp)).padding(horizontal = 14.dp, vertical = 10.dp), verticalAlignment = Alignment.CenterVertically) {
                QsIcon(R.drawable.ic_image, Faint, 16.dp)
                Spacer(Modifier.width(8.dp))
                Text(
                    when (b.why) {
                        "emf" -> "صورة بصيغة EMF/WMF لا يعرضها العارض البسيط"
                        "chart" -> "مخطط بياني: يظهر عند فتح الملف بتطبيقه"
                        "big" -> "صورة كبيرة لم تُعرض هنا"
                        else -> "صورة لا تُعرض هنا"
                    },
                    style = T.small.copy(color = Faint),
                )
            }
        }
        DPage -> Box(Modifier.fillMaxWidth().padding(vertical = 14.dp).height(1.dp).background(Rule))
    }
}

@Composable
private fun ParaView(p: DPara, scale: Float) {
    val text = remember(p) {
        buildAnnotatedString {
            if (p.li.isNotEmpty()) withStyle(SpanStyle(color = Color(0xFF6B5A2A), fontWeight = FontWeight.SemiBold)) { append(p.li + "  ") }
            for (r in p.runs) {
                val f = r.f
                val deco = listOfNotNull(if (f and 4 != 0 || f and 16 != 0) TextDecoration.Underline else null, if (f and 8 != 0) TextDecoration.LineThrough else null)
                withStyle(
                    SpanStyle(
                        fontWeight = if (f and 1 != 0) FontWeight.Bold else null,
                        fontStyle = if (f and 2 != 0) FontStyle.Italic else null,
                        textDecoration = if (deco.isEmpty()) null else TextDecoration.combine(deco),
                        color = r.color?.let { Color(0xFF000000.toInt() or it) } ?: if (f and 16 != 0) Color(0xFF1F5BB5) else Color.Unspecified,
                        fontSize = when {
                            f and 32 != 0 || f and 64 != 0 -> (0.72f * 15f * scale).sp
                            r.z != 0 && p.h == 0 -> (15f * scale * r.z / 100f).sp
                            else -> androidx.compose.ui.unit.TextUnit.Unspecified
                        },
                        baselineShift = when {
                            f and 32 != 0 -> BaselineShift.Superscript
                            f and 64 != 0 -> BaselineShift.Subscript
                            else -> null
                        },
                    ),
                ) { append(r.t) }
            }
        }
    }
    val rtl = when (p.d) {
        "r" -> true
        "l" -> false
        else -> rtlText(text.text)
    }
    val (size, family, color, top) = when (p.h) {
        0 -> Quad(15f, HacenPrint, Ink, 0)
        1 -> Quad(23f, HacenXL, HeadInk, 10)
        2 -> Quad(19.5f, HacenXL, HeadInk, 10)
        3 -> Quad(17f, HacenXL, HeadInk, 8)
        else -> Quad(15.5f, HacenXL, HeadInk, 6)
    }
    val style = TextStyle(
        fontFamily = family,
        fontSize = (size * scale).sp,
        lineHeight = (size * scale * 1.65f).sp,
        color = color,
        fontWeight = if (p.h > 0) FontWeight.Bold else null,
        textDirection = if (rtl) TextDirection.Rtl else TextDirection.Ltr,
        textAlign = when (p.a) {
            "c" -> TextAlign.Center
            "e" -> TextAlign.End
            "j" -> TextAlign.Justify
            else -> TextAlign.Start
        },
    )
    CompositionLocalProvider(LocalLayoutDirection provides if (rtl) LayoutDirection.Rtl else LayoutDirection.Ltr) {
        Text(
            if (text.isEmpty()) AnnotatedString(" ") else text,
            style = style,
            modifier = Modifier.fillMaxWidth().padding(start = (p.lv * 16).dp, top = top.dp, bottom = if (text.isEmpty()) 0.dp else 6.dp),
        )
    }
}

private data class Quad(val size: Float, val family: androidx.compose.ui.text.font.FontFamily, val color: Color, val top: Int)

@Composable
private fun TableView(t: DTable, m: DocModel, scale: Float, px: Dp, width: Dp, depth: Int) {
    val cols = t.rows.maxOfOrNull { r -> r.sumOf { it.span } }?.coerceAtLeast(1) ?: 1
    val colW = if (depth == 0) maxOf(96.dp, width / cols) else 96.dp
    val shown = t.rows.take(400)
    CompositionLocalProvider(LocalLayoutDirection provides if (t.rtl) LayoutDirection.Rtl else LayoutDirection.Ltr) {
        val grid: @Composable () -> Unit = {
            Column(Modifier.border(0.5.dp, Rule)) {
                shown.forEachIndexed { ri, row ->
                    Row(Modifier.height(IntrinsicSize.Min)) {
                        row.forEach { cell ->
                            Column(
                                Modifier
                                    .width(colW * cell.span)
                                    .fillMaxHeight()
                                    .border(0.5.dp, Rule)
                                    .background(if (ri == 0) Shade else Color.Transparent)
                                    .padding(horizontal = 7.dp, vertical = 5.dp),
                            ) {
                                cell.blocks.forEach { BlockView(it, m, scale * 0.94f, px, colW * cell.span - 14.dp, depth + 1) }
                            }
                        }
                    }
                }
                if (t.rows.size > shown.size) Text("… و${t.rows.size - shown.size} صفاً آخر", style = T.small.copy(color = Faint), modifier = Modifier.padding(8.dp))
            }
        }
        Box(Modifier.fillMaxWidth().padding(vertical = 8.dp)) {
            if (depth == 0) Box(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState())) { grid() } else grid()
        }
    }
}

// ------------------------------------------------------------------ sheets

@Composable
private fun SheetView(m: DocModel, scale: Float, secure: Boolean) {
    var sheet by remember { mutableIntStateOf(0) }
    var cell by remember(sheet) { mutableStateOf<Triple<Int, Int, String>?>(null) }
    val sh = m.sheets.getOrNull(sheet)
    Column(Modifier.fillMaxSize().background(Paper)) {
        // The chosen cell in full (long text is cut in the grid).
        Row(Modifier.fillMaxWidth().heightIn(min = 40.dp).background(Color(0xFFF1EEE5)).padding(horizontal = 12.dp, vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
            val c = cell
            if (c == null) {
                Text("اضغط خلية لترى محتواها كاملاً", style = T.small.copy(color = Faint))
            } else {
                Text(colName(c.second) + (c.first + 1), style = T.mono.copy(color = Color(0xFF4A473F)), modifier = Modifier.clip(RoundedCornerShape(6.dp)).background(Color(0xFFE4DFD1)).padding(horizontal = 8.dp, vertical = 3.dp))
                Spacer(Modifier.width(10.dp))
                val full = c.third.ifEmpty { "—" }
                val style = T.body.copy(color = Ink, textDirection = TextDirection.Content)
                if (secure) {
                    Text(full, style = style, modifier = Modifier.weight(1f).heightIn(max = 96.dp).verticalScroll(rememberScrollState()))
                } else {
                    SelectionContainer(Modifier.weight(1f)) { Text(full, style = style, modifier = Modifier.heightIn(max = 96.dp).verticalScroll(rememberScrollState())) }
                }
            }
        }
        if (sh == null) {
            Box(Modifier.weight(1f).fillMaxWidth(), contentAlignment = Alignment.Center) { Text("لا توجد أوراق ظاهرة في هذا الملف", style = T.body.copy(color = Ink)) }
        } else {
            if (sh.more) Box(Modifier.padding(10.dp)) { MoreNote("الورقة كبيرة: عُرضت أول 3000 صف و160 عموداً منها. افتح الملف بتطبيق آخر لرؤيتها كاملة.") }
            val widths = remember(sh, scale) {
                List(sh.cols) { c ->
                    val longest = sh.rows.asSequence().take(300).map { it.getOrNull(c)?.length ?: 0 }.maxOrNull() ?: 0
                    ((longest * 7.2f + 20f).coerceIn(60f, 240f) * scale).dp
                }
            }
            val head = (46f * scale).dp
            val rowH = (32f * scale).dp
            val font = (13f * scale).sp
            var total = head
            widths.forEach { total += it }
            val hs = rememberScrollState()
            CompositionLocalProvider(LocalLayoutDirection provides if (sh.rtl) LayoutDirection.Rtl else LayoutDirection.Ltr) {
                Column(Modifier.weight(1f).fillMaxWidth().horizontalScroll(hs)) {
                    Row(Modifier.width(total).background(Shade)) {
                        Box(Modifier.width(head).height(rowH).border(0.5.dp, Rule))
                        widths.forEachIndexed { c, w ->
                            Box(Modifier.width(w).height(rowH).border(0.5.dp, Rule), contentAlignment = Alignment.Center) { Text(colName(c), style = T.mono.copy(color = Faint, fontSize = (11f * scale).sp)) }
                        }
                    }
                    LazyColumn(Modifier.width(total).weight(1f)) {
                        items(sh.rows.size) { r ->
                            val row = sh.rows[r]
                            Row {
                                Box(Modifier.width(head).height(rowH).background(Shade).border(0.5.dp, Rule), contentAlignment = Alignment.Center) { Text("${r + 1}", style = T.mono.copy(color = Faint, fontSize = (11f * scale).sp)) }
                                widths.forEachIndexed { c, w ->
                                    val t = row.getOrNull(c).orEmpty()
                                    val num = t.isNotEmpty() && NUMERIC.matches(t)
                                    val on = cell?.first == r && cell?.second == c
                                    Box(
                                        Modifier
                                            .width(w)
                                            .height(rowH)
                                            .background(if (on) Color(0xFFFFF8E6) else Color.Transparent)
                                            .border(if (on) 2.dp else 0.5.dp, if (on) Qs.brass else Rule)
                                            .clickable { cell = Triple(r, c, t) }
                                            .padding(horizontal = 7.dp),
                                        contentAlignment = if (num) Alignment.CenterEnd else Alignment.CenterStart,
                                    ) {
                                        Text(
                                            t,
                                            style = TextStyle(fontFamily = HacenPrint, fontSize = font, color = Ink, textDirection = if (num || t.startsWith("=")) TextDirection.Ltr else TextDirection.Content),
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if (m.sheets.size > 1) {
            Row(Modifier.fillMaxWidth().background(Qs.base).horizontalScroll(rememberScrollState()).padding(horizontal = 10.dp, vertical = 8.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                m.sheets.forEachIndexed { i, s -> Chip(s.name.ifEmpty { "ورقة ${i + 1}" }, i == sheet) { sheet = i } }
            }
        }
    }
}
