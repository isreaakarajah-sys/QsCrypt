package com.qscrypt.app.ui

import android.net.Uri
import android.provider.DocumentsContract
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.qscrypt.app.AppState
import com.qscrypt.app.Call
import com.qscrypt.app.Container
import com.qscrypt.app.Favorites
import com.qscrypt.app.Progress
import com.qscrypt.app.QsCore
import com.qscrypt.app.R
import com.qscrypt.app.Reply
import com.qscrypt.app.Saf
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicBoolean

/** The extensions a container can take (Android shows that type's icon; QsCrypt knows it by its content). */
internal val DISGUISE_LOOKS = listOf("qsv" to "بلا تمويه", "mp4" to "فيديو", "jpg" to "صورة", "pdf" to "مستند PDF", "docx" to "مستند Word", "zip" to "أرشيف", "dat" to "ملف بيانات")

/** The kinds of real file that can carry a container. */
internal val COVER_TYPES = arrayOf("video/*", "image/*", "audio/*", "application/pdf", "application/zip")

/**
 * Disguising a QsCrypt container: another extension (the file is renamed;
 * QsCrypt still knows it by its content), or carried inside a real file (a
 * new file: the video still plays, the picture or PDF still opens, and the
 * container at its end opens in QsCrypt in place). A file that carries one
 * can give it back as a .qsv of its own.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DisguiseScreen(container: Container) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var current by remember { mutableStateOf(container) }
    var kind by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf<Busy?>(null) }
    var message by remember { mutableStateOf<String?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var cover by remember { mutableStateOf<Uri?>(null) }
    val cancel = remember { AtomicBoolean(false) }
    val open = AppState.sessionFor(current) != null
    val ext = current.name.substringAfterLast('.', "").lowercase()

    LaunchedEffect(current.uri) {
        kind = withContext(Dispatchers.IO) {
            Saf.open(context, Uri.parse(current.uri), "r")?.use { p -> runCatching { JSONObject(QsCore.sniff(p.fd)).optString("kind") }.getOrDefault("") } ?: "missing"
        }
    }

    fun progress() = Progress { d, t ->
        busy = busy?.copy(fraction = if (t > 0) d.toFloat() / t else null)
        !cancel.get()
    }

    // Another extension: the same file renamed (the grant follows it).
    fun rename(to: String) {
        error = null
        message = null
        if (open) {
            error = "أقفل الخزنة أولاً."
            return
        }
        val base = current.name.substringBeforeLast('.', current.name)
        val newName = "$base.$to"
        if (newName == current.name) return
        scope.launch {
            val newUri = withContext(Dispatchers.IO) {
                runCatching { DocumentsContract.renameDocument(context.contentResolver, Uri.parse(current.uri), newName) ?: Uri.parse(current.uri) }.getOrNull()
            }
            if (newUri == null) {
                error = "تعذّرت إعادة التسمية هنا: مكان الملف لا يسمح بذلك. أنشئ نسخة داخل ملف حقيقي بدلاً من ذلك."
                return@launch
            }
            val name = Saf.meta(context, newUri).name
            val renamed = current.copy(uri = newUri.toString(), name = name)
            if (newUri.toString() != current.uri) {
                Favorites.forget(context, current.uri)
                AppState.removeContainer(current)
                AppState.addContainer(renamed)
            } else {
                AppState.updateContainer(renamed)
            }
            current = renamed
            message = "صارت «$name». تظهر بأيقونة ذلك النوع، وQsCrypt يعرفها من محتواها."
        }
    }

    // Inside a real file: a new file, the real one first and the container after it.
    val saveCarrier = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { out ->
        val c = cover
        if (out == null || c == null) return@rememberLauncherForActivityResult
        cancel.set(false)
        busy = Busy("الإخفاء داخل الملف", 0f, "يُنسخ الملف ثم تُلحق به الحاوية كاملة.")
        scope.launch {
            val r = withContext(Dispatchers.IO) {
                val cf = Saf.open(context, c, "r")
                val inf = Saf.open(context, Uri.parse(current.uri), "r")
                val of = Saf.open(context, out, "rw")
                try {
                    if (cf == null || inf == null || of == null) Reply("""{"ok":false,"code":"io","message":"open"}""")
                    else Call("disguise.carry").fd("cover", cf.fd).fd("in", inf.fd).fd("out", of.fd).run(progress())
                } finally {
                    cf?.close()
                    inf?.close()
                    of?.close()
                }
            }
            busy = null
            if (!r.ok) {
                Saf.delete(context, out)
                if (r.code != "cancelled") error = "تعذّر الإخفاء: ${r.error}"
                return@launch
            }
            Saf.persist(context, out)
            val meta = Saf.meta(context, out)
            AppState.addContainer(Container(out.toString(), meta.name, meta.size, System.currentTimeMillis(), "QsCrypt", current.ea, current.fs))
            message = "أُنشئ «${meta.name}»: يعمل كالمعتاد، وفيه الحاوية. تجده في «خزناتي». الحاوية الأصلية بقيت كما هي؛ احذفها أنت بعد التأكد."
        }
    }
    val pickCover = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { u ->
        if (u == null) return@rememberLauncherForActivityResult
        cover = u
        AppState.pickerOpen = true
        saveCarrier.launch(Saf.meta(context, u).name)
    }

    // Back out of the real file: the container as a .qsv of its own.
    val saveOut = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { out ->
        if (out == null) return@rememberLauncherForActivityResult
        cancel.set(false)
        busy = Busy("إخراج الحاوية", 0f, "")
        scope.launch {
            val r = withContext(Dispatchers.IO) {
                val inf = Saf.open(context, Uri.parse(current.uri), "r")
                val of = Saf.open(context, out, "rw")
                try {
                    if (inf == null || of == null) Reply("""{"ok":false,"code":"io","message":"open"}""")
                    else Call("disguise.uncarry").fd("in", inf.fd).fd("out", of.fd).run(progress())
                } finally {
                    inf?.close()
                    of?.close()
                }
            }
            busy = null
            if (!r.ok) {
                Saf.delete(context, out)
                if (r.code != "cancelled") error = "تعذّر الإخراج: ${r.error}"
                return@launch
            }
            Saf.persist(context, out)
            val meta = Saf.meta(context, out)
            AppState.addContainer(Container(out.toString(), meta.name, meta.size, System.currentTimeMillis(), "QsCrypt", current.ea, current.fs))
            message = "أُخرجت الحاوية إلى «${meta.name}»."
        }
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp)) {
        Gap(20.dp)
        TopBar("تمويه حاوية", onBack = { AppState.pop() })
        Gap(8.dp)
        Text("تبدو ملفاً عادياً، ويفتحها QsCrypt وحده مهما كان امتدادها.", style = T.small)
        Gap(14.dp)
        QsCard {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Tile(R.drawable.ic_shield, Qs.brass, size = 42.dp, radius = 13.dp, iconSize = 21.dp)
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text(current.name, style = T.itemLarge, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    Text(
                        when (kind) {
                            "carrier" -> "داخل ملف حقيقي"
                            "container" -> "الامتداد الآن: .${ext.ifEmpty { "—" }}"
                            "" -> "…"
                            else -> "ليست حاوية QsCrypt"
                        },
                        style = T.small,
                    )
                }
            }
        }
        if (open) {
            Gap(10.dp)
            Note("الخزنة مفتوحة الآن: أقفلها أولاً.", icon = R.drawable.ic_lock)
        }
        when (kind) {
            "container", "carrier" -> {
                Gap(18.dp)
                SectionLabel("امتداد آخر")
                Gap(4.dp)
                Text("يتغير الامتداد فتتغير أيقونة الملف، ولا يتغير فيه شيء.", style = T.small)
                Gap(8.dp)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    DISGUISE_LOOKS.forEach { (id, label) -> Chip(label, ext == id, enabled = !open && busy == null) { rename(id) } }
                }
                Gap(20.dp)
                SectionLabel("داخل ملف حقيقي")
                Gap(4.dp)
                Text("يُنشأ ملف جديد: فيديو يُشغَّل، أو صورة تُعرض، أو PDF يُفتح كالمعتاد، وفي آخره الحاوية كاملة.", style = T.small)
                Gap(10.dp)
                if (kind == "container") {
                    PrimaryButton("اختر فيديو أو صورة أو PDF", icon = R.drawable.ic_image, enabled = !open && busy == null) {
                        error = null
                        message = null
                        AppState.pickerOpen = true
                        pickCover.launch(COVER_TYPES)
                    }
                } else {
                    Note("هذا الملف يحمل حاوية بالفعل.", icon = R.drawable.ic_check, color = Qs.mint)
                    Gap(10.dp)
                    SecondaryButton("إخراج الحاوية إلى ملف .qsv", icon = R.drawable.ic_share, enabled = !open && busy == null) {
                        error = null
                        message = null
                        AppState.pickerOpen = true
                        saveOut.launch(current.name.substringBeforeLast('.', current.name) + ".qsv")
                    }
                }
            }
            "", "missing" -> if (kind == "missing") {
                Gap(12.dp)
                Note("تعذّر فتح الملف: ربما نُقل أو حُذف.", icon = R.drawable.ic_alert, color = Qs.coral)
            }
            else -> {
                Gap(12.dp)
                Note("التمويه لحاويات QsCrypt فقط.", icon = R.drawable.ic_alert, color = Qs.coral)
            }
        }
        message?.let {
            Gap(14.dp)
            Note(it, icon = R.drawable.ic_check, color = Qs.mint)
        }
        error?.let {
            Gap(14.dp)
            Note(it, icon = R.drawable.ic_alert, color = Qs.coral)
        }
        Gap(24.dp)
    }
    busy?.let { b -> ProgressDialog(b.title, b.fraction, b.detail, onCancel = { cancel.set(true) }) }
}
