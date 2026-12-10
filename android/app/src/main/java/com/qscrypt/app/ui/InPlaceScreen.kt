package com.qscrypt.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.qscrypt.app.AppState
import com.qscrypt.app.Call
import com.qscrypt.app.Progress
import com.qscrypt.app.R
import com.qscrypt.app.Reply
import com.qscrypt.app.UsbDrives
import com.qscrypt.app.UsbTarget
import com.qscrypt.app.humanSize
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicBoolean

private val WHY = mapOf(
    "start" to "هذا القسم يبدأ في أول القرص، ولا مكان قبله لرأس التشفير. شفّره بالطريقة العادية (تمسح ما عليه) بعد نسخ ملفاتك.",
    "gap" to "المساحة قبل هذا القسم مستخدمة (برنامج إقلاع أو أداة أخرى)، فلا يُشفَّر دون مسح.",
    "protected" to "القرص محمي من الكتابة.",
    "done" to "هذا القسم مشفّر بالفعل.",
    "running" to "تشفير هذا القسم بدأ ولم يكتمل: تابع من حيث توقف.",
)

/**
 * Encrypting a stick's partition without erasing it (as on the PC): the
 * files stay where they are, piece by piece encrypted in place, and a pause,
 * a pulled-out stick or a dead battery resumes where it stopped (the engine's
 * inplace.rs). A partition already on its way only asks for its password.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun InPlaceScreen(target: UsbTarget) {
    val scope = rememberCoroutineScope()
    val resuming = target.inplace == "running"
    var possible by remember { mutableStateOf<Boolean?>(if (resuming) true else null) }
    var why by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var qea by remember { mutableIntStateOf(5) }
    var kdf by remember { mutableStateOf("normal") }
    var sure by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf<Busy?>(null) }
    var message by remember { mutableStateOf<String?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    val cancel = remember { AtomicBoolean(false) }

    LaunchedEffect(target) {
        if (resuming) return@LaunchedEffect
        val r = withContext(Dispatchers.IO) { Call("inplace.probe").srcUsb(target).run() }
        possible = r.ok && r.json.optBoolean("possible")
        why = if (r.ok) r.json.optString("why") else r.error
    }

    fun progress() = Progress { d, t ->
        busy = busy?.copy(fraction = if (t > 0) d.toFloat() / t else null)
        !cancel.get()
    }

    // From here on the partition changes piece by piece; stopping only pauses it.
    fun proceed(pw: ByteArray) {
        cancel.set(false)
        busy = Busy("تشفير «${target.title}» دون مسح", 0f, "لا تفصل القرص. الإيقاف يحفظ مكان التوقف.")
        scope.launch {
            val r = withContext(Dispatchers.IO) {
                Call("inplace.run").srcUsb(target.copy(inplace = "")).put("unlock", "password").blob("password", pw).context().run(progress())
            }
            busy = null
            val drive = UsbDrives.sessions.firstOrNull { it.handle == target.handle }
            if (drive != null) withContext(Dispatchers.IO) { runCatching { UsbDrives.refresh(drive) } }
            when {
                !r.ok -> error = if (r.code == "wrong_password") "كلمة المرور غير صحيحة." else "توقف التشفير: ${r.error}"
                r.json.optBoolean("finished") -> {
                    message = "اكتمل التشفير: «${target.title}» مشفّر الآن، ويُفتح من «الأقراص» هنا وعلى الحاسوب."
                }
                else -> message = "توقف التشفير عند ${humanSize(r.json.optLong("done"))}. تابعه من «الأقراص» متى شئت."
            }
        }
    }

    fun begin() {
        error = null
        val pw = password.toByteArray(Charsets.UTF_8)
        busy = Busy("تجهيز التشفير", null, "")
        scope.launch {
            val r: Reply = withContext(Dispatchers.IO) {
                Call("inplace.begin").srcUsb(target).blob("password", pw.copyOf()).put("ea", qea).put("kdf", kdf).run()
            }
            busy = null
            if (!r.ok) {
                pw.fill(0)
                error = "تعذّر البدء: ${r.error}"
                return@launch
            }
            password = ""
            confirm = ""
            proceed(pw)
        }
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp)) {
        Gap(20.dp)
        TopBar(if (resuming) "متابعة التشفير" else "تشفير دون مسح الملفات", onBack = { AppState.pop() })
        Gap(6.dp)
        Text("${target.title} · ${humanSize(target.size)}", style = T.small)
        Gap(14.dp)
        when {
            message != null -> Note(message ?: "", icon = R.drawable.ic_check, color = Qs.mint)
            possible == null -> Text("…", style = T.small)
            possible == false -> Note(WHY[why] ?: why.ifEmpty { "لا يمكن تشفير هذا القسم دون مسحه." }, icon = R.drawable.ic_alert, color = Qs.coral)
            resuming -> {
                Note("هذا القسم مشفّر جزئياً. اكتب كلمة المرور التي اخترتها عند البدء لمتابعته من حيث توقف. لا تفصل القرص أثناء العمل.", icon = R.drawable.ic_lock)
                Gap(14.dp)
                QsField(value = password, onValueChange = { password = it; error = null }, placeholder = "كلمة المرور", password = true, highlighted = true)
                Gap(14.dp)
                PrimaryButton("تابع", icon = R.drawable.ic_lock, enabled = password.isNotEmpty() && busy == null) {
                    val pw = password.toByteArray(Charsets.UTF_8)
                    password = ""
                    proceed(pw)
                }
            }
            else -> {
                Note("تبقى الملفات في مكانها وتُشفَّر قطعة قطعة. إن انقطعت الكهرباء أو فُصل القرص يُتابَع من حيث توقف. انسخ ملفاتك المهمة احتياطاً أولاً على أي حال.", icon = R.drawable.ic_shield)
                Gap(16.dp)
                PasswordPair(password, confirm, { password = it }, { confirm = it })
                Gap(16.dp)
                Text("الخوارزمية", style = T.label)
                Gap(8.dp)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf(5 to "AES-Twofish-Serpent (الافتراضي)", 1 to "AES", 2 to "Serpent", 3 to "Twofish").forEach { (id, label) -> Chip(label, qea == id) { qea = id } }
                }
                Gap(14.dp)
                Text("قوة اشتقاق المفتاح (Argon2id)", style = T.label)
                Gap(8.dp)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf("normal" to "عادي", "strong" to "قوي").forEach { (id, label) -> Chip(label, kdf == id) { kdf = id } }
                }
                Gap(16.dp)
                OptionRow(R.drawable.ic_alert, "نسخت ملفاتي المهمة", "أو أقبل أن أبدأ دون نسخة احتياطية") { QsSwitch(sure) { sure = it } }
                Gap(16.dp)
                PrimaryButton(
                    "ابدأ التشفير",
                    icon = R.drawable.ic_lock,
                    enabled = sure && busy == null && password.length >= 8 && password == confirm,
                ) { begin() }
                if (password.isNotEmpty() && password.length < 8) {
                    Gap(6.dp)
                    Text("8 أحرف على الأقل.", style = T.small.copy(color = Qs.coral))
                }
            }
        }
        error?.let {
            Gap(14.dp)
            Note(it, icon = R.drawable.ic_alert, color = Qs.coral)
        }
        Gap(24.dp)
    }
    busy?.let { b -> ProgressDialog(b.title, b.fraction, b.detail, onCancel = { cancel.set(true) }) }
}
