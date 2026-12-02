package com.qscrypt.app.ui

import android.os.ParcelFileDescriptor
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.qscrypt.app.AppState
import com.qscrypt.app.Call
import com.qscrypt.app.Contact
import com.qscrypt.app.Identity
import com.qscrypt.app.Linked
import com.qscrypt.app.Prefs
import com.qscrypt.app.Qr
import com.qscrypt.app.R
import com.qscrypt.app.Saf
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

private const val CONTACTS_FILE = "qscrypt-contacts.json"

/**
 * Linking this phone with a PC into one identity, face to face (no network):
 * the PC shows a QR code, the phone answers with its own and a 6-digit code,
 * the PC confirms with a last QR code. Each device keeps its own keys.
 */
@Composable
fun LinkScreen() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var linked by remember { mutableStateOf(Linked.group(context)) }
    // Where the linking stands survives the activity being recreated, which
    // opening the camera can cause: all of it is public (QR texts, the 6-digit
    // comparison code), no key.
    var offer by rememberSaveable { mutableStateOf<String?>(null) }
    var answerJson by rememberSaveable { mutableStateOf<String?>(null) }
    val answer = remember(answerJson) { answerJson?.let { runCatching { JSONObject(it) }.getOrNull() } }
    var waitingFinal by rememberSaveable { mutableStateOf(false) }
    var scanning by rememberSaveable { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var message by rememberSaveable { mutableStateOf<String?>(null) }
    var confirmUnlink by rememberSaveable { mutableStateOf(false) }
    val hasIdentity = remember { Identity.exists(context) }

    fun handleScan(text: String?) {
        val t = text?.trim().orEmpty()
        if (!waitingFinal) {
            if (!t.startsWith("QSLA1:")) {
                message = "هذا ليس رمز الربط من الحاسوب. على الحاسوب: جهات الاتصال ← ربط الهاتف ← «اعرض رمز الربط»."
                return
            }
            busy = true
            scope.launch {
                val r = withContext(Dispatchers.Default) { Call("link.answer").put("offer", t).blob("identity", Identity.secret(context)).run() }
                busy = false
                if (r.ok) {
                    offer = t
                    answerJson = r.json.toString()
                } else {
                    message = r.error
                }
            }
        } else {
            if (!t.startsWith("QSLC1:")) {
                message = "هذا ليس الرمز الأخير. صوّر الرمز الذي يظهر على الحاسوب بعد تأكيد الرقم."
                return
            }
            val o = offer ?: return
            busy = true
            scope.launch {
                val r = withContext(Dispatchers.Default) { Call("link.complete").put("offer", o).put("final", t).blob("identity", Identity.secret(context)).run() }
                busy = false
                if (r.ok) {
                    val j = r.json
                    val other = answer?.optJSONObject("device")?.optString("name").orEmpty()
                    Linked.save(
                        context,
                        JSONObject()
                            .put("group", j.optString("group"))
                            .put("name", j.optString("name"))
                            .put("safety", j.optString("safety"))
                            .put("fingerprint", j.optString("fingerprint"))
                            .put("devices", j.optInt("devices"))
                            .put("signKeys", j.optJSONArray("signKeys") ?: JSONArray())
                            .put("other", other)
                            .put("at", System.currentTimeMillis()),
                    )
                    linked = Linked.group(context)
                    offer = null
                    answerJson = null
                    waitingFinal = false
                    message = "تم الربط. بطاقتك الآن مشتركة بين الهاتف والحاسوب: أرسلها من جديد لجهات اتصالك ليشفّروا للجهازين معاً."
                } else {
                    message = r.error
                }
            }
        }
    }

    // The phone's camera app, when the camera permission is refused here.
    val camera = rememberLauncherForActivityResult(ActivityResultContracts.TakePicture()) { ok ->
        if (ok) {
            scope.launch {
                val text = withContext(Dispatchers.IO) { Qr.decode(context, cameraUri(context)).also { forgetCameraPhoto(context) } }
                if (text == null) message = "لم يُقرأ رمز QR. اقترب من الشاشة وارفع سطوعها، وصوّر الرمز كاملاً." else handleScan(text)
            }
        } else {
            forgetCameraPhoto(context)
        }
    }

    // Read live inside the app: nothing is saved and the app is not left.
    fun photograph() {
        scanning = true
    }

    // Contacts for the PC: a QsCrypt file only the linked devices open, signed by this phone.
    val exporter = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val g = linked ?: return@rememberLauncherForActivityResult
        uri ?: return@rememberLauncherForActivityResult
        busy = true
        scope.launch {
            val err = withContext(Dispatchers.IO) {
                val tmp = File(context.cacheDir, "contacts-out.json")
                try {
                    val arr = JSONArray()
                    // Keys shared through a short code stay on the device that made them.
                    Prefs.contacts().filter { !it.pairOnly }.forEach { arr.put(it.toJson().apply { remove("pair") }) }
                    val body = JSONObject().put("type", "qscrypt-contacts").put("v", 1).put("contacts", arr).toString().toByteArray(Charsets.UTF_8)
                    tmp.writeBytes(body)
                    val now = System.currentTimeMillis() / 1000
                    val r = ParcelFileDescriptor.open(tmp, ParcelFileDescriptor.MODE_READ_ONLY).use { i ->
                        Saf.open(context, uri, "w")?.use { o ->
                            Call("qsc.encrypt").put("size", body.size.toLong()).put("name", CONTACTS_FILE).put("mtime", now).put("now", now)
                                .put("recipients", JSONArray().put(g.optString("group"))).put("sign", true).blob("identity", Identity.secret(context))
                                .fd("in", i.fd).fd("out", o.fd).run()
                        }
                    } ?: return@withContext "تعذّر إنشاء الملف."
                    if (r.ok) null else r.error
                } finally {
                    tmp.delete()
                }
            }
            busy = false
            message = err ?: "حُفظ ملف جهات الاتصال. انقله إلى الحاسوب، ثم من «ربط الهاتف» اختر «استيراد جهات الاتصال من الهاتف»."
        }
    }

    val importer = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        val g = linked ?: return@rememberLauncherForActivityResult
        uri ?: return@rememberLauncherForActivityResult
        busy = true
        scope.launch {
            val result = withContext(Dispatchers.IO) {
                val tmp = File(context.cacheDir, "contacts-in.json")
                try {
                    val r = Saf.open(context, uri, "r")?.use { i ->
                        ParcelFileDescriptor.open(tmp, ParcelFileDescriptor.MODE_READ_WRITE or ParcelFileDescriptor.MODE_CREATE or ParcelFileDescriptor.MODE_TRUNCATE).use { o ->
                            Call("qsc.decrypt").put("unlock", "identity").blob("identity", Identity.secret(context)).fd("in", i.fd).fd("out", o.fd).context().run()
                        }
                    } ?: return@withContext "تعذّر فتح الملف."
                    if (!r.ok) return@withContext r.error
                    val signer = r.json.optString("signer")
                    if (r.json.optString("name") != CONTACTS_FILE || !r.json.optBoolean("signatureValid") || !Linked.isMine(context, signer)) {
                        return@withContext "هذا ليس ملف جهات اتصال من حاسوبك المربوط."
                    }
                    val j = JSONObject(tmp.readText(Charsets.UTF_8))
                    val incoming = j.optJSONArray("contacts") ?: JSONArray()
                    val list = Prefs.contacts().toMutableList()
                    var added = 0
                    for (k in 0 until incoming.length()) {
                        val c = runCatching { Contact.from(incoming.getJSONObject(k)) }.getOrNull() ?: continue
                        if (c.card.isEmpty() || c.fingerprint.isEmpty()) continue
                        val i = list.indexOfFirst { it.fingerprint == c.fingerprint }
                        if (i >= 0) {
                            list[i] = list[i].copy(card = c.card, signKey = c.signKey, signKeys = c.signKeys, verified = list[i].verified || c.verified)
                        } else {
                            list += c
                            added++
                        }
                    }
                    Prefs.saveContacts(list)
                    "أُضيفت $added جهة اتصال من الحاسوب."
                } catch (e: Exception) {
                    "الملف تالف أو غير صالح."
                } finally {
                    tmp.delete()
                }
            }
            busy = false
            message = result
        }
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp)) {
        Gap(20.dp)
        TopBar("ربط الحاسوب", onBack = { AppState.pop() })
        Gap(8.dp)
        Text("هوية واحدة على الهاتف والحاسوب: من يشفّر لك يفتح ملفه أي جهاز منهما. لكل جهاز مفاتيحه، والربط بالتصوير وجهاً لوجه دون شبكة.", style = T.small)
        Gap(16.dp)
        val g = linked
        val a = answer
        when {
            !hasIdentity -> {
                Note("أنشئ هويتك أولاً من «جهات الاتصال».", icon = R.drawable.ic_key)
            }
            g != null -> {
                QsCard(glow = true) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Tile(R.drawable.ic_switch, Qs.mint, size = 44.dp, radius = 14.dp)
                        Spacer(Modifier.width(12.dp))
                        Column(Modifier.weight(1f)) {
                            Text("مربوط مع «${g.optString("other").ifEmpty { "الحاسوب" }}»", style = T.itemLarge)
                            Text("رقم الأمان: " + groupedSafety(g.optString("safety")).take(17) + "…", style = T.mono.copy(fontSize = 12.sp))
                        }
                    }
                }
                Gap(14.dp)
                SecondaryButton("إرسال جهات الاتصال إلى الحاسوب", icon = R.drawable.ic_export, enabled = !busy) {
                    AppState.pickerOpen = true
                    exporter.launch("جهات-الاتصال.qsc")
                }
                Gap(8.dp)
                SecondaryButton("استيراد جهات الاتصال من الحاسوب", icon = R.drawable.ic_download, enabled = !busy) {
                    AppState.pickerOpen = true
                    importer.launch(arrayOf("*/*"))
                }
                Gap(8.dp)
                SecondaryButton("فك الربط", icon = R.drawable.ic_close, color = Qs.coral, enabled = !busy) { confirmUnlink = true }
                Gap(12.dp)
                Note("أرسل بطاقتك (من «جهات الاتصال ← رمز QR») لأصدقائك من جديد، فالبطاقة المشتركة تشمل الجهازين.", icon = R.drawable.ic_info)
            }
            a == null -> {
                Note("1. على الحاسوب: جهات الاتصال ← ربط الهاتف ← «اعرض رمز الربط».\n2. صوّر الرمز من هنا.", icon = R.drawable.ic_info)
                Gap(14.dp)
                PrimaryButton(if (busy) "جارٍ…" else "صوّر رمز الحاسوب", icon = R.drawable.ic_camera, enabled = !busy) {
                    waitingFinal = false
                    photograph()
                }
            }
            else -> {
                Text("اعرض هذا الرمز لكاميرا الحاسوب", style = T.item)
                Gap(8.dp)
                val bitmap = remember(a.optString("qr")) { Qr.encode(a.optString("qr")).asImageBitmap() }
                Box(Modifier.fillMaxWidth().aspectRatio(1f).clip(RoundedCornerShape(16.dp)).background(Color.White).padding(10.dp)) {
                    Image(bitmap, "رمز الربط", Modifier.fillMaxSize(), filterQuality = FilterQuality.None)
                }
                Gap(14.dp)
                Text("الرقم الذي يجب أن يظهر على الحاسوب", style = T.label, textAlign = TextAlign.Center, modifier = Modifier.fillMaxWidth())
                Text(
                    a.optString("code").chunked(3).joinToString(" "),
                    style = T.monoLarge.copy(fontSize = 34.sp, color = Qs.brass),
                    textAlign = TextAlign.Center,
                    modifier = Modifier.fillMaxWidth(),
                )
                Gap(8.dp)
                Note("إن اختلف الرقم فلا تكمل: قد يكون أحد الرمزين استُبدل.", icon = R.drawable.ic_shield)
                Gap(14.dp)
                PrimaryButton(if (busy) "جارٍ…" else "تطابق الرقم: صوّر الرمز الأخير من الحاسوب", icon = R.drawable.ic_camera, enabled = !busy) {
                    waitingFinal = true
                    photograph()
                }
                Gap(8.dp)
                SecondaryButton("إلغاء", enabled = !busy) {
                    answerJson = null
                    offer = null
                    waitingFinal = false
                }
            }
        }
        Gap(24.dp)
    }

    if (scanning) {
        QrScanner(
            title = if (waitingFinal) "صوّر الرمز الأخير من الحاسوب" else "صوّر رمز الحاسوب",
            hint = if (waitingFinal) "الرمز الذي ظهر على الحاسوب بعد تأكيد الرقم." else "على الحاسوب: جهات الاتصال ← ربط الهاتف ← «اعرض رمز الربط».",
            accept = { it.trim().startsWith(if (waitingFinal) "QSLC1:" else "QSLA1:") },
            onResult = { t ->
                scanning = false
                handleScan(t)
            },
            onDismiss = { scanning = false },
            onSystemCamera = {
                scanning = false
                AppState.pickerOpen = true
                runCatching { camera.launch(cameraUri(context)) }.onFailure { message = "لا يوجد تطبيق كاميرا." }
            },
        )
    }
    message?.let { m ->
        QsAlert(title = "ربط الحاسوب", text = m, confirm = "حسناً", onConfirm = { message = null }, onDismiss = { message = null }, dismiss = null)
    }
    if (confirmUnlink) {
        QsAlert(
            title = "فك الربط؟",
            text = "تعود بطاقتك إلى هذا الهاتف وحده. فُكّ الربط على الحاسوب أيضاً، وأرسل بطاقتك الجديدة لجهات اتصالك: من يملك البطاقة المشتركة القديمة ما زال يشفّر للجهازين.",
            confirm = "فك الربط",
            danger = true,
            onConfirm = {
                confirmUnlink = false
                Linked.clear(context)
                linked = null
                Toast.makeText(context, "فُك الربط", Toast.LENGTH_SHORT).show()
            },
            onDismiss = { confirmUnlink = false },
        )
    }
}
