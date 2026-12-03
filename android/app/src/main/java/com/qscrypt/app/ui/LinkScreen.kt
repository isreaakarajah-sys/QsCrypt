package com.qscrypt.app.ui

import android.content.Intent
import android.os.ParcelFileDescriptor
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.FileProvider
import com.qscrypt.app.AppState
import com.qscrypt.app.Call
import com.qscrypt.app.Contact
import com.qscrypt.app.Linked
import com.qscrypt.app.PairKeys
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
import java.text.DateFormat
import java.util.Date

/** The name inside a contacts file, so no other QsCrypt file is taken for one. */
const val CONTACTS_FILE = "qscrypt-contacts.json"

/**
 * Linking my own devices (core card.rs): the PC shows its linking card, this
 * phone scans it (or types its twelve digits) and shows twelve digits typed
 * on the PC. Both then share a key: what one encrypts for me, the other
 * opens. Contacts move between them as a QsCrypt file only they open.
 */
@Composable
fun LinkScreen() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var contacts by remember { mutableStateOf(Prefs.contacts()) }
    val mine = contacts.filter { it.mine }
    var legacy by remember { mutableStateOf(Linked.group(context)) }
    var scanning by rememberSaveable { mutableStateOf(false) }
    var typing by rememberSaveable { mutableStateOf(false) }
    var showing by rememberSaveable { mutableStateOf(false) }
    var gotCard by remember { mutableStateOf<JSONObject?>(null) }
    var busy by remember { mutableStateOf(false) }
    var message by rememberSaveable { mutableStateOf<String?>(null) }
    var deviceFp by rememberSaveable { mutableStateOf<String?>(null) }
    var renamingFp by rememberSaveable { mutableStateOf<String?>(null) }
    var unlinkingFp by rememberSaveable { mutableStateOf<String?>(null) }
    var confirmLegacy by rememberSaveable { mutableStateOf(false) }

    fun save(list: List<Contact>) {
        Prefs.saveContacts(list)
        contacts = list
    }

    fun handleScan(text: String?) {
        val t = text?.trim().orEmpty()
        val at = t.indexOf("QSC1:")
        if (at < 0) {
            message = "هذه ليست بطاقة ربط. على الحاسوب: «جهات الاتصال» ← «ربط أجهزتي» ← «اعرض بطاقة الربط»."
            return
        }
        val (card, why) = readCard(t.substring(at))
        if (card != null) gotCard = card else message = why
    }

    // The phone's camera app, when the camera permission is refused here.
    val camera = rememberLauncherForActivityResult(ActivityResultContracts.TakePicture()) { ok ->
        if (ok) {
            scope.launch {
                val text = withContext(Dispatchers.IO) { Qr.decode(context, cameraUri(context)).also { forgetCameraPhoto(context) } }
                if (text == null) message = "لم تُقرأ البطاقة. اقترب من الشاشة وارفع سطوعها، أو اكتب أرقامها." else handleScan(text)
            }
        } else {
            forgetCameraPhoto(context)
        }
    }

    // Contacts for my other devices: a QsCrypt file only they open (the keys we share).
    fun sendContacts() {
        val keys = PairKeys.mine()
        if (keys.isEmpty()) {
            message = "اربط جهازاً أولاً."
            return
        }
        busy = true
        scope.launch {
            val result = withContext(Dispatchers.IO) {
                val tmp = File(context.cacheDir, "contacts-out.json")
                val dir = File(context.cacheDir, "share").apply { mkdirs() }
                dir.listFiles()?.filter { it.name.endsWith(".qsc") }?.forEach { it.delete() }
                val out = File(dir, "جهات-الاتصال.qsc")
                try {
                    val arr = JSONArray()
                    var n = 0
                    for (c in Prefs.contacts()) {
                        if (c.mine) continue
                        val o = c.toJson().apply {
                            remove("pair")
                            remove("mine")
                        }
                        // The key shared with a friend goes too: the file opens only on my devices.
                        PairKeys.open(c.pair)?.let { k ->
                            o.put("key", k.joinToString("") { "%02x".format(it) })
                            k.fill(0)
                        }
                        arr.put(o)
                        n++
                    }
                    val body = JSONObject().put("type", "qscrypt-contacts").put("v", 2).put("contacts", arr).toString().toByteArray(Charsets.UTF_8)
                    tmp.writeBytes(body)
                    body.fill(0)
                    val now = System.currentTimeMillis() / 1000
                    val call = Call("qsc.encrypt").put("size", tmp.length()).put("name", CONTACTS_FILE).put("mtime", now).put("now", now)
                    call.put("shared", JSONArray().apply { keys.forEach { put(call.blobIndex(it)) } })
                    val r = ParcelFileDescriptor.open(tmp, ParcelFileDescriptor.MODE_READ_ONLY).use { i ->
                        ParcelFileDescriptor.open(out, ParcelFileDescriptor.MODE_READ_WRITE or ParcelFileDescriptor.MODE_CREATE or ParcelFileDescriptor.MODE_TRUNCATE).use { o ->
                            call.fd("in", i.fd).fd("out", o.fd).run()
                        }
                    }
                    if (r.ok) out to n else null to r.error
                } catch (e: Exception) {
                    null to "تعذّر تجهيز الملف."
                } finally {
                    tmp.delete()
                }
            }
            busy = false
            val f = result.first as? File
            if (f == null) {
                message = result.second as? String ?: "تعذّر تجهيز الملف."
                return@launch
            }
            runCatching {
                val uri = FileProvider.getUriForFile(context, "${context.packageName}.share", f)
                val send = Intent(Intent.ACTION_SEND).setType("application/octet-stream").putExtra(Intent.EXTRA_STREAM, uri).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                AppState.pickerOpen = true
                context.startActivity(Intent.createChooser(send, "أرسل جهات الاتصال إلى جهازي"))
            }.onFailure { message = "تعذّر فتح المشاركة." }
        }
    }

    val importer = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri ?: return@rememberLauncherForActivityResult
        busy = true
        scope.launch {
            val result = withContext(Dispatchers.IO) { importContacts(context, uri) }
            busy = false
            contacts = Prefs.contacts()
            message = result
        }
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp)) {
        Gap(20.dp)
        TopBar("ربط أجهزتي", onBack = { AppState.pop() })
        Gap(8.dp)
        Text("اربط هاتفك بحاسوبك: ما تشفّره لنفسك على أحدهما يفتحه الآخر. وجهاً لوجه وبلا شبكة: تصوّر بطاقة الحاسوب، ثم تكتب عليه رقماً يظهر لك.", style = T.small)
        Gap(16.dp)
        if (mine.isNotEmpty() || legacy != null) {
            SectionLabel("أجهزتي المربوطة", count = (mine.size + if (legacy != null) 1 else 0).toString())
            Gap(8.dp)
            mine.sortedBy { it.added }.forEach { d ->
                Row(
                    Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).clickable { deviceFp = d.fingerprint }.padding(vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Tile(R.drawable.ic_switch, Qs.mint, size = 42.dp, radius = 14.dp, iconSize = 21.dp)
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(d.name, style = T.item, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Text("رُبط في " + DateFormat.getDateInstance(DateFormat.MEDIUM).format(Date(d.added)), style = T.small)
                    }
                    Tag("مربوط", TagKind.Mint)
                }
            }
            legacy?.let { g ->
                Row(
                    Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).clickable { confirmLegacy = true }.padding(vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Tile(R.drawable.ic_switch, Qs.muted, size = 42.dp, radius = 14.dp, iconSize = 21.dp)
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text("«${g.optString("other").ifEmpty { "الحاسوب" }}» (ربط قديم ببطاقة مشتركة)", style = T.item, maxLines = 2, overflow = TextOverflow.Ellipsis)
                        Text("المس لفك هذا الربط", style = T.small)
                    }
                }
            }
            Gap(14.dp)
        }
        QsCard(glow = mine.isEmpty()) {
            Column {
                Text(if (mine.isEmpty()) "اربط حاسوبك" else "اربط جهازاً آخر", style = T.itemLarge)
                Gap(6.dp)
                Text("١. على الحاسوب: «جهات الاتصال» ← «ربط أجهزتي» ← «اعرض بطاقة الربط».\n٢. صوّرها من هنا، أو اكتب أرقامها.\n٣. اكتب على الحاسوب الرقم الذي يظهر لك.", style = T.body.copy(fontSize = 13.5.sp))
                Gap(12.dp)
                PrimaryButton(if (busy) "جارٍ…" else "صوّر بطاقة الربط", icon = R.drawable.ic_camera, enabled = !busy) { scanning = true }
                Gap(8.dp)
                SecondaryButton("اكتب أرقامها بدل التصوير", icon = R.drawable.ic_key, enabled = !busy) { typing = true }
            }
        }
        Gap(10.dp)
        SecondaryButton("اعرض بطاقة ربط هذا الهاتف", icon = R.drawable.ic_image, enabled = !busy) { showing = true }
        Gap(4.dp)
        Text("لربطه بهاتف آخر، أو بجهاز يكتب الأرقام بدل التصوير.", style = T.small)
        if (mine.isNotEmpty()) {
            Gap(20.dp)
            SectionLabel("جهات الاتصال على أجهزتي")
            Gap(8.dp)
            SecondaryButton("أرسل جهات اتصالي إلى أجهزتي", icon = R.drawable.ic_share, enabled = !busy) { sendContacts() }
            Gap(8.dp)
            SecondaryButton("استقبل جهات الاتصال من جهاز مربوط", icon = R.drawable.ic_download, enabled = !busy) {
                AppState.pickerOpen = true
                importer.launch(arrayOf("*/*"))
            }
            Gap(6.dp)
            Text("ملف واحد بالبلوتوث أو الفلاشة أو أي تطبيق، لا تفتحه إلا أجهزتك المربوطة.", style = T.small)
        }
        Gap(18.dp)
        Note("لا يمر شيء عبر الإنترنت. البطاقة والرقم معاً يصنعان مفتاحاً لا يعرفه إلا جهازاك، فاربطهما وأنت أمامهما.", icon = R.drawable.ic_shield)
        Gap(24.dp)
    }

    if (scanning) {
        QrScanner(
            title = "صوّر بطاقة الربط",
            hint = "على الحاسوب: «جهات الاتصال» ← «ربط أجهزتي» ← «اعرض بطاقة الربط». المس البطاقة هناك لتكبيرها إن تعذّرت القراءة.",
            accept = { it.contains("QSC1:") },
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
    if (typing) {
        TypeCardDialog("link", onCard = { c ->
            typing = false
            gotCard = c
        }, onDismiss = { typing = false })
    }
    if (showing) {
        MyCardDialog("link", onAdded = { c ->
            showing = false
            save(Prefs.contacts() + c)
            message = "رُبط «${c.name}». ما تشفّره لنفسك على أحدهما يفتحه الآخر."
        }, onDismiss = { showing = false })
    }
    gotCard?.let { card ->
        ReplyDialog(card, onSaved = { c ->
            gotCard = null
            save(Prefs.contacts() + c)
            message = if (c.mine) "رُبط «${c.name}». ما تشفّره لنفسك على أحدهما يفتحه الآخر." else "أُضيف ${c.name} إلى أصدقائك."
        }, onDismiss = { gotCard = null })
    }
    contacts.firstOrNull { it.fingerprint == deviceFp }?.let { d ->
        AlertDialog(
            onDismissRequest = { deviceFp = null },
            containerColor = Qs.surface,
            title = { Text(d.name, style = T.title) },
            text = {
                Column {
                    Text(
                        "جهاز من أجهزتك، رُبط في ${DateFormat.getDateInstance(DateFormat.MEDIUM).format(Date(d.added))}. ما تشفّره لنفسك يفتحه، وتفتح هنا ما يشفّره هو لنفسه.",
                        style = T.body.copy(color = Qs.muted, fontSize = 13.5.sp),
                    )
                    Gap(14.dp)
                    SecondaryButton("إعادة التسمية", icon = R.drawable.ic_edit) {
                        renamingFp = d.fingerprint
                        deviceFp = null
                    }
                    Gap(8.dp)
                    SecondaryButton("فك الربط", icon = R.drawable.ic_close, color = Qs.coral) {
                        unlinkingFp = d.fingerprint
                        deviceFp = null
                    }
                }
            },
            confirmButton = { TextButton(onClick = { deviceFp = null }) { Text("إغلاق", style = T.button.copy(color = Qs.brass, fontSize = 15.sp)) } },
        )
    }
    contacts.firstOrNull { it.fingerprint == renamingFp }?.let { d ->
        InputDialog("اسم الجهاز", d.name, "حفظ", onConfirm = { name ->
            renamingFp = null
            if (name.isNotBlank()) save(contacts.map { if (it.fingerprint == d.fingerprint) it.copy(name = name.trim().take(40)) else it })
        }, onDismiss = { renamingFp = null })
    }
    contacts.firstOrNull { it.fingerprint == unlinkingFp }?.let { d ->
        DangerConfirm("فك ربط «${d.name}»؟", "لن يفتح بعد الآن ما تشفّره لنفسك من جديد. ما شُفّر سابقاً يبقى قابلاً للفتح عليه. فُكّ الربط على ذلك الجهاز أيضاً.", "فك الربط", {
            save(contacts.filter { it.fingerprint != d.fingerprint })
            unlinkingFp = null
            Toast.makeText(context, "فُك الربط", Toast.LENGTH_SHORT).show()
        }, { unlinkingFp = null })
    }
    message?.let { m ->
        QsAlert(title = "ربط أجهزتي", text = m, confirm = "حسناً", onConfirm = { message = null }, onDismiss = { message = null }, dismiss = null)
    }
    if (confirmLegacy) {
        QsAlert(
            title = "فك الربط القديم؟",
            text = "تعود بطاقتك إلى هذا الهاتف وحده. أرسل بطاقتك من جديد لأصدقائك: من يملك البطاقة المشتركة القديمة ما زال يشفّر للجهازين.",
            confirm = "فك الربط",
            danger = true,
            onConfirm = {
                confirmLegacy = false
                Linked.clear(context)
                legacy = null
                Toast.makeText(context, "فُك الربط", Toast.LENGTH_SHORT).show()
            },
            onDismiss = { confirmLegacy = false },
        )
    }
}

/**
 * Opens a contacts file from one of my linked devices (only their keys are
 * tried) and adds what it holds: friends' cards, and the keys shared with
 * friends added by card. Returns what to tell the user.
 */
fun importContacts(context: android.content.Context, uri: android.net.Uri): String {
    val keys = PairKeys.mine()
    if (keys.isEmpty()) return "اربط جهازاً أولاً."
    val tmp = File(context.cacheDir, "contacts-in.json")
    return try {
        val call = Call("qsc.decrypt").put("unlock", "identity")
        call.put("shared", JSONArray().apply { keys.forEach { put(call.blobIndex(it)) } })
        val r = Saf.open(context, uri, "r")?.use { i ->
            ParcelFileDescriptor.open(tmp, ParcelFileDescriptor.MODE_READ_WRITE or ParcelFileDescriptor.MODE_CREATE or ParcelFileDescriptor.MODE_TRUNCATE).use { o ->
                call.fd("in", i.fd).fd("out", o.fd).context().run()
            }
        } ?: return "تعذّر فتح الملف."
        if (!r.ok || r.json.optString("name") != CONTACTS_FILE) return "هذا ليس ملف جهات اتصال من أحد أجهزتك المربوطة."
        val j = JSONObject(tmp.readText(Charsets.UTF_8))
        val incoming = j.optJSONArray("contacts") ?: JSONArray()
        val list = Prefs.contacts().toMutableList()
        var added = 0
        var updated = 0
        for (k in 0 until incoming.length()) {
            val o = incoming.optJSONObject(k) ?: continue
            val c = runCatching { Contact.from(o) }.getOrNull() ?: continue
            if (c.mine || c.fingerprint.isEmpty()) continue
            val raw = o.optString("key").takeIf { it.length == 64 }?.chunked(2)?.mapNotNull { it.toIntOrNull(16)?.toByte() }?.toByteArray()
            val sealed = raw?.takeIf { it.size == 32 }?.let { PairKeys.seal(it) }.orEmpty()
            raw?.fill(0)
            if (c.card.isEmpty() && sealed.isEmpty()) continue
            val i = list.indexOfFirst { it.fingerprint == c.fingerprint }
            if (i >= 0) {
                val old = list[i]
                list[i] = old.copy(
                    card = c.card.ifEmpty { old.card },
                    safety = c.safety.ifEmpty { old.safety },
                    signKey = c.signKey.ifEmpty { old.signKey },
                    signKeys = c.signKeys.ifEmpty { old.signKeys },
                    verified = old.verified || c.verified,
                    pair = old.pair.ifEmpty { sealed },
                )
                updated++
            } else {
                list += c.copy(pair = sealed, mine = false)
                added++
            }
        }
        Prefs.saveContacts(list)
        if (added == 0 && updated == 0) "لا جديد في الملف." else "أُضيفت $added جهة اتصال" + if (updated > 0) "، وحُدّثت $updated." else "."
    } catch (e: Exception) {
        "الملف تالف أو غير صالح."
    } finally {
        tmp.delete()
    }
}
