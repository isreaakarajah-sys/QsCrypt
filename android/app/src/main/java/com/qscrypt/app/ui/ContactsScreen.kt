package com.qscrypt.app.ui

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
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
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.core.content.FileProvider
import com.qscrypt.app.AppState
import com.qscrypt.app.Call
import com.qscrypt.app.Contact
import com.qscrypt.app.Identity
import com.qscrypt.app.Linked
import com.qscrypt.app.PairKeys
import com.qscrypt.app.Prefs
import com.qscrypt.app.Qr
import com.qscrypt.app.R
import com.qscrypt.app.Screen
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File

private val CARD = Regex("QSID[12]:[0-9A-Z $%*+./:-]+")

/** What a device without a camera shows to be added with a short code (see core pair.rs). */
const val PAIR_PREFIX = "QSPAIR1:"

/** The identity card inside some text (a pasted message, a .qsid file). */
fun findCard(text: String?): String? = text?.let { CARD.find(it)?.value?.trimEnd() }

/** Safety numbers in groups of five digits, as people read them aloud. */
fun groupedSafety(s: String): String = s.filter { it.isDigit() }.chunked(5).joinToString(" ")

fun cameraUri(context: Context): Uri {
    val dir = File(context.cacheDir, "camera").apply { mkdirs() }
    val f = File(dir, "qr.jpg")
    return FileProvider.getUriForFile(context, "${context.packageName}.share", f)
}

/** The photo of a QR code taken with the camera app is not kept once read. */
fun forgetCameraPhoto(context: Context) {
    File(File(context.cacheDir, "camera"), "qr.jpg").delete()
}

/** Every device's signing key of a card the engine read (several for a linked identity). */
private fun signKeysOf(j: JSONObject): List<String> = j.optJSONArray("signKeys")?.let { a -> (0 until a.length()).map { a.optString(it) } } ?: emptyList()

/** The code to type on the other device, shown once its QR code was read (never saved). */
private data class Paired(val name: String, val fingerprint: String, val code: String, val before: Contact?)

@Composable
fun ContactsScreen() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val clipboard = LocalClipboardManager.current
    var me by remember { mutableStateOf(Identity.public(context)) }
    var contacts by remember { mutableStateOf(Prefs.contacts()) }
    // Where the user is in adding a friend survives the activity being recreated
    // (opening the camera can cause it). Only public data is kept that way: never
    // a key, a code or the secret of a pairing.
    var creating by rememberSaveable { mutableStateOf(false) }
    var renamingMe by rememberSaveable { mutableStateOf(false) }
    var deletingMe by rememberSaveable { mutableStateOf(false) }
    var adding by rememberSaveable { mutableStateOf(false) }
    var scanning by rememberSaveable { mutableStateOf(false) }
    var pasting by rememberSaveable { mutableStateOf(false) }
    var showCard by rememberSaveable { mutableStateOf(false) }
    var typing by rememberSaveable { mutableStateOf(false) }
    // A card read from another device (its number feeds the key): kept in memory only.
    var gotCard by remember { mutableStateOf<JSONObject?>(null) }
    var pendingJson by rememberSaveable { mutableStateOf<String?>(null) }
    var detailFp by rememberSaveable { mutableStateOf<String?>(null) }
    var renamingFp by rememberSaveable { mutableStateOf<String?>(null) }
    var deletingFp by rememberSaveable { mutableStateOf<String?>(null) }
    var message by rememberSaveable { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf<String?>(null) }
    var paired by remember { mutableStateOf<Paired?>(null) }
    val pending = pendingJson?.let { runCatching { JSONObject(it) }.getOrNull() }
    val friendsList = contacts.filter { !it.mine }
    val detail = contacts.firstOrNull { it.fingerprint == detailFp }
    val renaming = contacts.firstOrNull { it.fingerprint == renamingFp }
    val deleting = contacts.firstOrNull { it.fingerprint == deletingFp }

    fun save(list: List<Contact>) {
        Prefs.saveContacts(list)
        contacts = list
    }

    // The QR code of a device without a camera: add it, and show the code to type there.
    fun acceptPairing(offer: String) {
        busy = "جارٍ تجهيز الرمز…"
        scope.launch {
            val r = withContext(Dispatchers.IO) { Call("pair.accept").put("offer", offer).run() }
            if (!r.ok) {
                busy = null
                message = "رمز الإضافة تالف أو ناقص. صوّره من جديد."
                return@launch
            }
            val j = r.json
            val fp = j.optString("fingerprint")
            if (fp == me?.optString("fingerprint") || fp == Linked.group(context)?.optString("fingerprint")) {
                busy = null
                message = "هذا رمزك أنت."
                return@launch
            }
            val code = j.optString("code")
            val key = withContext(Dispatchers.Default) { Call("pair.key").put("offer", offer).blob("code", code.toByteArray(Charsets.UTF_8)).bytes() }
            busy = null
            val sealed = key?.takeIf { it.size == 32 }?.let { PairKeys.seal(it) }.orEmpty()
            key?.fill(0)
            if (sealed.isEmpty()) {
                message = "تعذّر إكمال الإضافة على هذا الهاتف. أعد المحاولة."
                return@launch
            }
            val before = contacts.firstOrNull { it.fingerprint == fp }
            val c = Contact(before?.name ?: j.optString("name"), j.optString("card"), j.optString("safety"), fp, j.optString("signKey"), true, before?.added ?: System.currentTimeMillis(), signKeysOf(j), sealed)
            save(contacts.filter { it.fingerprint != fp } + c)
            paired = Paired(c.name, fp, code, before)
        }
    }

    fun consider(text: String?) {
        if (text != null && text.contains("QSC1:")) {
            val (card, why) = readCard(text.substring(text.indexOf("QSC1:")))
            if (card != null) gotCard = card else message = why
            return
        }
        if (text != null && text.contains(PAIR_PREFIX)) {
            acceptPairing(text)
            return
        }
        val card = findCard(text)
        if (card == null) {
            message = "لم يُعثر على بطاقة QsCrypt. تأكد أن الصورة واضحة ورمز QR كامل فيها، أو الصق نص البطاقة كما وصلك."
            return
        }
        val r = Call("id.parseCard").put("card", card).run()
        if (!r.ok) {
            message = "رمز الهوية تالف أو ناقص."
            return
        }
        if (r.json.optString("fingerprint") == me?.optString("fingerprint") || r.json.optString("fingerprint") == Linked.group(context)?.optString("fingerprint")) {
            message = "هذه هويتك أنت."
            return
        }
        pendingJson = r.json.toString()
    }

    fun decodeImage(uri: Uri, photo: Boolean = false) {
        scope.launch {
            val text = withContext(Dispatchers.IO) {
                Qr.decode(context, uri).also { if (photo) forgetCameraPhoto(context) }
            }
            consider(text)
        }
    }

    val camera = rememberLauncherForActivityResult(ActivityResultContracts.TakePicture()) { ok ->
        if (ok) decodeImage(cameraUri(context), photo = true) else forgetCameraPhoto(context)
    }
    val gallery = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri -> uri?.let { decodeImage(it) } }
    val file = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri ?: return@rememberLauncherForActivityResult
        scope.launch {
            val text = withContext(Dispatchers.IO) {
                runCatching {
                    context.contentResolver.openInputStream(uri)?.use { input ->
                        val buf = ByteArray(65536)
                        var n = 0
                        while (n < buf.size) {
                            val r = input.read(buf, n, buf.size - n)
                            if (r < 0) break
                            n += r
                        }
                        String(buf, 0, n, Charsets.UTF_8)
                    }
                }.getOrNull()
            }
            consider(text)
        }
    }

    // My card as a file in a folder of my choice: a flash drive (OTG), Downloads…
    val saveCardFile = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        uri ?: return@rememberLauncherForActivityResult
        val card = myCardText(context) ?: return@rememberLauncherForActivityResult
        scope.launch {
            val ok = withContext(Dispatchers.IO) {
                runCatching { context.contentResolver.openOutputStream(uri, "wt")?.use { it.write((card + "\n").toByteArray(Charsets.UTF_8)) } != null }.getOrDefault(false)
            }
            Toast.makeText(context, if (ok) "حُفظ ملف بطاقتك" else "تعذّر الحفظ", Toast.LENGTH_SHORT).show()
        }
    }

    // The phone's own camera app: when the camera permission is refused here.
    fun systemCamera() {
        AppState.pickerOpen = true
        runCatching { camera.launch(cameraUri(context)) }.onFailure { message = "لا يوجد تطبيق كاميرا." }
    }

    Column(Modifier.fillMaxSize()) {
        Column(Modifier.weight(1f).verticalScroll(rememberScrollState()).padding(horizontal = 20.dp)) {
            Gap(20.dp)
            Text("جهات الاتصال", style = T.display.copy(lineHeight = 36.sp))
            Gap(4.dp)
            Text("شفّر لأصدقائك ملفات لا يفتحها غيرهم، دون تبادل كلمات مرور", style = T.small)
            Gap(14.dp)
            QsCard(onClick = { AppState.push(Screen.Message) }) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Tile(R.drawable.ic_lock, Qs.brass, size = 40.dp, radius = 12.dp, iconSize = 20.dp)
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text("رسالة سرية برمز QR", style = T.item)
                        Text("اكتب لصديق، أو اقرأ رسالة وصلتك، بالتصوير فقط", style = T.small)
                    }
                    QsIcon(R.drawable.ic_chev, Qs.muted, 18.dp)
                }
            }
            Gap(10.dp)
            QsCard(onClick = { AppState.push(Screen.Link) }) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Tile(R.drawable.ic_switch, Qs.mint, size = 40.dp, radius = 12.dp, iconSize = 20.dp)
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        val linked = remember { Linked.group(context) }
                        val mine = contacts.filter { it.mine }
                        Text("ربط أجهزتي", style = T.item)
                        Text(
                            when {
                                mine.isNotEmpty() -> "مربوط مع " + mine.joinToString("، ") { "«${it.name}»" }
                                linked != null -> "مربوط مع «${linked.optString("other").ifEmpty { "الحاسوب" }}»"
                                else -> "الهاتف والحاسوب كجهاز واحد: صوّر بطاقة الحاسوب واكتب رقماً"
                            },
                            style = T.small,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    QsIcon(R.drawable.ic_chev, Qs.muted, 18.dp)
                }
            }
            Gap(20.dp)
            SectionLabel("بطاقتي")
            Gap(8.dp)
            val my = me
            if (my == null) {
                QsCard(glow = true) {
                    Column {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Tile(R.drawable.ic_key, Qs.brass, size = 46.dp, radius = 15.dp)
                            Spacer(Modifier.width(12.dp))
                            Column(Modifier.weight(1f)) {
                                Text("أنشئ بطاقتك", style = T.itemLarge)
                                Text("اسمك ومفاتيحك (X25519 وML-KEM-768 وتوقيع Ed25519)، تُحفظ مشفّرة بعتاد الهاتف", style = T.small)
                            }
                        }
                        Gap(12.dp)
                        PrimaryButton("إنشاء بطاقتي", icon = R.drawable.ic_plus) { creating = true }
                        Gap(8.dp)
                        SecondaryButton("اعرض بطاقة لإضافتي الآن", icon = R.drawable.ic_image) { showCard = true }
                    }
                }
            } else {
                QsCard {
                    Column {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Tile(R.drawable.ic_key, Qs.brass, size = 46.dp, radius = 15.dp)
                            Spacer(Modifier.width(12.dp))
                            Column(Modifier.weight(1f)) {
                                Text(my.optString("name"), style = T.itemLarge, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                Text("رقم الأمان: " + groupedSafety(my.optString("safety")).take(17) + "…", style = T.mono.copy(fontSize = 12.sp))
                            }
                            IconBtn(R.drawable.ic_edit, "تغيير الاسم", tint = Qs.muted) { renamingMe = true }
                        }
                        Gap(12.dp)
                        PrimaryButton("اعرض بطاقتي", icon = R.drawable.ic_image) { showCard = true }
                        Gap(8.dp)
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            SecondaryButton("أرسل ملفها", modifier = Modifier.weight(1f), icon = R.drawable.ic_share) {
                                if (!shareCardFile(context)) message = "تعذّر تجهيز ملف بطاقتك."
                            }
                            SecondaryButton("احفظ ملفها", modifier = Modifier.weight(1f), icon = R.drawable.ic_download) {
                                AppState.pickerOpen = true
                                saveCardFile.launch(cardFileName(my.optString("name")))
                            }
                        }
                        Gap(6.dp)
                        Text("الملف يُرسل بالبلوتوث أو أي تطبيق، أو يُحفظ على فلاشة: من يفتحه بـ QsCrypt يضيفك.", style = T.small)
                        Text(
                            "حذف هويتي من هذا الهاتف",
                            style = T.small.copy(color = Qs.coral),
                            modifier = Modifier.clickable { deletingMe = true }.padding(top = 12.dp, bottom = 2.dp),
                        )
                    }
                }
            }
            Gap(22.dp)
            SectionLabel("أصدقائي", count = friendsList.size.takeIf { it > 0 }?.toString())
            Gap(8.dp)
            PrimaryButton("أضف صديقاً", icon = R.drawable.ic_plus) { adding = true }
            Gap(12.dp)
            if (friendsList.isEmpty()) {
                Text("لا أصدقاء بعد. اطلب من صديقك أن يعرض «بطاقتي» على جهازه، وصوّرها من «أضف صديقاً»، أو اكتب أرقامها.", style = T.body.copy(color = Qs.muted))
            }
            friendsList.sortedBy { it.name }.forEach { c ->
                Row(
                    Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).clickable { detailFp = c.fingerprint }.padding(vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Tile(R.drawable.ic_users, if (c.verified) Qs.mint else Qs.muted, size = 42.dp, radius = 14.dp, iconSize = 21.dp)
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(c.name, style = T.item, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        if (c.pairOnly) Text("أُضيف بالبطاقة وجهاً لوجه", style = T.small) else Text(groupedSafety(c.safety).take(17) + "…", style = T.mono)
                    }
                    if (c.verified) Tag("تم التحقق", TagKind.Mint) else Tag("لم يُتحقق", TagKind.Outline)
                }
            }
            Gap(18.dp)
            Note("الأقوى: وجهاً لوجه، تصوّر بطاقته (أو تكتب أرقامها) ثم يكتب هو الرقم الذي يظهر لك. وإن وصلك ملف بطاقته برسالة، فقارن «رقم الأمان» معه بمكالمة.", icon = R.drawable.ic_shield)
            Gap(24.dp)
        }
        BottomNav(Screen.Contacts)
    }

    if (creating) {
        InputDialog("هويتك", "", "إنشاء", placeholder = "اسمك كما يراه أصدقاؤك", onConfirm = { name ->
            creating = false
            if (name.isNotBlank()) {
                scope.launch {
                    val ok = withContext(Dispatchers.IO) { Identity.create(context, name.trim().take(40)) }
                    me = Identity.public(context)
                    if (!ok) message = "تعذّر إنشاء الهوية على هذا الهاتف."
                }
            }
        }, onDismiss = { creating = false })
    }
    if (renamingMe) {
        InputDialog("تغيير اسمي", me?.optString("name").orEmpty(), "حفظ", onConfirm = { name ->
            renamingMe = false
            if (name.isNotBlank() && Identity.rename(context, name.trim().take(40))) me = Identity.public(context)
        }, onDismiss = { renamingMe = false })
    }
    if (adding) {
        AlertDialog(
            onDismissRequest = { adding = false },
            containerColor = Qs.surface,
            title = { Text("أضف صديقاً", style = T.title) },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    CardOption(R.drawable.ic_camera, "صوّر بطاقته", "اطلب منه فتح «بطاقتي» على جهازه، وصوّرها") {
                        adding = false
                        scanning = true
                    }
                    CardOption(R.drawable.ic_key, "اكتب رقم بطاقته", "بلا كاميرا: الأرقام الاثنا عشر تحت بطاقته") {
                        adding = false
                        typing = true
                    }
                    CardOption(R.drawable.ic_image, "اعرض بطاقتي ليصوّرها هو", "ثم تكتب الرقم الذي يظهر عنده") {
                        adding = false
                        showCard = true
                    }
                    CardOption(R.drawable.ic_file, "افتح ملف بطاقته", "وصلك بالبلوتوث أو على فلاشة أو برسالة (\u2066.qsid\u2069)") {
                        adding = false
                        AppState.pickerOpen = true
                        file.launch(arrayOf("*/*"))
                    }
                    CardOption(R.drawable.ic_folder, "صورة بطاقته من المعرض", "لقطة شاشة أو صورة فيها رمز QR") {
                        adding = false
                        AppState.pickerOpen = true
                        gallery.launch("image/*")
                    }
                    CardOption(R.drawable.ic_doc, "لصق نص البطاقة", "إن وصلتك برسالة تبدأ بـ QSID") {
                        adding = false
                        pasting = true
                    }
                }
            },
            confirmButton = { TextButton(onClick = { adding = false }) { Text("إلغاء", style = T.button.copy(color = Qs.muted, fontSize = 15.sp)) } },
        )
    }
    if (scanning) {
        QrScanner(
            title = "صوّر بطاقة صديقك",
            hint = "وجّه الكاميرا إلى بطاقته على جهازه («بطاقتي»). يكفي أن يظهر الرمز كاملاً.",
            accept = { it.contains("QSC1:") || it.contains("QSID1:") || it.contains("QSID2:") || it.contains(PAIR_PREFIX) },
            onResult = { text ->
                scanning = false
                consider(text)
            },
            onDismiss = { scanning = false },
            onSystemCamera = {
                scanning = false
                systemCamera()
            },
        )
    }
    if (showCard) {
        MyCardDialog(
            kind = "friend",
            onAdded = { c ->
                showCard = false
                save(contacts + c)
                Toast.makeText(context, "أُضيف ${c.name}", Toast.LENGTH_SHORT).show()
            },
            onDismiss = { showCard = false },
        )
    }
    if (typing) {
        TypeCardDialog(
            kind = "friend",
            onCard = { card ->
                typing = false
                gotCard = card
            },
            onDismiss = { typing = false },
        )
    }
    gotCard?.let { card ->
        ReplyDialog(
            card = card,
            onSaved = { c ->
                gotCard = null
                save(contacts + c)
                Toast.makeText(context, if (c.mine) "رُبط ${c.name}" else "أُضيف ${c.name}", Toast.LENGTH_SHORT).show()
            },
            onDismiss = { gotCard = null },
        )
    }
    if (pasting) {
        val clip = clipboard.getText()?.text
        InputDialog("لصق الهوية", findCard(clip) ?: "", "إضافة", placeholder = "QSID1:…", onConfirm = { text ->
            pasting = false
            consider(text)
        }, onDismiss = { pasting = false })
    }
    busy?.let { ProgressDialog(it, null) }
    paired?.let { p ->
        AlertDialog(
            onDismissRequest = {},
            containerColor = Qs.surface,
            title = { Text("اكتب هذا الرمز على جهاز ${p.name}", style = T.title) },
            text = {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Box(Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(Qs.base).padding(vertical = 18.dp), contentAlignment = Alignment.Center) {
                        Text(p.code, style = T.monoLarge.copy(fontSize = 30.sp, lineHeight = 38.sp, letterSpacing = 3.sp, color = Qs.brass))
                    }
                    Gap(12.dp)
                    Text(
                        "أُضيف ${p.name} إلى جهات اتصالك. يكتب هذا الرمز في «إضافة بلا كاميرا» على جهازه، فيستطيع كل منكما تشفير الملفات والرسائل للآخر.",
                        style = T.body.copy(color = Qs.muted, fontSize = 13.5.sp),
                    )
                }
            },
            confirmButton = { TextButton(onClick = { paired = null }) { Text("كتبه، تم", style = T.button.copy(color = Qs.brass, fontSize = 15.sp)) } },
            dismissButton = {
                TextButton(onClick = {
                    save(contacts.filter { it.fingerprint != p.fingerprint } + listOfNotNull(p.before))
                    paired = null
                }) { Text("تراجع", style = T.button.copy(color = Qs.muted, fontSize = 15.sp)) }
            },
        )
    }
    pending?.let { p ->
        val existing = contacts.firstOrNull { it.fingerprint == p.optString("fingerprint") }
        AlertDialog(
            onDismissRequest = { pendingJson = null },
            containerColor = Qs.surface,
            title = { Text(if (existing != null) "تحديث ${existing.name}؟" else "إضافة ${p.optString("name")}؟", style = T.title) },
            text = {
                Column {
                    Text("قارن رقم الأمان مع ما يظهر على هاتف صديقك في «هويتي ← رمز QR». إن تطابق، فالهوية له فعلاً.", style = T.body.copy(color = Qs.muted, fontSize = 13.5.sp))
                    Gap(12.dp)
                    Box(Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(Qs.base).padding(12.dp)) {
                        Text(groupedSafety(p.optString("safety")), style = T.monoLarge.copy(lineHeight = 22.sp), textAlign = TextAlign.Center, modifier = Modifier.fillMaxWidth())
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    val c = Contact(p.optString("name"), p.optString("card"), p.optString("safety"), p.optString("fingerprint"), p.optString("signKey"), false, System.currentTimeMillis(), signKeysOf(p))
                    // Keeps the key of an earlier pairing with the same device.
                    save(contacts.filter { it.fingerprint != c.fingerprint } + c.copy(name = existing?.name ?: c.name, pair = existing?.pair.orEmpty()))
                    pendingJson = null
                    Toast.makeText(context, "أُضيف ${c.name}", Toast.LENGTH_SHORT).show()
                }) { Text("تطابق، أضف", style = T.button.copy(color = Qs.brass, fontSize = 15.sp)) }
            },
            dismissButton = { TextButton(onClick = { pendingJson = null }) { Text("إلغاء", style = T.button.copy(color = Qs.muted, fontSize = 15.sp)) } },
        )
    }
    detail?.let { c ->
        AlertDialog(
            onDismissRequest = { detailFp = null },
            containerColor = Qs.surface,
            title = { Text(c.name, style = T.title) },
            text = {
                Column {
                    if (c.pairOnly) {
                        Text("أُضيف بالبطاقة وجهاً لوجه. تُشفَّر له الملفات والرسائل بمفتاح لا يعرفه إلا جهازاكما.", style = T.body.copy(color = Qs.muted, fontSize = 13.5.sp))
                    } else {
                        Text("رقم الأمان", style = T.label)
                        Gap(6.dp)
                        Box(Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(Qs.base).padding(12.dp)) {
                            Text(groupedSafety(c.safety), style = T.monoLarge.copy(lineHeight = 22.sp), textAlign = TextAlign.Center, modifier = Modifier.fillMaxWidth())
                        }
                        Gap(10.dp)
                        Text(if (c.verified) "قارنته معه ووجدته مطابقاً." else "قارنه مع صديقك وجهاً لوجه أو بمكالمة، ثم علّمه كمتحقَّق منه.", style = T.small)
                        if (c.pair.isNotEmpty()) {
                            Gap(6.dp)
                            Text("أُضيف أيضاً بالبطاقة: بينكما مفتاح لا يعرفه غيركما.", style = T.small)
                        }
                    }
                    Gap(14.dp)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        if (!c.pairOnly) {
                            SecondaryButton(if (c.verified) "إلغاء التحقق" else "تم التحقق", modifier = Modifier.weight(1f), icon = R.drawable.ic_check, color = Qs.mint) {
                                save(contacts.map { if (it.fingerprint == c.fingerprint) it.copy(verified = !c.verified) else it })
                                detailFp = null
                            }
                        }
                        SecondaryButton("الاسم", modifier = Modifier.weight(1f), icon = R.drawable.ic_edit) {
                            renamingFp = c.fingerprint
                            detailFp = null
                        }
                    }
                    Gap(8.dp)
                    SecondaryButton("حذف", icon = R.drawable.ic_trash, color = Qs.coral) {
                        deletingFp = c.fingerprint
                        detailFp = null
                    }
                }
            },
            confirmButton = { TextButton(onClick = { detailFp = null }) { Text("إغلاق", style = T.button.copy(color = Qs.brass, fontSize = 15.sp)) } },
        )
    }
    renaming?.let { c ->
        InputDialog("اسم جهة الاتصال", c.name, "حفظ", onConfirm = { name ->
            renamingFp = null
            if (name.isNotBlank()) save(contacts.map { if (it.fingerprint == c.fingerprint) it.copy(name = name.trim().take(40)) else it })
        }, onDismiss = { renamingFp = null })
    }
    deleting?.let { c ->
        DangerConfirm("حذف ${c.name}؟", "لن تستطيع تشفير ملفات له حتى تضيفه من جديد. الملفات التي شفّرتها له سابقاً تبقى قابلة للفتح عنده.", "حذف", {
            save(contacts.filter { it.fingerprint != c.fingerprint })
            deletingFp = null
        }, { deletingFp = null })
    }
    if (deletingMe) {
        DangerConfirm("حذف هويتي؟", "سيُحذف مفتاحك الخاص من هذا الهاتف نهائياً: لن تفتح الملفات المرسلة لهويتك، ولن تستطيع التوقيع باسمك.", "احذف", {
            Identity.delete(context)
            me = null
            deletingMe = false
        }, { deletingMe = false })
    }
    message?.let { m -> QsAlert("QsCrypt", m, "حسناً", { message = null }, { message = null }, dismiss = null) }
}
