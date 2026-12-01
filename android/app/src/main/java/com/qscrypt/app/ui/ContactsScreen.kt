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

private fun shareCard(context: Context, me: JSONObject) {
    val card = Linked.myCard(context) ?: me.optString("card")
    val text = "هويتي على QsCrypt (${me.optString("name")}):\n$card"
    val send = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, text)
    AppState.pickerOpen = true
    context.startActivity(Intent.createChooser(send, "مشاركة هويتي"))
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
    var showQr by rememberSaveable { mutableStateOf(false) }
    var adding by rememberSaveable { mutableStateOf(false) }
    var scanning by rememberSaveable { mutableStateOf(false) }
    var pasting by rememberSaveable { mutableStateOf(false) }
    var offering by rememberSaveable { mutableStateOf(false) }
    var pendingJson by rememberSaveable { mutableStateOf<String?>(null) }
    var detailFp by rememberSaveable { mutableStateOf<String?>(null) }
    var renamingFp by rememberSaveable { mutableStateOf<String?>(null) }
    var deletingFp by rememberSaveable { mutableStateOf<String?>(null) }
    var message by rememberSaveable { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf<String?>(null) }
    var paired by remember { mutableStateOf<Paired?>(null) }
    val pending = pendingJson?.let { runCatching { JSONObject(it) }.getOrNull() }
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
        if (text != null && text.contains(PAIR_PREFIX)) {
            acceptPairing(text)
            return
        }
        val card = findCard(text)
        if (card == null) {
            message = "لم يُعثر على رمز هوية QsCrypt. تأكد أن الصورة واضحة ورمز QR كامل فيها، أو الصق نص الهوية كما وصلك."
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
                        Text("ربط الحاسوب", style = T.item)
                        Text(if (linked != null) "مربوط مع «${linked.optString("other").ifEmpty { "الحاسوب" }}»" else "هوية واحدة على الهاتف والحاسوب، وجهات اتصال مشتركة", style = T.small)
                    }
                    QsIcon(R.drawable.ic_chev, Qs.muted, 18.dp)
                }
            }
            Gap(20.dp)
            SectionLabel("هويتي")
            Gap(8.dp)
            val my = me
            if (my == null) {
                QsCard(glow = true) {
                    Column {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Tile(R.drawable.ic_key, Qs.brass, size = 46.dp, radius = 15.dp)
                            Spacer(Modifier.width(12.dp))
                            Column(Modifier.weight(1f)) {
                                Text("أنشئ هويتك", style = T.itemLarge)
                                Text("مفتاحان (X25519 وML-KEM-768) وتوقيع Ed25519، تُحفظ مشفّرة بعتاد الهاتف", style = T.small)
                            }
                        }
                        Gap(12.dp)
                        PrimaryButton("إنشاء هويتي", icon = R.drawable.ic_plus) { creating = true }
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
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            SecondaryButton("رمز QR", modifier = Modifier.weight(1f), icon = R.drawable.ic_image) { showQr = true }
                            SecondaryButton("مشاركة", modifier = Modifier.weight(1f), icon = R.drawable.ic_share) { shareCard(context, my) }
                        }
                        Text(
                            "حذف هويتي من هذا الهاتف",
                            style = T.small.copy(color = Qs.coral),
                            modifier = Modifier.clickable { deletingMe = true }.padding(top = 12.dp, bottom = 2.dp),
                        )
                    }
                }
            }
            Gap(22.dp)
            SectionLabel("أصدقائي", count = contacts.size.takeIf { it > 0 }?.toString())
            Gap(8.dp)
            PrimaryButton("أضف جهة اتصال", icon = R.drawable.ic_plus) { adding = true }
            Gap(12.dp)
            if (contacts.isEmpty()) {
                Text("لا توجد جهات اتصال بعد. اطلب من صديقك فتح «جهات الاتصال» وعرض رمز QR الخاص به، ثم صوّره من هنا.", style = T.body.copy(color = Qs.muted))
            }
            contacts.sortedBy { it.name }.forEach { c ->
                Row(
                    Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).clickable { detailFp = c.fingerprint }.padding(vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Tile(R.drawable.ic_users, if (c.verified) Qs.mint else Qs.muted, size = 42.dp, radius = 14.dp, iconSize = 21.dp)
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(c.name, style = T.item, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        if (c.pairOnly) Text("أُضيف برمز قصير", style = T.small) else Text(groupedSafety(c.safety).take(17) + "…", style = T.mono)
                    }
                    if (c.verified) Tag("تم التحقق", TagKind.Mint) else Tag("لم يُتحقق", TagKind.Outline)
                }
            }
            Gap(18.dp)
            Note("أضف صديقك وجهاً لوجه بتصوير رمزه، أو قارن «رقم الأمان» معه بمكالمة إن وصلتك هويته برسالة. هكذا تتأكد أن أحداً لم يستبدلها.", icon = R.drawable.ic_shield)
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
    if (showQr) {
        val my = me
        if (my != null) {
            val shared = remember { Linked.myCard(context) ?: my.optString("card") }
            val bitmap = remember(shared) { Qr.encode(shared, 1200).asImageBitmap() }
            AlertDialog(
                onDismissRequest = { showQr = false },
                containerColor = Qs.surface,
                title = { Text(my.optString("name"), style = T.title) },
                text = {
                    // A dense code: full brightness and every pixel help the other phone read it.
                    KeepScreenBright()
                    Column(Modifier.verticalScroll(rememberScrollState()), horizontalAlignment = Alignment.CenterHorizontally) {
                        Box(Modifier.fillMaxWidth().aspectRatio(1f).clip(RoundedCornerShape(12.dp)).background(Color.White).padding(6.dp)) {
                            Image(bitmap, "رمز QR لهويتي", Modifier.fillMaxSize(), filterQuality = FilterQuality.None)
                        }
                        Gap(12.dp)
                        Text("دع صديقك يصوّره من «أضف جهة اتصال» ← «تصوير رمز QR». إن تعذّرت القراءة فقرّب الهاتفين ثم باعدهما ببطء.", style = T.small, textAlign = TextAlign.Center)
                        Gap(10.dp)
                        Text("رقم الأمان", style = T.label)
                        Text(groupedSafety(my.optString("safety")), style = T.monoLarge.copy(lineHeight = 22.sp), textAlign = TextAlign.Center)
                    }
                },
                confirmButton = { TextButton(onClick = { showQr = false }) { Text("تم", style = T.button.copy(color = Qs.brass, fontSize = 15.sp)) } },
            )
        }
    }
    if (adding) {
        AlertDialog(
            onDismissRequest = { adding = false },
            containerColor = Qs.surface,
            title = { Text("أضف جهة اتصال", style = T.title) },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    AddOption(R.drawable.ic_camera, "تصوير رمز QR", "يقرأ رمز صديقك مباشرة بكاميرا الهاتف") {
                        adding = false
                        scanning = true
                    }
                    AddOption(R.drawable.ic_folder, "صورة من المعرض", "لقطة شاشة أو صورة فيها الرمز") {
                        adding = false
                        AppState.pickerOpen = true
                        gallery.launch("image/*")
                    }
                    AddOption(R.drawable.ic_doc, "لصق نص الهوية", "إن وصلتك برسالة تبدأ بـ QSID1:") {
                        adding = false
                        pasting = true
                    }
                    AddOption(R.drawable.ic_file, "من ملف", "ملف نصي فيه الهوية") {
                        adding = false
                        AppState.pickerOpen = true
                        file.launch(arrayOf("*/*"))
                    }
                    AddOption(R.drawable.ic_key, "إضافة بلا كاميرا", "لهذا الجهاز إن لم تكن له كاميرا: يصوّر صديقك رمزك، ثم تكتب الرمز القصير الذي يظهر عنده") {
                        adding = false
                        if (me == null) message = "أنشئ هويتك أولاً من «هويتي»: رمز الإضافة يحملها." else offering = true
                    }
                }
            },
            confirmButton = { TextButton(onClick = { adding = false }) { Text("إلغاء", style = T.button.copy(color = Qs.muted, fontSize = 15.sp)) } },
        )
    }
    if (scanning) {
        QrScanner(
            title = "صوّر رمز صديقك",
            hint = "وجّه الكاميرا إلى رمز QR على جهاز صديقك: هويته، أو رمز «إضافة بلا كاميرا».",
            accept = { it.contains("QSID1:") || it.contains("QSID2:") || it.contains(PAIR_PREFIX) },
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
    if (offering) {
        PairOfferDialog(
            onAdded = { c ->
                offering = false
                save(contacts + c)
                Toast.makeText(context, "أُضيف ${c.name}", Toast.LENGTH_SHORT).show()
            },
            onDismiss = { offering = false },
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
                        Text("أُضيف إلى هذا الجهاز برمز قصير ظهر على جواله. تُشفَّر له الملفات والرسائل بمفتاح لا يعرفه إلا جهازاكما.", style = T.body.copy(color = Qs.muted, fontSize = 13.5.sp))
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
                            Text("مربوط أيضاً برمز قصير: يفتح هذا الهاتف ما يرسله إليك جهازه الذي بلا كاميرا.", style = T.small)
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

/**
 * "Add without a camera", on the device that has none: it shows a QR code
 * for the friend's phone, then takes the short code that appears there. The
 * QR code holds a fresh secret, so it lives only while this window is open.
 */
@Composable
private fun PairOfferDialog(onAdded: (Contact) -> Unit, onDismiss: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val offer by produceState<String?>(null) {
        value = withContext(Dispatchers.IO) {
            val card = Linked.myCard(context).orEmpty()
            // "" when it could not be made (null while it is being made).
            Call("pair.offer").put("card", card).blob("identity", Identity.secret(context)).run().takeIf { it.ok }?.json?.optString("text").orEmpty()
        }
    }
    var code by remember { mutableStateOf("") }
    var name by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    var working by remember { mutableStateOf(false) }
    Dialog(onDismissRequest = { if (!working) onDismiss() }, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        KeepScreenBright()
        Column(Modifier.fillMaxSize().background(Qs.base).verticalScroll(rememberScrollState()).padding(horizontal = 20.dp)) {
            Gap(12.dp)
            TopBar("إضافة بلا كاميرا", onBack = { if (!working) onDismiss() })
            Gap(4.dp)
            Text("١. يفتح صديقك على جواله «جهات الاتصال» ← «أضف جهة اتصال» ← «تصوير رمز QR»، ويصوّر هذا الرمز.", style = T.body)
            Gap(10.dp)
            Box(
                Modifier.fillMaxWidth().aspectRatio(1f).clip(RoundedCornerShape(12.dp)).background(Color.White).padding(6.dp),
                contentAlignment = Alignment.Center,
            ) {
                val o = offer
                if (o == null) {
                    CircularProgressIndicator(color = Qs.brass, strokeWidth = 2.dp, modifier = Modifier.size(28.dp))
                } else if (o.isEmpty()) {
                    Text("تعذّر تجهيز رمز الإضافة على هذا الجهاز.", style = T.body.copy(color = Color.Black), textAlign = TextAlign.Center)
                } else {
                    val bitmap = remember(o) { Qr.encode(o, 1200).asImageBitmap() }
                    Image(bitmap, "رمز الإضافة", Modifier.fillMaxSize(), filterQuality = FilterQuality.None)
                }
            }
            Gap(16.dp)
            Text("٢. اكتب الرمز القصير الذي يظهر على جواله، واسمه:", style = T.body)
            Gap(8.dp)
            QsField(
                value = code,
                onValueChange = { v ->
                    code = v.uppercase().filter { it.isLetterOrDigit() || it == '-' || it == ' ' }.take(12)
                    error = null
                },
                placeholder = "مثل K7MP-Q4XR",
                keyboardType = KeyboardType.Ascii,
                highlighted = true,
                textStyle = T.monoLarge.copy(fontSize = 18.sp),
            )
            Gap(8.dp)
            QsField(value = name, onValueChange = { name = it.take(40) }, placeholder = "اسم صديقك")
            error?.let {
                Gap(8.dp)
                Text(it, style = T.small.copy(color = Qs.coral))
            }
            Gap(14.dp)
            PrimaryButton(
                if (working) "جارٍ الإضافة…" else "إضافة",
                icon = R.drawable.ic_plus,
                enabled = !working && !offer.isNullOrEmpty() && name.isNotBlank() && code.count { it.isLetterOrDigit() } >= 8,
            ) {
                val o = offer?.takeIf { it.isNotEmpty() } ?: return@PrimaryButton
                val typed = code
                working = true
                error = null
                scope.launch {
                    val valid = withContext(Dispatchers.IO) { Call("pair.check").put("offer", o).blob("code", typed.toByteArray(Charsets.UTF_8)).run().ok }
                    if (!valid) {
                        working = false
                        error = "هذا الرمز غير صحيح. اكتبه كما يظهر على جوال صديقك."
                        return@launch
                    }
                    val key = withContext(Dispatchers.Default) { Call("pair.key").put("offer", o).blob("code", typed.toByteArray(Charsets.UTF_8)).bytes() }
                    working = false
                    val sealed = key?.takeIf { it.size == 32 }?.let { PairKeys.seal(it) }.orEmpty()
                    key?.fill(0)
                    if (sealed.isEmpty()) {
                        error = "تعذّر حفظ الإضافة على هذا الجهاز."
                        return@launch
                    }
                    onAdded(Contact(name.trim().take(40), "", "", PairKeys.newFingerprint(), "", true, System.currentTimeMillis(), pair = sealed))
                }
            }
            Gap(12.dp)
            Note("الرمز القصير يعمل مع هذا الرمز المعروض فقط. إن أغلقت هذه النافذة يتغيّر، فيصوّره صديقك من جديد.", icon = R.drawable.ic_shield)
            Gap(24.dp)
        }
    }
}

@Composable
private fun AddOption(icon: Int, title: String, sub: String, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(Qs.surface2).clickable(onClick = onClick).padding(12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        QsIcon(icon, Qs.brass, 22.dp)
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(title, style = T.item)
            Text(sub, style = T.small)
        }
    }
}
