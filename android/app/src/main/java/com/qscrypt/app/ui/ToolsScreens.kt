package com.qscrypt.app.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.qscrypt.app.AppState
import com.qscrypt.app.Call
import com.qscrypt.app.Contact
import com.qscrypt.app.Identity
import com.qscrypt.app.Prefs
import com.qscrypt.app.Progress
import com.qscrypt.app.Qr
import com.qscrypt.app.R
import com.qscrypt.app.Reply
import com.qscrypt.app.Saf
import com.qscrypt.app.Screen
import com.qscrypt.app.humanSize
import com.qscrypt.app.asRecipient
import com.qscrypt.app.canOpenAsRecipient
import com.qscrypt.app.recipients
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

// ------------------------------------------------------------------ files shared from other apps

/** Where files shared to QsCrypt go: into an open vault, or encrypted as QsCrypt files. */
@Composable
fun ShareInScreen() {
    val context = LocalContext.current
    val docs = remember(AppState.shared) { AppState.shared.map { Saf.meta(context, it) } }
    if (AppState.shared.isEmpty()) {
        androidx.compose.runtime.LaunchedEffect(Unit) { AppState.pop() }
        return
    }
    var sharedCard by androidx.compose.runtime.saveable.rememberSaveable { mutableStateOf<String?>(null) }
    var shareMessage by androidx.compose.runtime.saveable.rememberSaveable { mutableStateOf<String?>(null) }
    sharedCard?.let { json ->
        val p = remember(json) { JSONObject(json) }
        QsAlert(
            title = "إضافة ${p.optString("name")}؟",
            text = "رقم الأمان:\n${groupedSafety(p.optString("safety"))}\n\nقارنه مع صديقك (في «بطاقتي» عنده) وجهاً لوجه أو بمكالمة. إن تطابق، فالبطاقة له فعلاً.",
            confirm = "أضف",
            onConfirm = {
                val keys = p.optJSONArray("signKeys")?.let { a -> (0 until a.length()).map { a.optString(it) } } ?: emptyList()
                val c = Contact(p.optString("name"), p.optString("card"), p.optString("safety"), p.optString("fingerprint"), p.optString("signKey"), false, System.currentTimeMillis(), keys)
                val list = Prefs.contacts()
                val old = list.firstOrNull { it.fingerprint == c.fingerprint }
                Prefs.saveContacts(list.filter { it.fingerprint != c.fingerprint } + c.copy(name = old?.name ?: c.name, pair = old?.pair.orEmpty(), verified = old?.verified ?: false))
                sharedCard = null
                AppState.shared = emptyList()
                android.widget.Toast.makeText(context, "أُضيف ${c.name}", android.widget.Toast.LENGTH_SHORT).show()
            },
            onDismiss = { sharedCard = null },
        )
    }
    shareMessage?.let { m ->
        QsAlert("QsCrypt", m, "حسناً", {
            shareMessage = null
            AppState.shared = emptyList()
        }, { shareMessage = null }, dismiss = null)
    }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp)) {
        Gap(20.dp)
        TopBar("ملفات مشتركة", onBack = {
            AppState.shared = emptyList()
            AppState.pop()
        })
        Gap(12.dp)
        QsCard {
            Column {
                docs.take(6).forEach { m ->
                    Row(Modifier.fillMaxWidth().padding(vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                        QsIcon(R.drawable.ic_file, Qs.ivory, 18.dp)
                        Spacer(Modifier.width(10.dp))
                        Text(m.name, style = T.item, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                        Text(humanSize(m.size), style = T.mono)
                    }
                }
                if (docs.size > 6) Text("و${docs.size - 6} ملفات أخرى", style = T.small)
            }
        }
        // A friend's card file (.qsid, by Bluetooth or a flash drive), or contacts from my linked device.
        val one = docs.singleOrNull()
        val uri = AppState.shared.singleOrNull()
        if (one != null && uri != null && one.name.endsWith(".qsid", ignoreCase = true) && one.size in 1..65_536) {
            Gap(14.dp)
            QsCard(glow = true, onClick = {
                val text = runCatching { context.contentResolver.openInputStream(uri)?.use { String(it.readBytes(), Charsets.UTF_8) } }.getOrNull()
                val card = findCard(text)
                val r = card?.let { Call("id.parseCard").put("card", it).run() }
                when {
                    r == null || !r.ok -> shareMessage = "ملف البطاقة تالف أو ناقص."
                    r.json.optString("fingerprint") == com.qscrypt.app.Identity.public(context)?.optString("fingerprint") -> shareMessage = "هذه بطاقتك أنت."
                    else -> sharedCard = r.json.toString()
                }
            }) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Tile(R.drawable.ic_users, Qs.brass, size = 40.dp, radius = 12.dp, iconSize = 20.dp)
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text("بطاقة صديق", style = T.item)
                        Text("أضف صاحبها إلى أصدقائك", style = T.small)
                    }
                    QsIcon(R.drawable.ic_chev, Qs.muted, 18.dp)
                }
            }
        }
        if (one != null && uri != null && one.name.startsWith("جهات-الاتصال") && one.name.endsWith(".qsc") && com.qscrypt.app.myDevices().isNotEmpty()) {
            Gap(14.dp)
            QsCard(glow = true, onClick = { shareMessage = importContacts(context, uri) }) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Tile(R.drawable.ic_switch, Qs.mint, size = 40.dp, radius = 12.dp, iconSize = 20.dp)
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text("جهات اتصال من جهازك", style = T.item)
                        Text("أضفها إلى هذا الهاتف", style = T.small)
                    }
                    QsIcon(R.drawable.ic_chev, Qs.muted, 18.dp)
                }
            }
        }
        Gap(18.dp)
        val writable = AppState.sessions.filter { !it.info.readOnly }
        SectionLabel("أضفها إلى خزنة")
        Gap(8.dp)
        if (writable.isEmpty()) {
            Note("لا توجد خزنة مفتوحة. افتح خزنة من الرئيسية ثم عد إلى هنا، أو شفّرها كملفات QsCrypt.", icon = R.drawable.ic_info)
        }
        writable.forEach { s ->
            QsCard(Modifier.padding(vertical = 4.dp), onClick = { AppState.replaceTop(Screen.Vault(s.handle)) }) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Tile(if (s.plain) R.drawable.ic_usb else R.drawable.ic_vault, Qs.brass, size = 40.dp, radius = 12.dp, iconSize = 20.dp)
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(s.container.name.substringBeforeLast('.').ifBlank { s.container.name }, style = T.item)
                        Text("اختر المجلد ثم «أضفها هنا»", style = T.small)
                    }
                    QsIcon(R.drawable.ic_chev, Qs.muted, 18.dp)
                }
            }
        }
        Gap(18.dp)
        SectionLabel("أو")
        Gap(8.dp)
        SecondaryButton("شفّرها كملفات QsCrypt", icon = R.drawable.ic_lock) {
            AppState.encryptShared = AppState.shared
            AppState.shared = emptyList()
            AppState.replaceTop(Screen.QscEncrypt)
        }
        Gap(10.dp)
        if (AppState.containers.isNotEmpty() && writable.isEmpty()) {
            SecondaryButton("افتح خزنة", icon = R.drawable.ic_unlock) { AppState.tab(Screen.Home) }
        }
        Gap(24.dp)
    }
}

// ------------------------------------------------------------------ speed test

/** How fast each cipher is on this phone, and how long opening a vault takes. */
@Composable
fun BenchScreen() {
    val scope = rememberCoroutineScope()
    var running by remember { mutableStateOf(false) }
    var fraction by remember { mutableStateOf(0f) }
    var result by remember { mutableStateOf<JSONObject?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp)) {
        Gap(20.dp)
        TopBar("اختبار السرعة", onBack = { AppState.pop() })
        Gap(10.dp)
        Text("يقيس سرعة كل خوارزمية على معالج هذا الهاتف، ومدة فتح الخزنة. لا يمسّ ملفاتك.", style = T.small)
        Gap(16.dp)
        if (running) {
            LinearProgressIndicator(progress = { fraction }, color = Qs.brass, trackColor = Qs.line, modifier = Modifier.fillMaxWidth().height(4.dp).clip(RoundedCornerShape(2.dp)))
            Gap(8.dp)
            Text("يُقاس… (نحو عشر ثوانٍ)", style = T.small)
        } else {
            PrimaryButton(if (result == null) "ابدأ الاختبار" else "أعد الاختبار", icon = R.drawable.ic_clock) {
                running = true
                error = null
                scope.launch {
                    val r = withContext(Dispatchers.Default) {
                        Call("bench.run").run(Progress { d, t ->
                            fraction = if (t > 0) d.toFloat() / t else 0f
                            true
                        })
                    }
                    running = false
                    if (r.ok) result = r.json else error = r.error
                }
            }
        }
        error?.let {
            Gap(10.dp)
            Note(it, icon = R.drawable.ic_alert, color = Qs.coral)
        }
        result?.let { j ->
            val ciphers = j.optJSONArray("ciphers") ?: JSONArray()
            val rows = (0 until ciphers.length()).map { ciphers.getJSONObject(it) }
            val max = rows.maxOfOrNull { it.optDouble("encrypt") }?.coerceAtLeast(1.0) ?: 1.0
            val fastest = rows.maxByOrNull { it.optDouble("encrypt") }
            Gap(20.dp)
            SectionLabel("الحاويات (VeraCrypt وBitLocker)", count = "MB/ث")
            Gap(8.dp)
            rows.forEach { c ->
                val enc = c.optDouble("encrypt")
                Column(Modifier.fillMaxWidth().padding(vertical = 5.dp)) {
                    Row(Modifier.fillMaxWidth()) {
                        Text(c.optString("name"), style = T.item.copy(fontSize = 14.sp), modifier = Modifier.weight(1f))
                        Text("%.0f / %.0f".format(enc, c.optDouble("decrypt")), style = T.mono)
                    }
                    Gap(4.dp)
                    Box(Modifier.fillMaxWidth().height(6.dp).clip(RoundedCornerShape(3.dp)).background(Qs.surface2)) {
                        Box(Modifier.fillMaxWidth((enc / max).toFloat().coerceIn(0.02f, 1f)).height(6.dp).clip(RoundedCornerShape(3.dp)).background(if (c == fastest) Qs.mint else Qs.brass))
                    }
                }
            }
            Gap(4.dp)
            Text("الرقم الأول للتشفير والثاني لفك التشفير.", style = T.small)
            Gap(18.dp)
            SectionLabel("ملفات QsCrypt")
            Gap(6.dp)
            Text("%.0f MB/ث (ثلاث طبقات تشفير)".format(j.optDouble("qscrypt")), style = T.item)
            Gap(18.dp)
            SectionLabel("مدة فتح الخزنة (اشتقاق المفتاح من كلمة المرور)")
            Gap(6.dp)
            Text("QsCrypt (Argon2id 64 MB): ${j.optLong("argon2Ms")} ملّي ثانية", style = T.item)
            Text("VeraCrypt (PBKDF2-SHA512، 500 ألف تكرار): ${"%.1f".format(j.optLong("pbkdf2Ms") / 1000.0)} ثانية", style = T.item)
            Gap(8.dp)
            Text("البطء هنا مقصود: يجعل تخمين كلمة المرور مكلفاً جداً على المهاجم.", style = T.small)
            Gap(16.dp)
            fastest?.let { Note("الأسرع على هذا الهاتف: ${it.optString("name")}. كل الخوارزميات آمنة؛ الأبطأ (السلاسل) تزيد هامش الأمان.", icon = R.drawable.ic_info) }
            Gap(8.dp)
            Text("المحرك: ${j.optString("backend")} · الأنوية: ${j.optLong("threads")}", style = T.mono)
        }
        Gap(24.dp)
    }
}

// ------------------------------------------------------------------ secret messages by QR

@Composable
private fun MultiField(value: String, onValueChange: (String) -> Unit, placeholder: String) {
    val shape = RoundedCornerShape(16.dp)
    BasicTextField(
        value = value,
        onValueChange = onValueChange,
        textStyle = T.body.copy(fontSize = 16.sp, lineHeight = 26.sp, color = Qs.ivory),
        cursorBrush = SolidColor(Qs.brass),
        modifier = Modifier.fillMaxWidth(),
        decorationBox = { inner ->
            Box(Modifier.fillMaxWidth().heightIn(min = 150.dp).clip(shape).background(Qs.surface).border(1.dp, Qs.line, shape).padding(14.dp)) {
                if (value.isEmpty()) Text(placeholder, style = T.body.copy(color = Qs.muted, fontSize = 15.sp))
                inner()
            }
        },
    )
}

private fun copyText(context: Context, text: String, label: String) {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    val clip = ClipData.newPlainText(label, text)
    // Android 13+: mark as sensitive so it is not previewed.
    clip.description.extras = android.os.PersistableBundle().apply { putBoolean("android.content.extra.IS_SENSITIVE", true) }
    cm.setPrimaryClip(clip)
}

/**
 * A secret text in QR codes: for contacts (only they can read it), and/or
 * with a password, optionally signed. A long one is compressed and split over
 * codes shown in turn, which the other device collects in any order.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun MessageScreen() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    // Which side and what was read survive the activity being recreated; the
    // message itself, typed or opened, and the passwords never leave memory.
    var tab by rememberSaveable { mutableIntStateOf(0) }
    var scanning by rememberSaveable { mutableStateOf(false) }
    // Writing
    var text by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    val chosen = remember { mutableStateListOf<Contact>() }
    var picking by remember { mutableStateOf(false) }
    var sign by remember { mutableStateOf(Identity.exists(context)) }
    var sealed by remember { mutableStateOf<String?>(null) }
    // A long message is split over several codes (the engine compresses it first).
    var parts by remember { mutableStateOf<List<String>>(emptyList()) }
    var page by remember { mutableIntStateOf(0) }
    var cycling by remember { mutableStateOf(false) }
    var speed by remember { mutableIntStateOf(700) }
    // How much each code holds: small codes read easily, large ones are fewer.
    var density by remember { mutableStateOf(Prefs.msgDensity) }
    var estimate by remember { mutableStateOf<String?>(null) }
    var estCodes by remember { mutableIntStateOf(0) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    // Reading
    var scanned by rememberSaveable { mutableStateOf<String?>(null) }
    // Codes of a message over several codes, read so far.
    var collected by rememberSaveable { mutableStateOf("") }
    var partsNote by remember { mutableStateOf<String?>(null) }
    var askPassword by rememberSaveable { mutableStateOf(false) }
    var readPassword by remember { mutableStateOf("") }
    var opened by remember { mutableStateOf<JSONObject?>(null) }
    val hasIdentity = remember { Identity.exists(context) }
    val canOpen = remember { canOpenAsRecipient(context) }
    val contacts = remember { com.qscrypt.app.friends() }

    fun open(raw0: String) {
        error = null
        opened = null
        partsNote = null
        if (!raw0.contains("QSMSG1:") && !raw0.contains("QSMP1:")) {
            error = "هذا ليس رمز رسالة QsCrypt."
            return
        }
        // One code of several: kept with the others read before.
        val raw = if (raw0.contains("QSMP1:")) mergeParts(collected, raw0).also { collected = it } else raw0.also { collected = "" }
        scanned = raw
        busy = true
        scope.launch {
            // First as one of its recipients (our identity), then ask for a password.
            val r = withContext(Dispatchers.IO) {
                Call("msg.open").put("text", raw).let { if (canOpen) it.asRecipient(context) else it }.context().run()
            }
            busy = false
            when {
                r.code == "parts_missing" -> {
                    val missing = r.json.optJSONArray("missing")
                    val next = missing?.optInt(0) ?: 0
                    partsNote = "قُرئ ${r.json.optInt("count") - (missing?.length() ?: 0)} من ${r.json.optInt("count")} رموز. صوّر الرمز $next."
                    scanning = true
                }
                r.ok -> { opened = r.json; collected = "" }
                else -> askPassword = true
            }
        }
    }

    // The phone's camera app, when the camera permission is refused here.
    val camera = rememberLauncherForActivityResult(ActivityResultContracts.TakePicture()) { ok ->
        if (!ok) {
            forgetCameraPhoto(context)
            return@rememberLauncherForActivityResult
        }
        scope.launch {
            val t = withContext(Dispatchers.IO) { Qr.decode(context, cameraUri(context)).also { forgetCameraPhoto(context) } }
            if (t == null) error = "لم يُعثر على رمز في الصورة. قرّب الكاميرا وأعد المحاولة." else open(t)
        }
    }
    // Pictures of the codes: one each, or several (a whole sheet) in one.
    val image = rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { uris ->
        if (uris.isNullOrEmpty()) return@rememberLauncherForActivityResult
        busy = true
        scope.launch {
            val found = withContext(Dispatchers.IO) { uris.flatMap { Qr.decodeAll(context, it) }.distinct() }
            busy = false
            if (found.isEmpty()) error = "لم يُعثر على رمز في الصور." else open(found.joinToString("\n"))
        }
    }
    // All the codes in one picture, numbered.
    val saveSheet = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("image/png")) { uri ->
        val list = parts
        if (uri == null || list.isEmpty()) return@rememberLauncherForActivityResult
        busy = true
        scope.launch {
            val ok = withContext(Dispatchers.IO) {
                runCatching {
                    val bmp = if (list.size == 1) Qr.encode(list[0], 1200) else Qr.sheet(list, "رسالة QsCrypt · ${list.size} رموز", "اقرأها في QsCrypt: رسائل QR ← قراءة. الرموز بأي ترتيب.")
                    context.contentResolver.openOutputStream(uri, "wt")?.use { bmp.compress(android.graphics.Bitmap.CompressFormat.PNG, 100, it) } ?: false
                }.getOrDefault(false)
            }
            busy = false
            if (ok) android.widget.Toast.makeText(context, if (list.size == 1) "حُفظت الصورة" else "حُفظت الرموز الـ ${list.size} في صورة واحدة", android.widget.Toast.LENGTH_SHORT).show()
            else error = "تعذّر حفظ الصورة."
        }
    }
    // While typing: how big the message will be, and in how many codes.
    LaunchedEffect(text, password, chosen.size, sign, density) {
        if (text.isBlank()) {
            estimate = null
            estCodes = 0
            return@LaunchedEffect
        }
        kotlinx.coroutines.delay(250)
        val raw = text.toByteArray(Charsets.UTF_8)
        val packed = minOf(raw.size, withContext(Dispatchers.Default) { deflatedSize(raw) } + 3)
        val sealedSize = 189 + packed + 16 * (packed / 4096) + (if (password.isNotEmpty()) 152 else 0) + 1196 * chosen.size + (if (sign && hasIdentity) 96 else 0)
        val part = partBytes(density)
        estCodes = if (sealedSize <= part) 1 else (sealedSize + part - 1) / part
        val pct = if (raw.isEmpty()) 100 else (packed * 100 / raw.size).coerceAtLeast(1)
        estimate = "${text.length} حرف" + (if (packed < raw.size) " · يُضغط إلى ${pct}٪" else "") + " · " + when {
            estCodes > 99 -> "أطول من 99 رمزاً"
            estCodes == 1 -> "رمز واحد"
            else -> "نحو $estCodes رموز"
        }
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp)) {
        Gap(20.dp)
        TopBar("رسالة سرية برمز QR", onBack = { AppState.pop() })
        Gap(8.dp)
        Text("رسالة مشفّرة تنتقل بالتصوير فقط. الطويلة تُضغط وتُقسم على رموز متتابعة تُقرأ بأي ترتيب.", style = T.small)
        Gap(14.dp)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Chip("كتابة", tab == 0) { tab = 0; error = null }
            Chip("قراءة", tab == 1) { tab = 1; error = null }
        }
        Gap(16.dp)
        if (tab == 0) {
            val sealedText = sealed
            if (sealedText != null) {
                // A touch shows the code over the whole screen, at full brightness.
                val shown = parts.getOrNull(page) ?: sealedText
                QrBox(shown, if (parts.size > 1) "الرمز ${page + 1} من ${parts.size}" else "رمز الرسالة", target = 1000)
                if (parts.size > 1) {
                    // In turn, for the other device's camera (full screen too: a touch on the code).
                    LaunchedEffect(cycling, parts, speed) {
                        while (cycling) {
                            kotlinx.coroutines.delay(speed.toLong())
                            page = (page + 1) % parts.size
                        }
                    }
                    Gap(10.dp)
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(3.dp)) {
                        for (k in parts.indices) {
                            Box(Modifier.weight(1f).height(5.dp).clip(RoundedCornerShape(3.dp)).background(if (k == page) Qs.brass else Qs.surface2))
                        }
                    }
                    Gap(10.dp)
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        IconBtn(R.drawable.ic_back, "السابق", border = Qs.line) { cycling = false; page = (page - 1 + parts.size) % parts.size }
                        PrimaryButton(if (cycling) "إيقاف" else "تشغيل", modifier = Modifier.weight(1f), icon = if (cycling) R.drawable.ic_pause else R.drawable.ic_play) { cycling = !cycling }
                        IconBtn(R.drawable.ic_chev, "التالي", border = Qs.line) { cycling = false; page = (page + 1) % parts.size }
                        Text("${page + 1} / ${parts.size}", style = T.mono.copy(fontSize = 14.sp, color = Qs.ivory))
                    }
                    Gap(8.dp)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Chip("بطيئة", speed == 1200) { speed = 1200 }
                        Chip("عادية", speed == 700) { speed = 700 }
                        Chip("سريعة", speed == 400) { speed = 400 }
                    }
                    Gap(6.dp)
                    Text("الرسالة من ${parts.size} رموز: وجّه كاميرا الجهاز الآخر إلى الرمز وأبقِها ثابتة، فتُجمع الرموز بأي ترتيب حتى تكتمل.", style = T.small)
                }
                Gap(10.dp)
                Text(
                    (if (chosen.isNotEmpty()) "يقرؤها: ${chosen.joinToString("، ") { it.name }}" else "تُقرأ بكلمة المرور") + if (password.isNotEmpty() && chosen.isNotEmpty()) " أو بكلمة المرور" else "",
                    style = T.small,
                )
                Gap(12.dp)
                SecondaryButton(if (parts.size > 1) "احفظ الرموز في صورة واحدة" else "احفظ الرمز كصورة", icon = R.drawable.ic_image, enabled = !busy) {
                    AppState.pickerOpen = true
                    saveSheet.launch(if (parts.size > 1) "رسالة - ${parts.size} رموز.png" else "رسالة.png")
                }
                Gap(10.dp)
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    SecondaryButton("شارك كنص", modifier = Modifier.weight(1f), icon = R.drawable.ic_share) {
                        val i = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, sealedText)
                        AppState.pickerOpen = true
                        runCatching { context.startActivity(Intent.createChooser(i, "مشاركة الرسالة المشفّرة")) }
                    }
                    SecondaryButton("رسالة جديدة", modifier = Modifier.weight(1f), icon = R.drawable.ic_edit) {
                        sealed = null
                        parts = emptyList()
                        cycling = false
                        text = ""
                    }
                }
                Gap(10.dp)
                Note("الرمز نفسه مشفّر: من يصوّره دون أن يكون من المستلمين أو دون كلمة المرور لا يرى شيئاً.", icon = R.drawable.ic_shield)
            } else {
                MultiField(text, { text = it; error = null }, "اكتب رسالتك هنا… أو الصق نصاً طويلاً")
                Gap(4.dp)
                Text(estimate ?: "0 حرف", style = T.small.copy(color = if (estCodes > 99) Qs.coral else Qs.muted))
                Gap(14.dp)
                SectionLabel("من يقرؤها")
                Gap(8.dp)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    chosen.forEach { c -> Pill(c.name, Qs.brass, icon = R.drawable.ic_close) { chosen.remove(c) } }
                    if (contacts.isNotEmpty()) Pill(if (chosen.isEmpty()) "اختر من جهات الاتصال" else "تعديل", Qs.ivory, icon = R.drawable.ic_users) { picking = true }
                }
                if (contacts.isEmpty()) Text("أضف جهات اتصال من تبويب «جهات الاتصال» لترسل لهم دون كلمة مرور.", style = T.small)
                Gap(12.dp)
                QsField(value = password, onValueChange = { password = it }, placeholder = if (chosen.isEmpty()) "كلمة مرور الرسالة" else "كلمة مرور (اختيارية)", password = true)
                Gap(14.dp)
                SectionLabel("حجم كل رمز")
                Gap(8.dp)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    for ((v, label) in listOf("low" to "صغيرة، سهلة القراءة", "normal" to "متوازنة", "high" to "كبيرة، رموز أقل")) {
                        Chip(label, density == v) {
                            density = v
                            Prefs.msgDensity = v
                        }
                    }
                }
                if (hasIdentity) {
                    Gap(8.dp)
                    OptionRow(R.drawable.ic_check, "وقّعها باسمي", "يتأكد المستلم أنها منك ولم تُعدَّل") { QsSwitch(sign) { sign = it } }
                }
                Gap(14.dp)
                PrimaryButton(if (busy) "جارٍ التشفير…" else "أنشئ الرمز", icon = R.drawable.ic_lock, enabled = !busy && text.isNotBlank() && (password.isNotEmpty() || chosen.isNotEmpty())) {
                    busy = true
                    error = null
                    scope.launch {
                        val readers = chosen.toList()
                        val r = withContext(Dispatchers.IO) {
                            val c = Call("msg.seal").blob("text", text.toByteArray(Charsets.UTF_8)).recipients(readers).put("density", density)
                            if (password.isNotEmpty()) c.blob("password", password.toByteArray(Charsets.UTF_8))
                            if (sign && hasIdentity) c.put("sign", true).blob("identity", Identity.secret(context))
                            c.run()
                        }
                        busy = false
                        when {
                            r.ok -> {
                                sealed = r.json.optString("text")
                                val arr = r.json.optJSONArray("parts")
                                parts = if (arr != null && arr.length() > 0) List(arr.length()) { arr.optString(it) } else listOf(r.json.optString("text"))
                                page = 0
                                cycling = parts.size > 1
                            }
                            r.code == "too_long" -> error = "الرسالة أطول من 99 رمزاً حتى بعد الضغط: اختر «كبيرة، رموز أقل»، أو اختصرها" + if (chosen.size > 1) "، أو أرسلها لعدد أقل من جهات الاتصال (كل مستلم يأخذ مساحة)." else "."
                            else -> error = r.error
                        }
                    }
                }
            }
        } else {
            val o = opened
            if (o != null) {
                QsCard(glow = true) {
                    Column {
                        // A message carrying a shared key (made on the PC): never shown as text.
                        val body = o.optString("text")
                        if (body.startsWith("QSKEY1:")) Text("رسالة تحمل مفتاحاً مشتركاً. احفظه من QsCrypt على الحاسوب، أو اطلب من المرسل رسالة عادية.", style = T.body.copy(color = Qs.ivory))
                        else SelectionContainer { Text(body, style = T.body.copy(fontSize = 17.sp, lineHeight = 28.sp, color = Qs.ivory)) }
                    }
                }
                Gap(10.dp)
                val signer = o.optString("signer")
                when {
                    !o.optBoolean("signed") -> Text("غير موقّعة: لا يُعرف مرسلها.", style = T.small)
                    !o.optBoolean("signatureValid") -> Note("التوقيع غير صالح: عُدّلت الرسالة أو زُوّرت.", icon = R.drawable.ic_alert, color = Qs.coral)
                    else -> Note("موقّعة من: ${signerName(context, signer) ?: "مفتاح غير معروف (${signer.take(16)}…)"}", icon = R.drawable.ic_check, color = Qs.mint)
                }
                Gap(12.dp)
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    SecondaryButton("نسخ النص", modifier = Modifier.weight(1f), icon = R.drawable.ic_doc) { copyText(context, o.optString("text"), "QsCrypt") }
                    SecondaryButton("امسح", modifier = Modifier.weight(1f), icon = R.drawable.ic_trash) {
                        opened = null
                        scanned = null
                    }
                }
            } else {
                PrimaryButton("صوّر الرمز", icon = R.drawable.ic_eye) {
                    error = null
                    scanning = true
                }
                Gap(10.dp)
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    SecondaryButton("من صور", modifier = Modifier.weight(1f), icon = R.drawable.ic_image) {
                        AppState.pickerOpen = true
                        image.launch(arrayOf("image/*"))
                    }
                    SecondaryButton("الصق النص", modifier = Modifier.weight(1f), icon = R.drawable.ic_doc) {
                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        val t = cm.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(context)?.toString()
                        if (t.isNullOrBlank()) error = "الحافظة فارغة." else open(t)
                    }
                }
                if (busy) {
                    Gap(14.dp)
                    CircularProgressIndicator(color = Qs.brass, strokeWidth = 2.dp, modifier = Modifier.size(24.dp))
                }
            }
        }
        partsNote?.let {
            Gap(12.dp)
            Note(it, icon = R.drawable.ic_eye)
        }
        error?.let {
            Gap(12.dp)
            Note(it, icon = R.drawable.ic_alert, color = Qs.coral)
        }
        Gap(24.dp)
    }
    if (picking) ContactsPickerDialog(contacts, chosen) { picking = false }
    if (scanning) {
        QrScanner(
            title = "صوّر رمز الرسالة",
            hint = "وجّه الكاميرا إلى رمز الرسالة. الرموز المتتابعة تُجمع وحدها، بأي ترتيب.",
            accept = { it.contains("QSMSG1:") || it.contains("QSMP1:") },
            more = { t ->
                if (!t.contains("QSMP1:")) {
                    null
                } else {
                    collected = mergeParts(collected, t)
                    val seen = partsOf(collected)
                    if (seen == null || seen.missing.isEmpty()) null else ScanProgress("قُرئ ${seen.have.size} من ${seen.n} · أبقِ الكاميرا على الرموز", seen.n, seen.have)
                }
            },
            onResult = { t ->
                scanning = false
                open(if (t.contains("QSMP1:")) collected else t)
            },
            onDismiss = { scanning = false },
            onSystemCamera = {
                scanning = false
                AppState.pickerOpen = true
                runCatching { camera.launch(cameraUri(context)) }.onFailure { error = "لا يوجد تطبيق كاميرا." }
            },
        )
    }
    if (askPassword) {
        val raw = scanned
        androidx.compose.material3.AlertDialog(
            onDismissRequest = { askPassword = false },
            containerColor = Qs.surface,
            title = { Text("كلمة مرور الرسالة", style = T.title) },
            text = { QsField(value = readPassword, onValueChange = { readPassword = it }, placeholder = "••••••••", password = true, highlighted = true) },
            confirmButton = {
                androidx.compose.material3.TextButton(enabled = readPassword.isNotEmpty() && raw != null, onClick = {
                    val pw = readPassword
                    askPassword = false
                    busy = true
                    scope.launch {
                        val r = withContext(Dispatchers.IO) { Call("msg.open").put("text", raw).blob("password", pw.toByteArray(Charsets.UTF_8)).context().run() }
                        busy = false
                        readPassword = ""
                        if (r.ok) {
                            opened = r.json
                        } else {
                            Prefs.logAttempt("file", "رسالة QR")
                            error = if (r.code == "wrong_password") "كلمة المرور خاطئة، أو الرسالة ليست لك." else r.error
                        }
                    }
                }) { Text("افتح", style = T.button.copy(color = Qs.brass, fontSize = 15.sp)) }
            },
            dismissButton = { androidx.compose.material3.TextButton(onClick = { askPassword = false }) { Text("إلغاء", style = T.button.copy(color = Qs.muted, fontSize = 15.sp)) } },
        )
    }
}

/** Bytes of a message code for each density (as the engine makes them). */
private fun partBytes(density: String): Int = when (density) {
    "low" -> 500
    "high" -> 1500
    else -> 900
}

/** The size of text compressed the way the engine does (raw deflate). */
private fun deflatedSize(b: ByteArray): Int {
    val d = java.util.zip.Deflater(9, true)
    return try {
        d.setInput(b)
        d.finish()
        val buf = ByteArray(8192)
        var n = 0
        while (!d.finished()) n += d.deflate(buf)
        n
    } finally {
        d.end()
    }
}

/** Codes read so far plus new ones, each line once. */
private fun mergeParts(have: String, add: String): String {
    if (!have.contains("QSMP1:")) return add
    val known = have.lines().toHashSet()
    val extra = add.lines().filter { it.isNotBlank() && it !in known }
    return if (extra.isEmpty()) have else have + "\n" + extra.joinToString("\n")
}

/** Which codes of the last message seen are in, and which are missing. */
private class PartsSeen(val n: Int, val have: Set<Int>, val missing: List<Int>)

private val PART_HEAD = Regex("QSMP1:([0-9A-F]{8}):(\\d+):(\\d+):")

private fun partsOf(t: String): PartsSeen? {
    val m = PART_HEAD.findAll(t).toList()
    if (m.isEmpty()) return null
    val id = m.last().groupValues[1]
    val n = m.last().groupValues[3].toIntOrNull() ?: return null
    val have = m.filter { it.groupValues[1] == id }.mapNotNull { it.groupValues[2].toIntOrNull() }.toSet()
    return PartsSeen(n, have, (1..n).filter { it !in have })
}
