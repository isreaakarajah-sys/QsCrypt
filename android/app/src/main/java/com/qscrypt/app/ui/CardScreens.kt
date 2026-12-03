package com.qscrypt.app.ui

import android.content.Context
import android.content.Intent
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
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
import com.qscrypt.app.Qr
import com.qscrypt.app.R
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File

// Cards (core/crates/qscrypt-core/src/card.rs): a friend, or one of my own
// devices, is added face to face. One device shows its card (a small QR code
// and twelve digits); the other scans it or types the digits, and shows a
// reply of twelve digits, typed on the first. Both then hold the same key.

/** Digits only, with Arabic-Indic and Persian digits read as 0-9. */
fun digitsOnly(raw: String): String = buildString {
    for (c in raw) {
        when (c) {
            in '0'..'9' -> append(c)
            in '٠'..'٩' -> append('0' + (c - '٠'))
            in '۰'..'۹' -> append('0' + (c - '۰'))
        }
    }
}

/** Up to twelve digits as they are read: groups of four. */
fun groupDigits(raw: String): String = digitsOnly(raw).take(12).chunked(4).joinToString(" ")

/** Digits read left to right even inside Arabic text ("1234 5678", not "5678 1234"). */
private val Ltr = TextDirection.Ltr

/**
 * A QR code on white. A touch shows it over the whole screen at full
 * brightness: the easiest for another phone to read, even from further away.
 */
@Composable
fun QrBox(text: String, description: String, modifier: Modifier = Modifier, hint: Boolean = true, target: Int = 900) {
    var big by remember { mutableStateOf(false) }
    val bitmap = remember(text) { runCatching { Qr.encode(text, target).asImageBitmap() }.getOrNull() }
    Column(modifier, horizontalAlignment = Alignment.CenterHorizontally) {
        Box(
            Modifier.fillMaxWidth().aspectRatio(1f).clip(RoundedCornerShape(16.dp)).background(Color.White).clickable { big = true }.padding(10.dp),
            contentAlignment = Alignment.Center,
        ) {
            if (bitmap != null) Image(bitmap, description, Modifier.fillMaxSize(), filterQuality = FilterQuality.None)
        }
        if (hint) {
            Gap(6.dp)
            Text("المس الرمز لتكبيره", style = T.small, textAlign = TextAlign.Center)
        }
    }
    if (big) QrFullScreen(text, description) { big = false }
}

/** A QR code over the whole screen, on white, at full brightness. A touch closes it. */
@Composable
fun QrFullScreen(text: String, description: String, onClose: () -> Unit) {
    val bitmap = remember(text) { runCatching { Qr.encode(text, 1400).asImageBitmap() }.getOrNull() }
    Dialog(onDismissRequest = onClose, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        KeepScreenBright()
        Box(Modifier.fillMaxSize().background(Color.White).clickable(onClick = onClose), contentAlignment = Alignment.Center) {
            if (bitmap != null) {
                Image(bitmap, description, Modifier.fillMaxWidth().aspectRatio(1f).padding(10.dp), filterQuality = FilterQuality.None)
            }
            Text(
                "المس الشاشة للإغلاق",
                style = T.small.copy(color = Color(0xFF666666)),
                modifier = Modifier.align(Alignment.BottomCenter).padding(bottom = 32.dp),
            )
        }
    }
}

/** Twelve digits to read and type on the other device, as large as they fit. */
@Composable
fun BigDigits(text: String, color: Color = Qs.brass, size: Int = 30) {
    Box(
        Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(Qs.base).padding(vertical = 16.dp, horizontal = 8.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text,
            style = T.monoLarge.copy(fontSize = size.sp, lineHeight = (size + 8).sp, letterSpacing = 2.sp, color = color, textDirection = Ltr),
            textAlign = TextAlign.Center,
        )
    }
}

/** Where twelve digits are typed: digits only, grouped as they come. */
@Composable
fun DigitsField(value: String, onValueChange: (String) -> Unit, placeholder: String = "0000 0000 0000") {
    QsField(
        value = value,
        onValueChange = { onValueChange(groupDigits(it)) },
        placeholder = placeholder,
        keyboardType = KeyboardType.Number,
        highlighted = true,
        textStyle = T.monoLarge.copy(fontSize = 22.sp, letterSpacing = 1.5.sp, textDirection = Ltr),
    )
}

/** A card's face: a name over a soft brass edge, with what it is for. */
@Composable
private fun CardFace(name: String, label: String, content: @Composable () -> Unit) {
    Column(
        Modifier.fillMaxWidth()
            .clip(RoundedCornerShape(24.dp))
            .background(Brush.verticalGradient(listOf(Qs.surface2, Qs.surface)))
            .border(1.dp, Qs.brass.copy(alpha = 0.35f), RoundedCornerShape(24.dp))
            .padding(16.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Tile(R.drawable.ic_key, Qs.brass, size = 40.dp, radius = 13.dp, iconSize = 20.dp)
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(name, style = T.itemLarge, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(label, style = T.small)
            }
            Text("QsCrypt", style = T.mono.copy(color = Qs.brass, fontSize = 11.sp))
        }
        Gap(14.dp)
        content()
    }
}

private fun cardError(kind: String, code: String, found: String = ""): String = when {
    code == "wrong_kind" && kind == "link" -> "هذه بطاقة صديق، لا بطاقة ربط. أضفه من «جهات الاتصال» ← «أضف صديقاً»."
    code == "wrong_kind" -> "هذه بطاقة ربط أجهزة، لا بطاقة صديق. استخدمها من «جهات الاتصال» ← «ربط أجهزتي»."
    code == "bad_length" -> "الرقم 12 خانة بالضبط، كما يظهر تحت البطاقة."
    code == "bad_digit" -> "في الرقم خانة خاطئة. راجعه كما يظهر تحت البطاقة."
    code == "damaged" -> "البطاقة لم تُقرأ كاملة. قرّب الكاميرا وصوّرها من جديد، أو اكتب أرقامها."
    else -> found.ifEmpty { "هذه ليست بطاقة QsCrypt." }
}

/**
 * What reading a card's QR code or digits gave: the card (kind, number,
 * name), or why not. With `kind` "", a card of either kind is taken: the
 * caller goes on as a friend or as one of my devices, as the card says.
 */
fun readCard(text: String, kind: String = ""): Pair<JSONObject?, String?> {
    val r = Call("card.read").put("text", text).put("kind", kind.ifEmpty { null }).run()
    return if (r.ok) r.json to null else null to cardError(kind, r.code)
}

/**
 * My card, shown to the other device: a small QR code (a touch makes it fill
 * the screen) and the same twelve digits for a device without a camera. The
 * other device answers with twelve digits, typed here. The card holds a
 * fresh secret: it lives only while this window is open.
 */
@Composable
fun MyCardDialog(kind: String, onAdded: (Contact) -> Unit, onDismiss: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val link = kind == "link"
    val myName = remember { Identity.public(context)?.optString("name").orEmpty() }
    val card by produceState<JSONObject?>(null) {
        value = withContext(Dispatchers.Default) { Call("card.new").put("kind", kind).put("name", myName).run().takeIf { it.ok }?.json ?: JSONObject() }
    }
    var reply by remember { mutableStateOf("") }
    var name by remember { mutableStateOf(if (link) "جهازي الآخر" else "") }
    var error by remember { mutableStateOf<String?>(null) }
    var working by remember { mutableStateOf(false) }
    Dialog(onDismissRequest = { if (!working) onDismiss() }, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        KeepScreenBright()
        Column(Modifier.fillMaxSize().background(Qs.base).verticalScroll(rememberScrollState()).padding(horizontal = 20.dp)) {
            Gap(12.dp)
            TopBar(if (link) "بطاقة ربط هذا الهاتف" else "بطاقتي", onBack = { if (!working) onDismiss() })
            Gap(6.dp)
            val c = card
            CardFace(myName.ifEmpty { if (link) "هذا الهاتف" else "بطاقتي" }, if (link) "لربط جهاز من أجهزتك" else "ليضيفك صديق") {
                when {
                    c == null -> Box(Modifier.fillMaxWidth().aspectRatio(1f), contentAlignment = Alignment.Center) {
                        CircularProgressIndicator(color = Qs.brass, strokeWidth = 2.dp, modifier = Modifier.size(28.dp))
                    }
                    !c.optBoolean("ok") -> Text("تعذّر تجهيز البطاقة على هذا الهاتف.", style = T.body.copy(color = Qs.coral))
                    else -> {
                        QrBox(c.optString("text"), "بطاقتي", Modifier.padding(horizontal = 24.dp))
                        Gap(10.dp)
                        BigDigits(c.optString("display"), color = Qs.ivory, size = 26)
                    }
                }
            }
            Gap(16.dp)
            Text(
                if (link) "١. على جهازك الآخر: «ربط أجهزتي» ← صوّر هذه البطاقة، أو اكتب أرقامها." else "١. يصوّر صديقك هذه البطاقة من «أضف صديقاً»، أو يكتب أرقامها.",
                style = T.body,
            )
            Gap(10.dp)
            Text(if (link) "٢. اكتب هنا الرقم الذي يظهر على جهازك الآخر:" else "٢. اكتب هنا الرقم الذي يظهر عنده، واسمه:", style = T.body)
            Gap(8.dp)
            DigitsField(reply, {
                reply = it
                error = null
            })
            Gap(8.dp)
            QsField(value = name, onValueChange = { name = it.take(40) }, placeholder = if (link) "اسم الجهاز (مثل: حاسوبي)" else "اسم صديقك")
            error?.let {
                Gap(8.dp)
                Text(it, style = T.small.copy(color = Qs.coral))
            }
            Gap(14.dp)
            PrimaryButton(
                when {
                    working -> "جارٍ الحفظ…"
                    link -> "اربط"
                    else -> "أضف"
                },
                icon = if (link) R.drawable.ic_switch else R.drawable.ic_plus,
                enabled = !working && c?.optBoolean("ok") == true && name.isNotBlank() && digitsOnly(reply).length == 12,
            ) {
                val cc = c ?: return@PrimaryButton
                val typed = digitsOnly(reply)
                val number = cc.optString("number")
                working = true
                error = null
                scope.launch {
                    val chk = withContext(Dispatchers.Default) { Call("card.check").put("kind", kind).put("number", number).put("reply", typed).run() }
                    if (!chk.ok) {
                        working = false
                        error = "في الرقم خانة خاطئة: اكتبه كما يظهر على الجهاز الآخر. البطاقة هنا لم تتغيّر، فلا حاجة لتصويرها من جديد."
                        return@launch
                    }
                    val key = withContext(Dispatchers.Default) { Call("card.key").put("kind", kind).put("number", number).put("reply", typed).bytes() }
                    val sealed = key?.takeIf { it.size == 32 }?.let { PairKeys.seal(it) }.orEmpty()
                    key?.fill(0)
                    working = false
                    if (sealed.isEmpty()) {
                        error = "تعذّر الحفظ على هذا الهاتف."
                        return@launch
                    }
                    onAdded(Contact(name.trim().take(40), "", "", PairKeys.newFingerprint(), "", true, System.currentTimeMillis(), pair = sealed, mine = link))
                }
            }
            Gap(12.dp)
            Note(
                "لا يمر شيء عبر الإنترنت. المفتاح يُشتق من الرقمين معاً، فلا يعرفه إلا جهازاكما. وإن أغلقت هذه النافذة تتغيّر البطاقة.",
                icon = R.drawable.ic_shield,
            )
            Gap(24.dp)
        }
    }
}

/**
 * After reading another device's card: the twelve digits to type there. The
 * key is derived meanwhile (a few seconds); the other device is saved once
 * the user says the digits were typed.
 */
@Composable
fun ReplyDialog(card: JSONObject, onSaved: (Contact) -> Unit, onDismiss: () -> Unit) {
    val kind = card.optString("kind")
    val number = card.optString("number")
    val link = kind == "link"
    val reply by produceState<JSONObject?>(null, number) {
        value = withContext(Dispatchers.Default) { Call("card.reply").put("kind", kind).put("number", number).run().takeIf { it.ok }?.json ?: JSONObject() }
    }
    var key by remember { mutableStateOf<ByteArray?>(null) }
    LaunchedEffect(reply) {
        val r = reply ?: return@LaunchedEffect
        if (!r.optBoolean("ok")) return@LaunchedEffect
        key = withContext(Dispatchers.Default) { Call("card.key").put("kind", kind).put("number", number).put("reply", r.optString("reply")).bytes() }
    }
    DisposableEffect(Unit) { onDispose { key?.fill(0) } }
    var name by remember { mutableStateOf(card.optString("name").ifEmpty { if (link) "حاسوبي" else "" }) }
    var error by remember { mutableStateOf<String?>(null) }
    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Column(Modifier.fillMaxSize().background(Qs.base).verticalScroll(rememberScrollState()).padding(horizontal = 20.dp)) {
            Gap(12.dp)
            TopBar(if (link) "ربط جهاز" else "إضافة صديق", onBack = onDismiss)
            Gap(10.dp)
            Text(if (link) "اكتب هذا الرقم على جهازك الآخر" else "اكتب هذا الرقم على جهاز صديقك", style = T.title)
            Gap(4.dp)
            Text(
                if (link) "في خانة الرقم تحت بطاقة الربط التي صوّرتها." else "في خانة الرقم تحت بطاقته التي صوّرتها.",
                style = T.small,
            )
            Gap(14.dp)
            val r = reply
            when {
                r == null -> Box(Modifier.fillMaxWidth().padding(vertical = 24.dp), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator(color = Qs.brass, strokeWidth = 2.dp, modifier = Modifier.size(28.dp))
                }
                !r.optBoolean("ok") -> Text("تعذّر تجهيز الرقم.", style = T.body.copy(color = Qs.coral))
                else -> BigDigits(r.optString("display"), size = 34)
            }
            Gap(18.dp)
            Text(if (link) "اسم ذلك الجهاز عندك" else "اسم صديقك", style = T.label)
            Gap(6.dp)
            QsField(value = name, onValueChange = { name = it.take(40) }, placeholder = if (link) "مثل: حاسوبي" else "اسم صديقك")
            error?.let {
                Gap(8.dp)
                Text(it, style = T.small.copy(color = Qs.coral))
            }
            Gap(14.dp)
            PrimaryButton(if (key == null) "جارٍ التجهيز…" else "كتبته، تم", icon = R.drawable.ic_check, enabled = key != null && name.isNotBlank()) {
                val k = key ?: return@PrimaryButton
                val sealed = PairKeys.seal(k)
                if (sealed.isEmpty()) {
                    error = "تعذّر الحفظ على هذا الهاتف."
                    return@PrimaryButton
                }
                onSaved(Contact(name.trim().take(40), "", "", PairKeys.newFingerprint(), "", true, System.currentTimeMillis(), pair = sealed, mine = link))
            }
            Gap(8.dp)
            SecondaryButton("إلغاء", onClick = onDismiss)
            Gap(12.dp)
            Note(
                if (link) "بعد أن تكتبه وتضغط «اربط» هناك، يصبح الجهازان واحداً: ما تشفّره على أحدهما يفتحه الآخر." else "بعد أن يكتبه ويضغط «أضف»، يستطيع كل منكما تشفير الملفات والرسائل للآخر.",
                icon = R.drawable.ic_info,
            )
            Gap(24.dp)
        }
    }
}

/** For a device without a camera, or a card that will not scan: its twelve digits, typed. */
@Composable
fun TypeCardDialog(kind: String, onCard: (JSONObject) -> Unit, onDismiss: () -> Unit) {
    var digits by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = Qs.surface,
        title = { Text(if (kind == "link") "أرقام بطاقة الربط" else "رقم بطاقة صديقك", style = T.title) },
        text = {
            Column {
                Text(
                    if (kind == "link") "الأرقام الاثنا عشر تحت بطاقة الربط على جهازك الآخر." else "الأرقام الاثنا عشر تحت بطاقته (في «بطاقتي» عنده).",
                    style = T.small,
                )
                Gap(10.dp)
                DigitsField(digits, {
                    digits = it
                    error = null
                })
                error?.let {
                    Gap(6.dp)
                    Text(it, style = T.small.copy(color = Qs.coral))
                }
            }
        },
        confirmButton = {
            TextButton(enabled = digitsOnly(digits).length == 12, onClick = {
                val (card, why) = readCard(digitsOnly(digits))
                if (card != null) onCard(card) else error = why
            }) { Text("متابعة", style = T.button.copy(color = Qs.brass, fontSize = 15.sp)) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("إلغاء", style = T.button.copy(color = Qs.muted, fontSize = 15.sp)) } },
    )
}

/** The file name of my card: my name and .qsid. */
fun cardFileName(name: String): String = name.ifBlank { "بطاقتي" }.replace(Regex("[\\\\/:*?\"<>|]"), " ").trim().take(40) + ".qsid"

/** My public card as text (my linked group's, if this phone was linked the old way). */
fun myCardText(context: Context): String? = Linked.myCard(context)

/**
 * My public card as a small file, through the share sheet: Bluetooth, Quick
 * Share, a messaging app, or "save" to a flash drive. Whoever opens it with
 * QsCrypt can encrypt for me. Its safety number tells it was not swapped.
 */
fun shareCardFile(context: Context): Boolean {
    val me = Identity.public(context) ?: return false
    val card = myCardText(context) ?: return false
    return runCatching {
        val dir = File(context.cacheDir, "share").apply { mkdirs() }
        dir.listFiles()?.filter { it.name.endsWith(".qsid") }?.forEach { it.delete() }
        val f = File(dir, cardFileName(me.optString("name")))
        f.writeText(card + "\n", Charsets.UTF_8)
        val uri = FileProvider.getUriForFile(context, "${context.packageName}.share", f)
        val send = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_STREAM, uri).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        AppState.pickerOpen = true
        context.startActivity(Intent.createChooser(send, "أرسل ملف بطاقتي"))
    }.isSuccess
}

/** The options to add a friend: each one a line with an icon. */
@Composable
fun CardOption(icon: Int, title: String, sub: String, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(Qs.surface2).clickable(onClick = onClick).padding(12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.Start,
    ) {
        QsIcon(icon, Qs.brass, 22.dp)
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(title, style = T.item)
            Text(sub, style = T.small)
        }
    }
}
