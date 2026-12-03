package com.qscrypt.app

import android.content.Context
import android.util.Base64
import org.json.JSONArray

/**
 * Contacts added with a short code, for a device without a camera (see
 * core/crates/qscrypt-core/src/pair.rs): the device shows a QR code, the
 * friend's phone reads it and shows an 8-character code, and the code is
 * typed on the device. Both then hold the same key, kept here wrapped by
 * the device key like the identity. It opens only what these two devices
 * send each other.
 */
object PairKeys {
    fun seal(raw: ByteArray): String = Vaulted.seal(raw)?.let { Base64.encodeToString(it, Base64.NO_WRAP) }.orEmpty()

    fun open(sealed: String): ByteArray? {
        if (sealed.isEmpty()) return null
        return runCatching { Vaulted.open(Base64.decode(sealed, Base64.NO_WRAP)) }.getOrNull()?.takeIf { it.size == 32 }
    }

    /** Every shared key of this profile's contacts, as fresh copies (an engine call wipes its blobs). */
    fun all(): List<ByteArray> = Prefs.contacts().mapNotNull { open(it.pair) }

    /** The keys shared with my own linked devices only. */
    fun mine(): List<ByteArray> = Prefs.contacts().filter { it.mine }.mapNotNull { open(it.pair) }

    /** A contact id for a device added with a short code (it has no card to take one from). */
    fun newFingerprint(): String = "pair:" + (QsCore.randomBytes(16) ?: ByteArray(16) { (System.nanoTime() shr it).toByte() }).joinToString("") { "%02x".format(it) }
}

/**
 * Who a file or message is for: the cards of contacts that have one, and the
 * shared key of contacts added with a short code on this device.
 */
fun Call.recipients(contacts: List<Contact>): Call = apply {
    val cards = JSONArray()
    val shared = JSONArray()
    for (c in contacts) {
        if (!c.pairOnly) {
            cards.put(c.card)
        } else {
            val key = PairKeys.open(c.pair)
            if (key != null) shared.put(blobIndex(key)) else Diag.warn("pair", "no key for a paired contact")
        }
    }
    put("recipients", cards)
    if (shared.length() > 0) put("shared", shared)
}

/** My own devices linked with a card: what I encrypt for myself, they open too. */
fun myDevices(): List<Contact> = Prefs.contacts().filter { it.mine }

/** Friends only (my linked devices are listed apart, and come along with "me"). */
fun friends(): List<Contact> = Prefs.contacts().filter { !it.mine }

/**
 * Adds the shared key of every contact among `contacts` that was added on
 * this device with a short code, and with `andMine` the keys of my linked
 * devices (so what I encrypt for myself opens on them too).
 */
fun Call.pairedOf(contacts: List<Contact>, andMine: Boolean = false): Call = apply {
    val shared = JSONArray()
    val all = if (andMine) (contacts + myDevices()).distinctBy { it.fingerprint } else contacts
    for (c in all) {
        if (!c.pairOnly) continue
        val key = PairKeys.open(c.pair)
        if (key != null) shared.put(blobIndex(key)) else Diag.warn("pair", "no key for a paired contact")
    }
    if (shared.length() > 0) put("shared", shared)
}

/** Adds every key shared with contacts paired by a short code, to open what they sent. */
fun Call.sharedKeys(): Call = apply {
    val keys = PairKeys.all()
    if (keys.isNotEmpty()) put("shared", JSONArray().apply { keys.forEach { put(blobIndex(it)) } })
}

/** Opens as one of the recipients: our identity, then the keys shared with contacts paired by a short code. */
fun Call.asRecipient(context: Context): Call = apply {
    put("unlock", "identity")
    blob("identity", Identity.secret(context))
    sharedKeys()
}

/** Whether this phone can open things sent to it as a contact: an identity, or a key shared with a paired contact. */
fun canOpenAsRecipient(context: Context): Boolean = Identity.exists(context) || Prefs.contacts().any { it.pair.isNotEmpty() }
