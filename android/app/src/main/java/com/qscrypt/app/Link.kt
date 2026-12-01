package com.qscrypt.app

import android.content.Context
import org.json.JSONObject

/**
 * The phone linked with a PC into one identity (see core/crates/qscrypt-core/src/link.rs).
 * Each device keeps its own keys; the group card (QSID2) lists both, signed by both,
 * and is what the user shares once linked. Stored per profile.
 */
object Linked {
    private fun prefs(context: Context) = context.getSharedPreferences(Profile.name("qscrypt_link"), Context.MODE_PRIVATE)

    /** group (card), name, safety, fingerprint, devices, signKeys, other (name), at; or null. */
    fun group(context: Context): JSONObject? = prefs(context).getString("group", null)?.let { runCatching { JSONObject(it) }.getOrNull() }

    fun save(context: Context, j: JSONObject) {
        prefs(context).edit().putString("group", j.toString()).apply()
    }

    fun clear(context: Context) {
        prefs(context).edit().clear().apply()
    }

    /** The card to share: the group's when linked, else this phone's own. */
    fun myCard(context: Context): String? =
        group(context)?.optString("group")?.takeIf { it.isNotEmpty() } ?: Identity.public(context)?.optString("card")?.takeIf { it.isNotEmpty() }

    /** Whether a signer key (hex) is one of my linked devices. */
    fun isMine(context: Context, signKey: String): Boolean {
        val keys = group(context)?.optJSONArray("signKeys") ?: return false
        return (0 until keys.length()).any { keys.optString(it).equals(signKey, ignoreCase = true) }
    }
}
