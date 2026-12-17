package com.qscrypt.app

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities

/**
 * Whether the phone is online, for the "offline only" policy: a working
 * internet connection as Android itself judges it (a network it validated,
 * the check behind "Connected, no internet"), on any network, not only the
 * default one. A Wi-Fi without internet, or mobile data with no balance, does
 * not count. Needs only ACCESS_NETWORK_STATE; QsCrypt itself still has no
 * INTERNET permission and sends nothing.
 */
object Net {
    private var app: Context? = null

    fun init(context: Context) {
        app = context.applicationContext
    }

    /** The connections that reach the internet now ("الواي فاي", "بيانات الجوال"…). */
    @Suppress("DEPRECATION")
    fun connections(): List<String> {
        val cm = app?.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return emptyList()
        val out = LinkedHashSet<String>()
        for (n in cm.allNetworks) {
            val c = cm.getNetworkCapabilities(n) ?: continue
            if (!c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) || !c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) continue
            out.add(
                when {
                    c.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "VPN"
                    c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "الواي فاي"
                    c.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "بيانات الجوال"
                    c.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "شبكة سلكية"
                    c.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH) -> "البلوتوث"
                    else -> "شبكة"
                },
            )
        }
        return out.toList()
    }

    /** Online when Android sees a working internet connection; when it cannot be asked, online (the file stays shut). */
    fun online(): Boolean = runCatching { connections().isNotEmpty() }.getOrDefault(true)

    /** What to tell the user when a file refused to open online. */
    fun advice(lead: String, then: String = "ثم حاول"): String {
        val via = runCatching { connections() }.getOrDefault(emptyList())
        val where = if (via.isEmpty()) "" else " (يعمل الآن: ${via.joinToString(" و")})"
        return "$lead$where. افصله أو فعّل وضع الطيران $then. الشبكة التي لا إنترنت فيها لا تُحسب."
    }
}
