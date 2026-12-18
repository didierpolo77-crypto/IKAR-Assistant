package com.ikar.assistant.security

import android.content.Context
import android.net.ConnectivityManager
import android.os.Build
import android.os.Process
import android.os.SystemClock
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.LinkedHashMap

/**
 * Resolves the owner UID of an ORIGINAL packet tuple captured before TUN-to-SOCKS
 * translation. This class must never receive the SOCKS relay's translated socket.
 *
 * Android only exposes owner lookup to the currently active VpnService and only
 * for TCP/UDP. An unresolved UID is represented as null; callers must not guess.
 */
class AndroidFlowOwnerResolver(context: Context) {
    data class AppIdentity(
        val packageName: String,
        val label: String
    )

    data class Attribution(
        val uid: Int,
        /** A UID can be shared by more than one package. Keep every package. */
        val applications: List<AppIdentity>
    )

    private data class CacheEntry(
        val attribution: Attribution,
        val expiresAtElapsedMs: Long
    )

    private val appContext = context.applicationContext
    private val connectivity = appContext.getSystemService(ConnectivityManager::class.java)
    private val packageManager = appContext.packageManager
    private val cache = object : LinkedHashMap<String, CacheEntry>(128, 0.75f, true) {}

    /**
     * [sourceAddress]/[sourcePort] and [destinationAddress]/[destinationPort]
     * must come from the original outbound IP packet read from the TUN, before
     * Hev or any SOCKS relay rewrites the tuple.
     *
     * [protocol] accepts IPPROTO_TCP (6) or IPPROTO_UDP (17).
     */
    fun resolve(
        sourceAddress: ByteArray,
        sourcePort: Int,
        destinationAddress: ByteArray,
        destinationPort: Int,
        protocol: Int
    ): Attribution? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return null
        if (protocol != IPPROTO_TCP && protocol != IPPROTO_UDP) return null
        if (sourcePort !in 1..65535 || destinationPort !in 1..65535) return null

        val localAddress = runCatching { InetAddress.getByAddress(sourceAddress) }.getOrNull() ?: return null
        val remoteAddress = runCatching { InetAddress.getByAddress(destinationAddress) }.getOrNull() ?: return null
        if (localAddress.address.size != remoteAddress.address.size) return null

        val local = InetSocketAddress(localAddress, sourcePort)
        val remote = InetSocketAddress(remoteAddress, destinationPort)
        val key = "${protocol}:${localAddress.hostAddress}:$sourcePort>${remoteAddress.hostAddress}:$destinationPort"
        val now = SystemClock.elapsedRealtime()

        synchronized(cache) {
            val cached = cache[key]
            if (cached != null && cached.expiresAtElapsedMs > now) {
                return cached.attribution
            }
            if (cached != null) cache.remove(key)
        }

        val uid = runCatching {
            connectivity.getConnectionOwnerUid(protocol, local, remote)
        }.getOrDefault(Process.INVALID_UID)

        if (uid == Process.INVALID_UID || uid < 0) return null

        val resolved = attribution(uid)
        synchronized(cache) {
            cache[key] = CacheEntry(resolved, now + CACHE_TTL_MS)
            while (cache.size > MAX_CACHE_ENTRIES) {
                val eldest = cache.entries.iterator()
                if (!eldest.hasNext()) break
                eldest.next()
                eldest.remove()
            }
        }
        return resolved
    }

    fun clearCache() {
        synchronized(cache) { cache.clear() }
    }

    private fun attribution(uid: Int): Attribution {
        val apps = packageManager.getPackagesForUid(uid).orEmpty().map { packageName ->
            val label = runCatching {
                packageManager.getApplicationLabel(
                    packageManager.getApplicationInfo(packageName, 0)
                ).toString()
            }.getOrDefault(packageName)
            AppIdentity(packageName, label)
        }
        return Attribution(uid, apps)
    }

    companion object {
        const val IPPROTO_TCP = 6
        const val IPPROTO_UDP = 17
        private const val CACHE_TTL_MS = 60_000L
        private const val MAX_CACHE_ENTRIES = 2048
    }
}
