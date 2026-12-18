package com.ikar.assistant.security

import android.content.Context
import com.adguard.dnslibs.proxy.DnsProxy
import com.adguard.dnslibs.proxy.DnsProxyEvents
import com.adguard.dnslibs.proxy.DnsProxySettings
import com.adguard.dnslibs.proxy.DnsRequestProcessedEvent
import com.adguard.dnslibs.proxy.FilterParams
import com.adguard.dnslibs.proxy.UpstreamSettings
import java.net.InetAddress
import java.util.EnumSet

/**
 * AdGuard DnsLibs proxy used behind IKAR's existing Hev SOCKS relay.
 *
 * The relay forwards DNS messages here; it does not create a second VPN/TUN.
 * DnsLibs handles the DNS message, local filtering, cache, DNSSEC and encrypted
 * upstream transports. Application UID attribution remains in Hev's original
 * flow callback; DnsTunListener does not expose an app UID for each DNS query.
 */
object IkarDnsProxyEngine {
    private const val PREFS = "ikar_security_center"
    private const val DNS_STATS = "ikar_dns_firewall_stats"
    private const val FILTER_ID = 7421

    @Volatile private var proxy: DnsProxy? = null
    @Volatile private var applicationContext: Context? = null
    private val settingsLock = Any()

    @Synchronized
    fun start(context: Context) {
        if (proxy != null) return
        val app = context.applicationContext
        val filterFile = WebReputationStore.exportAdblockFilterFile(app)
        val instance = DnsProxy(app, createSettings(filterFile), DnsProxyEvents { event ->
            recordProcessedEvent(app, event)
        })
        applicationContext = app
        proxy = instance
        app.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putBoolean("dns_firewall_running", true)
            .putString("dns_engine", "AdGuard DnsLibs 2.11.2")
            .apply()
    }

    fun isRunning(): Boolean = proxy != null

    /**
     * Called only by LocalSocks5Relay on its bounded worker pool.
     * handleMessage is thread-safe after initialization according to DnsLibs.
     */
    fun processDnsMessage(query: ByteArray): ByteArray? {
        if (query.size !in 12..65_535) return null
        val current = proxy ?: return null
        return try {
            val response = current.handleMessage(query, null)
            if (response.isNotEmpty()) {
                IkarDnsHostnameCache.recordDnsResponse(response)
                response
            } else {
                servfail(query)
            }
        } catch (_: IllegalStateException) {
            servfail(query)
        } catch (_: RuntimeException) {
            servfail(query)
        }
    }

    /**
     * Atomically publishes the refreshed on-disk filter and tells the running
     * proxy to reload only its filter engine. If the VPN is off, the next start
     * reads the same file.
     */
    fun reloadFilters(context: Context): Boolean {
        val app = context.applicationContext
        val filterFile = WebReputationStore.exportAdblockFilterFile(app)
        val current = proxy ?: return true
        synchronized(settingsLock) {
            current.reapplySettings(
                createSettings(filterFile),
                EnumSet.of(DnsProxy.ReapplyOption.FILTERS)
            )
        }
        return true
    }

    @Synchronized
    fun stop() {
        val current = proxy
        proxy = null
        runCatching { current?.close() }
        val context = applicationContext
        applicationContext = null
        context?.getSharedPreferences(PREFS, Context.MODE_PRIVATE)?.edit()
            ?.putBoolean("dns_firewall_running", false)
            ?.apply()
    }

    private fun createSettings(filterFile: java.io.File): DnsProxySettings {
        val primary = UpstreamSettings().apply {
            // Quad9 malware-blocking encrypted resolver; static bootstrap IPs avoid
            // a plaintext bootstrap lookup for dns.quad9.net.
            address = "https://dns.quad9.net/dns-query"
            serverIps = listOf(
                byteArrayOf(9, 9, 9, 9),
                byteArrayOf(149.toByte(), 112, 112, 112)
            )
            id = 1
        }
        val fallback = UpstreamSettings().apply {
            // Cloudflare provides a separate encrypted fallback if Quad9 is unavailable.
            address = "https://cloudflare-dns.com/dns-query"
            serverIps = listOf(
                byteArrayOf(1, 1, 1, 1),
                byteArrayOf(1, 0, 0, 1)
            )
            id = 2
        }
        val filter = FilterParams().apply {
            id = FILTER_ID
            data = filterFile.absolutePath
            inMemory = false
        }
        return DnsProxySettings().apply {
            setUpstreams(listOf(primary))
            setFallbacks(listOf(fallback))
            setFilterParams(listOf(filter))
            setDnsCacheSize(4096)
            setBlockedResponseTtlSecs(600)
            setAdblockRulesBlockingMode(DnsProxySettings.BlockingMode.NXDOMAIN)
            setHostsRulesBlockingMode(DnsProxySettings.BlockingMode.NXDOMAIN)
            setEnableDNSSECOK(true)
            setEnableFallbackOnUpstreamsFailure(true)
            setEnableServfailOnUpstreamsFailure(true)
            setEnableParallelUpstreamQueries(false)
            setEnableHttp3(false)
            setIpv6Available(true)
            setOptimisticCache(false)
            setUpstreamTimeoutMs(8_000)
        }
    }

    private fun recordProcessedEvent(context: Context, event: DnsRequestProcessedEvent) {
        val rules = event.getRules().orEmpty().filter { it.isNotBlank() }
        val blockReason = event.getBlockingReason()?.toString().orEmpty()
        val status = event.getStatus().orEmpty()
        val blocked = (blockReason.isNotBlank() && !blockReason.equals("NONE", true)) ||
            status.contains("blocked", ignoreCase = true)
        val reason = when {
            rules.isNotEmpty() -> rules.take(4).joinToString(" ; ")
            blockReason.isNotBlank() && !blockReason.equals("NONE", true) -> blockReason
            !event.getError().isNullOrBlank() -> event.getError()
            status.isNotBlank() -> status
            else -> "Requête DNS traitée par AdGuard DnsLibs"
        }
        FirewallTelemetryStore.recordDnsEvent(
            domain = event.getDomain().orEmpty(),
            queryType = event.getType().orEmpty(),
            status = status,
            blocked = blocked,
            reason = reason,
            rules = rules,
            cacheHit = event.isCacheHit(),
            dnssec = event.isDNSSEC(),
            elapsedMillis = event.getElapsed(),
            upstreamId = event.getUpstreamId(),
            timestamp = event.getStartTime()
        )

        val stats = context.getSharedPreferences(DNS_STATS, Context.MODE_PRIVATE)
        val editor = stats.edit().putString("last_domain", event.getDomain().orEmpty())
        if (blocked) editor.putLong("blocked_count", stats.getLong("blocked_count", 0L) + 1L)
        else editor.putLong("allowed_count", stats.getLong("allowed_count", 0L) + 1L)
        if (!event.getError().isNullOrBlank()) editor.putLong("error_count", stats.getLong("error_count", 0L) + 1L)
        editor.apply()
    }

    private fun servfail(query: ByteArray): ByteArray? {
        if (query.size < 12) return null
        val response = query.copyOf()
        val flags = ((response[2].toInt() and 0xff) shl 8) or (response[3].toInt() and 0xff)
        val nextFlags = (flags or 0x8000 or 0x0002) and 0xfff0
        response[2] = (nextFlags ushr 8).toByte()
        response[3] = nextFlags.toByte()
        for (offset in 6..11 step 2) {
            response[offset] = 0
            response[offset + 1] = 0
        }
        return response
    }
}
