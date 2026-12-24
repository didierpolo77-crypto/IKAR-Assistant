package com.ikar.assistant.security

import android.content.Context
import com.adguard.dnslibs.proxy.DnsProxy
import com.adguard.dnslibs.proxy.DnsProxyEvents
import com.adguard.dnslibs.proxy.DnsProxySettings
import com.adguard.dnslibs.proxy.DnsRequestProcessedEvent
import com.adguard.dnslibs.proxy.UpstreamSettings
import java.io.Closeable
import java.util.concurrent.atomic.AtomicBoolean

/**
 * DNS resolver/filter engine owned by the existing IKAR VPN service.
 * It uses encrypted upstreams; it does not create another VpnService or TUN.
 */
internal class IkarDnsEngine(
    context: Context,
    private val onResponse: (ByteArray) -> Unit = {},
    private val onEvent: (DnsRequestProcessedEvent) -> Unit = {}
) : Closeable {
    private val closed = AtomicBoolean(false)
    private val proxy: DnsProxy

    init {
        val settings = DnsProxySettings.getDefault().apply {
            upstreams = listOf(
                UpstreamSettings("https://dns.cloudflare.com/dns-query", listOf("1.1.1.1"), emptyList(), 1),
                UpstreamSettings("tls://dns.adguard-dns.com", listOf("94.140.14.14"), emptyList(), 2)
            )
            dnsCacheSize = 1024
            optimisticCache = false
            enableHttp3 = false
            enableFallbackOnUpstreamsFailure = true
            upstreamTimeoutMs = 6000
        }
        proxy = DnsProxy(context.applicationContext, settings, object : DnsProxyEvents {
            override fun onRequestProcessed(event: DnsRequestProcessedEvent) {
                runCatching { onEvent(event) }
            }
        })
    }

    /** Returns a complete DNS response, or null when the engine cannot process the query. */
    fun resolve(query: ByteArray): ByteArray? {
        if (closed.get() || query.size !in 12..MAX_DNS_MESSAGE) return null
        return runCatching {
            proxy.handleMessage(query, null).takeIf { it.size in 12..MAX_DNS_MESSAGE }
                ?.also { onResponse(it) }
        }.getOrNull()
    }

    override fun close() {
        if (closed.compareAndSet(false, true)) runCatching { proxy.close() }
    }

    companion object { private const val MAX_DNS_MESSAGE = 65_535 }
}
