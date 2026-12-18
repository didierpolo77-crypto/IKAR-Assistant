package com.ikar.assistant.security

/**
 * Conservative metadata-only classification. Port 853 is a strong protocol
 * hint (DoT over TCP, DoQ over UDP). HTTPS/QUIC on 443 is only labelled probable
 * DoH when the correlated hostname is a known public resolver endpoint.
 */
internal object EncryptedDnsClassifier {
    private val knownDohHosts = setOf(
        "dns.google",
        "cloudflare-dns.com",
        "dns.cloudflare.com",
        "mozilla.cloudflare-dns.com",
        "dns.quad9.net",
        "dns.adguard-dns.com",
        "dns.nextdns.io",
        "doh.opendns.com"
    )

    fun classify(protocol: Int, destinationPort: Int, host: String?): String? {
        if (destinationPort == 853) {
            return when (protocol) {
                6 -> "DoT probable (TCP/853)"
                17 -> "DoQ probable (UDP/853)"
                else -> null
            }
        }
        if (destinationPort != 443 || (protocol != 6 && protocol != 17)) return null
        val normalized = host?.trim()?.trimEnd('.')?.lowercase() ?: return null
        return if (knownDohHosts.any { normalized == it || normalized.endsWith(".$it") }) {
            "DoH probable (endpoint connu sur 443)"
        } else null
    }
}
