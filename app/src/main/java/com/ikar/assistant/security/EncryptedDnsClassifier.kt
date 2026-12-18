package com.ikar.assistant.security

/**
 * Conservative metadata-only classification. Port 853 is a protocol hint;
 * port 443 is labelled DoH only when a known resolver hostname was previously
 * correlated. No TLS/QUIC payload is decrypted or guessed to be DoH.
 */
internal object EncryptedDnsClassifier {
    private val knownDohHosts = setOf(
        "dns.google",
        "cloudflare-dns.com",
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

    /**
     * Domain visibility is independent of the DoH guess. Unknown HTTPS/QUIC
     * names are marked unverifiable rather than asserted to be malicious or DoH.
     */
    fun domainVisibility(
        protocol: Int,
        destinationPort: Int,
        host: String?,
        encryptedDns: String?
    ): String = when {
        !host.isNullOrBlank() ->
            "Domaine corrélé à une réponse DNS observée (nom non garanti pour les autres connexions vers cette IP)."
        encryptedDns?.startsWith("DoH") == true ->
            "Résolveur DoH probable détecté ; les domaines demandés dans ce canal restent invisibles."
        encryptedDns?.startsWith("DoT") == true ->
            "DNS-over-TLS probable ; les domaines demandés restent invisibles."
        encryptedDns?.startsWith("DoQ") == true ->
            "DNS-over-QUIC probable ; les domaines demandés restent invisibles."
        destinationPort == 443 && (protocol == 6 || protocol == 17) ->
            "HTTPS/QUIC chiffré : aucun nom de domaine fiable n'est disponible. DoH n'est pas confirmé."
        else ->
            "Aucun nom de domaine n'a pu être corrélé à cette connexion."
    }
}
