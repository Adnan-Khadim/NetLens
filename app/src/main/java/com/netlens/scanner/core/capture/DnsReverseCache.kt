package com.netlens.scanner.core.capture

import javax.inject.Inject
import javax.inject.Singleton

/**
 * Thread-safe bounded LRU reverse-DNS cache (`ip -> domain`, max 2,000 entries) plus
 * per-session first-seen domain tracking for `new_domain` flagging.
 */
@Singleton
class DnsReverseCache @Inject constructor() {

    private val lock = Any()
    private val cache = object : LinkedHashMap<String, String>(256, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, String>?): Boolean =
            size > MAX_ENTRIES
    }
    private val firstSeenDomains = HashSet<String>()

    fun put(ip: String, domain: String) {
        if (ip.isBlank() || domain.isBlank()) return
        synchronized(lock) {
            cache[ip] = domain
        }
    }

    fun lookup(ip: String): String? = synchronized(lock) {
        cache[ip]
    }

    /**
     * Marks [domain] as seen in the current session. Returns `true` only on the very first
     * packet referencing this domain in the active session.
     */
    fun markDomainSeen(domain: String?): Boolean {
        val clean = domain?.trim()?.lowercase()?.takeIf { it.isNotBlank() } ?: return false
        synchronized(lock) {
            return firstSeenDomains.add(clean)
        }
    }

    fun resetSessionDomains() {
        synchronized(lock) {
            firstSeenDomains.clear()
        }
    }

    fun clearAll() {
        synchronized(lock) {
            cache.clear()
            firstSeenDomains.clear()
        }
    }

    /**
     * Resolves a human-readable destination host label in priority order:
     * TLS SNI -> HTTP Host -> NetLens LAN Device Name -> DnsReverseCache -> null.
     */
    fun resolvePreferredHost(
        sni: String?,
        httpHost: String?,
        lanDeviceName: String?,
        ip: String
    ): String? {
        return sni?.takeIf { it.isNotBlank() }
            ?: httpHost?.takeIf { it.isNotBlank() }
            ?: lanDeviceName?.takeIf { it.isNotBlank() }
            ?: lookup(ip)
    }

    companion object {
        const val MAX_ENTRIES = 2_000
    }
}
