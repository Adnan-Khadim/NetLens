package com.netlens.scanner.core.fingerprint

import android.content.Context
import dagger.hilt.android.qualifiers.ApplicationContext
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class OuiRepository @Inject constructor(
    @ApplicationContext private val context: Context
) {
    private val ouiMap: Map<String, String> by lazy {
        val map = mutableMapOf<String, String>()
        runCatching {
            context.assets.open("oui_prefixes.csv").bufferedReader().useLines { lines ->
                lines.forEach { line ->
                    val idx = line.indexOf(',')
                    if (idx > 0) {
                        val prefix = line.substring(0, idx).trim().uppercase()
                        val vendor = line.substring(idx + 1).trim()
                        if (prefix.length >= 6 && vendor.isNotBlank()) {
                            map[prefix.take(6)] = vendor
                        }
                    }
                }
            }
        }
        map
    }

    fun lookupVendor(mac: String?): String? {
        if (mac.isNullOrBlank()) return null
        val prefix = mac.replace(":", "").replace("-", "").trim().uppercase().take(6)
        return ouiMap[prefix]
    }

    fun search(query: String): List<Pair<String, String>> {
        val q = query.trim().uppercase()
        if (q.isBlank()) return ouiMap.entries.take(20).map { it.key.chunked(2).joinToString(":") to it.value }
        val cleanMac = q.replace(":", "").replace("-", "")
        return ouiMap.entries
            .filter { it.key.startsWith(cleanMac.take(6)) || it.value.uppercase().contains(q) }
            .take(30)
            .map { it.key.chunked(2).joinToString(":") to it.value }
    }
}
