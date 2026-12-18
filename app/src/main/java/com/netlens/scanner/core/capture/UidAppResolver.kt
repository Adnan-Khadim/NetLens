package com.netlens.scanner.core.capture

import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.system.OsConstants
import com.netlens.scanner.core.capture.model.Protocol
import dagger.hilt.android.qualifiers.ApplicationContext
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentHashMap
import javax.inject.Inject
import javax.inject.Singleton

data class ResolvedAppInfo(
    val uid: Int,
    val appName: String,
    val packageName: String?
)

/**
 * Resolves Android UID and application label/package for captured 5-tuples on Android 10+ (API 29+).
 */
@Singleton
class UidAppResolver @Inject constructor(
    @ApplicationContext private val context: Context
) {
    private val connectivityManager: ConnectivityManager? =
        context.getSystemService(ConnectivityManager::class.java)
    private val packageManager: PackageManager = context.packageManager
    private val uidCache = ConcurrentHashMap<Int, ResolvedAppInfo>()

    fun resolveApp(
        transportProtocol: Protocol,
        srcIp: String,
        srcPort: Int,
        dstIp: String,
        dstPort: Int
    ): ResolvedAppInfo? {
        val osProto = when (transportProtocol) {
            Protocol.TCP -> OsConstants.IPPROTO_TCP
            Protocol.UDP -> OsConstants.IPPROTO_UDP
            else -> return null
        }
        if (srcPort <= 0 || dstPort <= 0) return null

        val uid = runCatching {
            val cm = connectivityManager ?: return null
            val local = InetSocketAddress(InetAddress.getByName(srcIp), srcPort)
            val remote = InetSocketAddress(InetAddress.getByName(dstIp), dstPort)
            cm.getConnectionOwnerUid(osProto, local, remote)
        }.getOrDefault(-1)

        if (uid <= 0) return null
        return resolveByUid(uid)
    }

    fun resolveByUid(uid: Int): ResolvedAppInfo {
        if (uid < 0) return ResolvedAppInfo(-1, "System / Unknown", null)
        uidCache[uid]?.let { return it }

        val info = runCatching {
            val packages = packageManager.getPackagesForUid(uid)
            val pkg = packages?.firstOrNull()
            val label = if (pkg != null) {
                val appInfo = packageManager.getApplicationInfo(pkg, 0)
                packageManager.getApplicationLabel(appInfo).toString()
            } else {
                packageManager.getNameForUid(uid) ?: "UID $uid"
            }
            ResolvedAppInfo(uid = uid, appName = label, packageName = pkg)
        }.getOrElse {
            ResolvedAppInfo(uid = uid, appName = "UID $uid", packageName = null)
        }

        if (uidCache.size > 512) uidCache.clear()
        uidCache[uid] = info
        return info
    }
}
