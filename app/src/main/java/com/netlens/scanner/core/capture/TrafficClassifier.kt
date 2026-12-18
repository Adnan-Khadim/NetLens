package com.netlens.scanner.core.capture

import com.netlens.scanner.core.capture.model.PacketDirection
import com.netlens.scanner.core.capture.model.PacketSummary
import com.netlens.scanner.core.capture.model.Protocol
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Maps ports, protocols, and destination domains/SNIs into plain-English service purposes
 * and provider labels so users can immediately understand what traffic is entering/leaving.
 */
@Singleton
class TrafficClassifier @Inject constructor() {

    fun classify(
        protocol: Protocol,
        srcPort: Int,
        dstPort: Int,
        hostOrSni: String?,
        tlsVersion: String? = null,
        tlsAlpn: String? = null
    ): Pair<String, String?> {
        val port = if (dstPort > 0 && dstPort < 49152) dstPort else srcPort
        val provider = classifyProvider(hostOrSni)

        val service = when {
            protocol == Protocol.DNS -> "Domain Name Lookup"
            protocol == Protocol.MDNS -> "Local Device Discovery (mDNS)"
            protocol == Protocol.SSDP -> "UPnP / Media Discovery (SSDP)"
            protocol == Protocol.DHCP -> "IP Address Lease (DHCP)"
            protocol == Protocol.ARP -> "LAN MAC Resolution (ARP)"
            protocol == Protocol.ICMP || protocol == Protocol.ICMPV6 -> "Network Reachability (Ping/ICMP)"
            protocol == Protocol.QUIC -> if (provider != null) "$provider (QUIC)" else "HTTP/3 & Streaming (QUIC)"
            protocol == Protocol.TLS -> buildString {
                append(provider ?: "Encrypted Web / API")
                if (!tlsVersion.isNullOrBlank()) append(" • $tlsVersion")
                if (!tlsAlpn.isNullOrBlank()) append(" ($tlsAlpn)")
            }
            protocol == Protocol.HTTP -> "Unencrypted Web (HTTP)"
            port == 21 -> "FTP File Transfer (Cleartext)"
            port == 22 -> "SSH Encrypted Shell"
            port == 23 -> "Telnet Remote Shell (Cleartext)"
            port == 25 || port == 587 -> "Outbound Email (SMTP)"
            port == 123 -> "Clock Sync (NTP)"
            port == 445 -> "Windows/NAS File Share (SMB)"
            port == 554 -> "Live Video Stream (RTSP)"
            port == 853 -> "Encrypted DNS (DoT)"
            port == 993 || port == 995 -> "Encrypted Email (IMAPS/POP3S)"
            port == 5228 || port == 5222 -> "Push Notifications / Messaging"
            port == 5555 -> "Android Wireless ADB"
            provider != null -> provider
            protocol == Protocol.TCP -> "TCP Data Stream"
            protocol == Protocol.UDP -> "UDP Datagram Stream"
            else -> "Network Traffic"
        }
        return service to provider
    }

    fun describePacketPlainEnglish(summary: PacketSummary): String {
        val dirWord = when (summary.direction) {
            PacketDirection.OUTBOUND -> "Outgoing request/data sent"
            PacketDirection.INBOUND -> "Incoming response/data received"
            PacketDirection.LOCAL -> "Local network frame"
        }
        val app = summary.appName ?: "System"
        val (service, _) = classify(
            protocol = summary.appProtocol,
            srcPort = summary.srcPort,
            dstPort = summary.dstPort,
            hostOrSni = summary.dstHostOrSni,
            tlsVersion = summary.tlsVersion,
            tlsAlpn = summary.tlsAlpn
        )
        val serverIp = if (summary.direction == PacketDirection.INBOUND) summary.srcIp else summary.dstIp
        val serverPort = if (summary.direction == PacketDirection.INBOUND) summary.srcPort else summary.dstPort
        val hostPart = summary.dstHostOrSni?.let { "$it ($serverIp:$serverPort)" }
            ?: "$serverIp${if (serverPort > 0) ":$serverPort" else ""}"

        val extras = buildList {
            if (summary.hasCleartextRisk) add("Unencrypted cleartext traffic")
            if (summary.isRetransmit) add("TCP retransmission detected")
            if (summary.tcpFlags?.isError == true) add("Connection reset (RST)")
            summary.dnsLatencyMs?.let { add("DNS resolved in ${it}ms") }
            summary.tcpRttMs?.let { add("TCP handshake ${it}ms") }
        }
        val suffix = if (extras.isEmpty()) "" else " — ${extras.joinToString("; ")}"
        return "$dirWord by $app using $service to $hostPart$suffix."
    }

    private fun classifyProvider(host: String?): String? {
        val h = host?.lowercase()?.takeIf { it.isNotBlank() } ?: return null
        return when {
            h.contains("youtube") || h.contains("googlevideo") || h.contains("ytimg") -> "YouTube Video"
            h.contains("whatsapp") -> "WhatsApp"
            h.contains("instagram") || h.contains("cdninstagram") -> "Instagram"
            h.contains("facebook") || h.contains("fbcdn") || h.contains("fbsbx") -> "Facebook / Meta"
            h.contains("tiktok") || h.contains("byteoversea") || h.contains("muscdn") -> "TikTok"
            h.contains("netflix") || h.contains("nflxvideo") -> "Netflix Streaming"
            h.contains("spotify") || h.contains("scdn.co") -> "Spotify"
            h.contains("openai") || h.contains("chatgpt") -> "OpenAI / ChatGPT"
            h.contains("github") || h.contains("githubusercontent") -> "GitHub"
            h.contains("cloudflare") || h.contains("1dot1dot1dot1") -> "Cloudflare"
            h.contains("googleapis") || h.contains("gstatic") || h.contains("google") || h.contains("1e100.net") -> "Google Services"
            h.contains("amazonaws") || h.contains("cloudfront") -> "AWS / CloudFront"
            h.contains("microsoft") || h.contains("azure") || h.contains("live.com") || h.contains("office") -> "Microsoft / Azure"
            h.contains("apple") || h.contains("icloud") || h.contains("mzstatic") -> "Apple / iCloud"
            h.contains("doubleclick") || h.contains("googlesyndication") || h.contains("app-measurement") ||
                h.contains("adservice") || h.contains("crashlytics") || h.contains("analytics") -> "Ads / Telemetry"
            else -> null
        }
    }
}
