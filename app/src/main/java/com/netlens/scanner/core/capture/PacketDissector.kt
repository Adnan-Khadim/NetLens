package com.netlens.scanner.core.capture

import com.netlens.scanner.core.capture.model.DissectedPacket
import com.netlens.scanner.core.capture.model.HeaderNode
import com.netlens.scanner.core.capture.model.PacketDirection
import com.netlens.scanner.core.capture.model.PacketSummary
import com.netlens.scanner.core.capture.model.PassiveHostObservation
import com.netlens.scanner.core.capture.model.Protocol
import com.netlens.scanner.core.capture.model.TcpFlags
import java.net.InetAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Pure-Kotlin L2/L3/L4/L7 packet dissector built on [ByteBuffer] with strict bounds checking.
 */
@Singleton
class PacketDissector @Inject constructor(
    private val reverseCache: DnsReverseCache,
    private val trafficClassifier: TrafficClassifier
) {
    constructor() : this(DnsReverseCache(), TrafficClassifier())

    fun lookupCachedDomain(ip: String): String? = reverseCache.lookup(ip)

    fun clearDnsCache() {
        reverseCache.clearAll()
    }

    fun dissect(
        rawBytes: ByteArray,
        packetId: Long,
        timestampMicros: Long,
        direction: PacketDirection = PacketDirection.OUTBOUND,
        linkType: Int = PcapFileWriter.LINKTYPE_RAW,
        pcapFileOffset: Long = -1L,
        interfaceLabel: String = "tun0",
        uid: Int = -1,
        appName: String? = null,
        appPackage: String? = null,
        resolvedDeviceName: String? = null
    ): DissectedPacket {
        val len = rawBytes.size
        val layers = ArrayList<HeaderNode>(5)
        layers.add(
            HeaderNode(
                title = "Frame $packetId",
                value = "$len bytes on $interfaceLabel",
                byteStart = 0,
                byteLength = len,
                children = listOf(
                    HeaderNode("Length", "$len bytes", 0, len),
                    HeaderNode("Interface", interfaceLabel, 0, 0)
                )
            )
        )

        var offset = 0
        var etherType = -1
        var srcMac: String? = null
        var dstMac: String? = null

        when (linkType) {
            PcapFileWriter.LINKTYPE_ETHERNET -> {
                if (len >= 14) {
                    dstMac = formatMac(rawBytes, 0)
                    srcMac = formatMac(rawBytes, 6)
                    etherType = u16(rawBytes, 12)
                    var l2Len = 14
                    if (etherType == 0x8100 && len >= 18) {
                        etherType = u16(rawBytes, 16)
                        l2Len = 18
                    }
                    layers.add(
                        HeaderNode(
                            title = "Ethernet II",
                            value = "$srcMac -> $dstMac (0x${etherType.toString(16).padStart(4, '0')})",
                            byteStart = 0,
                            byteLength = l2Len,
                            children = listOf(
                                HeaderNode("Destination MAC", dstMac, 0, 6),
                                HeaderNode("Source MAC", srcMac, 6, 6),
                                HeaderNode("EtherType", "0x${etherType.toString(16).padStart(4, '0')}", 12, 2)
                            )
                        )
                    )
                    offset = l2Len
                }
            }
            PcapFileWriter.LINKTYPE_LINUX_SLL -> {
                if (len >= 16) {
                    val addrLen = u16(rawBytes, 4).coerceAtMost(8)
                    if (addrLen == 6) {
                        srcMac = formatMac(rawBytes, 6)
                    }
                    etherType = u16(rawBytes, 14)
                    layers.add(
                        HeaderNode(
                            title = "Linux Cooked Capture",
                            value = "Proto 0x${etherType.toString(16).padStart(4, '0')}",
                            byteStart = 0,
                            byteLength = 16,
                            children = listOf(
                                HeaderNode("Address", srcMac ?: "--", 6, addrLen),
                                HeaderNode("Protocol", "0x${etherType.toString(16).padStart(4, '0')}", 14, 2)
                            )
                        )
                    )
                    offset = 16
                }
            }
            else -> {
                // LINKTYPE_RAW: starts directly at IPv4/IPv6 header
                if (len >= 1) {
                    val v = (rawBytes[0].toInt() ushr 4) and 0x0F
                    etherType = when (v) {
                        4 -> 0x0800
                        6 -> 0x86DD
                        else -> -1
                    }
                }
            }
        }

        // Handle ARP
        if (etherType == 0x0806 && offset + 28 <= len) {
            val arpRes = dissectArp(rawBytes, offset)
            layers.add(arpRes.node)
            val summary = PacketSummary(
                id = packetId,
                timestampMicros = timestampMicros,
                direction = direction,
                ipVersion = 0,
                srcIp = arpRes.senderIp,
                dstIp = arpRes.targetIp,
                srcPort = 0,
                dstPort = 0,
                transportProtocol = Protocol.ARP,
                appProtocol = Protocol.ARP,
                lengthBytes = len,
                capturedLengthBytes = len,
                infoSummary = arpRes.info,
                tcpFlags = null,
                uid = uid,
                appName = appName,
                appPackage = appPackage,
                resolvedDeviceName = resolvedDeviceName,
                pcapFileOffset = pcapFileOffset,
                hasCleartextRisk = false,
                interfaceLabel = interfaceLabel,
                srcMac = arpRes.senderMac,
                dstMac = arpRes.targetMac,
                flowKey = canonicalFlowKey(Protocol.ARP, arpRes.senderIp, 0, arpRes.targetIp, 0)
            )
            return DissectedPacket(summary, layers, rawBytes)
        }

        var ipVersion = 0
        var srcIp = "0.0.0.0"
        var dstIp = "0.0.0.0"
        var ipProto = -1
        var ipPayloadOffset = offset
        var ipEndOffset = len

        if ((etherType == 0x0800 || (etherType == -1 && offset < len && ((rawBytes[offset].toInt() ushr 4) and 0x0F) == 4)) &&
            offset + 20 <= len
        ) {
            val verIhl = rawBytes[offset].toInt() and 0xFF
            val version = (verIhl ushr 4) and 0x0F
            val ihl = (verIhl and 0x0F) * 4
            if (version == 4 && ihl >= 20 && offset + ihl <= len) {
                ipVersion = 4
                val totalLen = u16(rawBytes, offset + 2).coerceAtLeast(ihl)
                val idField = u16(rawBytes, offset + 4)
                val flagsFrag = u16(rawBytes, offset + 6)
                val ttl = u8(rawBytes, offset + 8)
                ipProto = u8(rawBytes, offset + 9)
                val checksum = u16(rawBytes, offset + 10)
                srcIp = formatIpv4(rawBytes, offset + 12)
                dstIp = formatIpv4(rawBytes, offset + 16)
                ipPayloadOffset = offset + ihl
                ipEndOffset = (offset + totalLen).coerceAtMost(len)

                layers.add(
                    HeaderNode(
                        title = "Internet Protocol Version 4",
                        value = "Src: $srcIp, Dst: $dstIp",
                        byteStart = offset,
                        byteLength = ihl,
                        children = listOf(
                            HeaderNode("Version", "4", offset, 1),
                            HeaderNode("Header Length", "$ihl bytes", offset, 1),
                            HeaderNode("Total Length", "$totalLen", offset + 2, 2),
                            HeaderNode("Identification", "0x${idField.toString(16).padStart(4, '0')}", offset + 4, 2),
                            HeaderNode("Flags / Frag Offset", "0x${flagsFrag.toString(16).padStart(4, '0')}", offset + 6, 2),
                            HeaderNode("Time to Live", "$ttl", offset + 8, 1),
                            HeaderNode("Protocol", "${protoName(ipProto)} ($ipProto)", offset + 9, 1),
                            HeaderNode("Header Checksum", "0x${checksum.toString(16).padStart(4, '0')}", offset + 10, 2),
                            HeaderNode("Source Address", srcIp, offset + 12, 4),
                            HeaderNode("Destination Address", dstIp, offset + 16, 4)
                        )
                    )
                )
            }
        } else if ((etherType == 0x86DD || (etherType == -1 && offset < len && ((rawBytes[offset].toInt() ushr 4) and 0x0F) == 6)) &&
            offset + 40 <= len
        ) {
            val version = (rawBytes[offset].toInt() ushr 4) and 0x0F
            if (version == 6) {
                ipVersion = 6
                val payloadLen = u16(rawBytes, offset + 4)
                ipProto = u8(rawBytes, offset + 6)
                val hopLimit = u8(rawBytes, offset + 7)
                srcIp = formatIpv6(rawBytes, offset + 8)
                dstIp = formatIpv6(rawBytes, offset + 24)
                ipPayloadOffset = offset + 40
                ipEndOffset = (ipPayloadOffset + payloadLen).coerceAtMost(len)

                layers.add(
                    HeaderNode(
                        title = "Internet Protocol Version 6",
                        value = "Src: $srcIp, Dst: $dstIp",
                        byteStart = offset,
                        byteLength = 40,
                        children = listOf(
                            HeaderNode("Version", "6", offset, 1),
                            HeaderNode("Payload Length", "$payloadLen", offset + 4, 2),
                            HeaderNode("Next Header", "${protoName(ipProto)} ($ipProto)", offset + 6, 1),
                            HeaderNode("Hop Limit", "$hopLimit", offset + 7, 1),
                            HeaderNode("Source Address", srcIp, offset + 8, 16),
                            HeaderNode("Destination Address", dstIp, offset + 24, 16)
                        )
                    )
                )
            }
        }

        var srcPort = 0
        var dstPort = 0
        var transportProto = Protocol.UNKNOWN
        var appProto = Protocol.UNKNOWN
        var tcpFlags: TcpFlags? = null
        var appOffset = ipPayloadOffset
        var appLen = 0
        var infoSummary = "Raw frame ($len bytes)"
        var sniOrHttpHost: String? = null
        var hasCleartextRisk = false
        var dnsRcode: Int? = null
        var dnsTxId: Int? = null
        var dnsIsResponse = false
        var httpStatusCode: Int? = null
        var tlsVersion: String? = null
        var tlsAlpn: String? = null
        var ja3Hash: String? = null
        var isLegacyTls = false
        var tcpSeq: Long? = null
        var tcpPayloadLen = 0

        when (ipProto) {
            6 -> if (ipPayloadOffset + 20 <= ipEndOffset) {
                transportProto = Protocol.TCP
                appProto = Protocol.TCP
                srcPort = u16(rawBytes, ipPayloadOffset)
                dstPort = u16(rawBytes, ipPayloadOffset + 2)
                val seq = u32(rawBytes, ipPayloadOffset + 4)
                val ack = u32(rawBytes, ipPayloadOffset + 8)
                val dataOffByte = u8(rawBytes, ipPayloadOffset + 12)
                val tcpHeaderLen = ((dataOffByte ushr 4) and 0x0F) * 4
                val flagsByte = u8(rawBytes, ipPayloadOffset + 13)
                val window = u16(rawBytes, ipPayloadOffset + 14)
                val checksum = u16(rawBytes, ipPayloadOffset + 16)

                val validHeaderLen = tcpHeaderLen.coerceIn(20, (ipEndOffset - ipPayloadOffset).coerceAtLeast(20))
                val flags = TcpFlags(
                    fin = (flagsByte and 0x01) != 0,
                    syn = (flagsByte and 0x02) != 0,
                    rst = (flagsByte and 0x04) != 0,
                    psh = (flagsByte and 0x08) != 0,
                    ack = (flagsByte and 0x10) != 0,
                    urg = (flagsByte and 0x20) != 0
                )
                tcpFlags = flags
                tcpSeq = seq
                appOffset = (ipPayloadOffset + validHeaderLen).coerceAtMost(ipEndOffset)
                appLen = (ipEndOffset - appOffset).coerceAtLeast(0)
                tcpPayloadLen = appLen

                layers.add(
                    HeaderNode(
                        title = "Transmission Control Protocol",
                        value = "Src Port: $srcPort, Dst Port: $dstPort, ${flags.shortLabel()} Len: $appLen",
                        byteStart = ipPayloadOffset,
                        byteLength = validHeaderLen,
                        children = listOf(
                            HeaderNode("Source Port", "$srcPort", ipPayloadOffset, 2),
                            HeaderNode("Destination Port", "$dstPort", ipPayloadOffset + 2, 2),
                            HeaderNode("Sequence Number", "$seq", ipPayloadOffset + 4, 4),
                            HeaderNode("Acknowledgment Number", "$ack", ipPayloadOffset + 8, 4),
                            HeaderNode("Header Length", "$validHeaderLen bytes", ipPayloadOffset + 12, 1),
                            HeaderNode("Flags", flags.shortLabel().ifEmpty { "0x${flagsByte.toString(16)}" }, ipPayloadOffset + 13, 1),
                            HeaderNode("Window Size", "$window", ipPayloadOffset + 14, 2),
                            HeaderNode("Checksum", "0x${checksum.toString(16).padStart(4, '0')}", ipPayloadOffset + 16, 2)
                        )
                    )
                )

                infoSummary = "$srcPort → $dstPort ${flags.shortLabel()} Seq=$seq Ack=$ack Win=$window Len=$appLen".trim()

                if (appLen > 0) {
                    val l7 = dissectTcpPayload(rawBytes, appOffset, appLen, srcPort, dstPort)
                    appProto = l7.protocol
                    l7.layer?.let { layers.add(it) }
                    l7.info?.let { infoSummary = it }
                    l7.hostOrSni?.let { sniOrHttpHost = it }
                    hasCleartextRisk = l7.hasCleartextRisk
                    httpStatusCode = l7.httpStatusCode
                    tlsVersion = l7.tlsVersion
                    tlsAlpn = l7.tlsAlpn
                    ja3Hash = l7.ja3Hash
                    isLegacyTls = l7.isLegacyTls
                } else {
                    if (srcPort in TLS_PORTS || dstPort in TLS_PORTS) {
                        appProto = Protocol.TLS
                    }
                    if (srcPort in CLEARTEXT_TCP_PORTS || dstPort in CLEARTEXT_TCP_PORTS) {
                        hasCleartextRisk = true
                    }
                }
            }

            17 -> if (ipPayloadOffset + 8 <= ipEndOffset) {
                transportProto = Protocol.UDP
                appProto = Protocol.UDP
                srcPort = u16(rawBytes, ipPayloadOffset)
                dstPort = u16(rawBytes, ipPayloadOffset + 2)
                val udpLen = u16(rawBytes, ipPayloadOffset + 4)
                val checksum = u16(rawBytes, ipPayloadOffset + 6)
                appOffset = ipPayloadOffset + 8
                appLen = (ipEndOffset - appOffset).coerceAtLeast(0)

                layers.add(
                    HeaderNode(
                        title = "User Datagram Protocol",
                        value = "Src Port: $srcPort, Dst Port: $dstPort, Len: $appLen",
                        byteStart = ipPayloadOffset,
                        byteLength = 8,
                        children = listOf(
                            HeaderNode("Source Port", "$srcPort", ipPayloadOffset, 2),
                            HeaderNode("Destination Port", "$dstPort", ipPayloadOffset + 2, 2),
                            HeaderNode("Length", "$udpLen", ipPayloadOffset + 4, 2),
                            HeaderNode("Checksum", "0x${checksum.toString(16).padStart(4, '0')}", ipPayloadOffset + 6, 2)
                        )
                    )
                )

                infoSummary = "$srcPort → $dstPort Len=$appLen"

                if (appLen > 0) {
                    val l7 = dissectUdpPayload(rawBytes, appOffset, appLen, srcPort, dstPort)
                    appProto = l7.protocol
                    l7.layer?.let { layers.add(it) }
                    l7.info?.let { infoSummary = it }
                    l7.hostOrSni?.let { sniOrHttpHost = it }
                    hasCleartextRisk = l7.hasCleartextRisk
                    dnsRcode = l7.dnsRcode
                    dnsTxId = l7.dnsTxId
                    dnsIsResponse = l7.dnsIsResponse
                }
            }

            1 -> if (ipPayloadOffset + 4 <= ipEndOffset) {
                transportProto = Protocol.ICMP
                appProto = Protocol.ICMP
                val type = u8(rawBytes, ipPayloadOffset)
                val code = u8(rawBytes, ipPayloadOffset + 1)
                val icmpLabel = icmpTypeLabel(type, code)
                val icmpLen = (ipEndOffset - ipPayloadOffset).coerceAtLeast(4)
                layers.add(
                    HeaderNode(
                        title = "Internet Control Message Protocol",
                        value = "$icmpLabel (Type=$type, Code=$code)",
                        byteStart = ipPayloadOffset,
                        byteLength = icmpLen,
                        children = listOf(
                            HeaderNode("Type", "$type ($icmpLabel)", ipPayloadOffset, 1),
                            HeaderNode("Code", "$code", ipPayloadOffset + 1, 1)
                        )
                    )
                )
                infoSummary = icmpLabel
            }

            58 -> if (ipPayloadOffset + 4 <= ipEndOffset) {
                transportProto = Protocol.ICMPV6
                appProto = Protocol.ICMPV6
                val type = u8(rawBytes, ipPayloadOffset)
                val code = u8(rawBytes, ipPayloadOffset + 1)
                val icmp6Label = icmpV6TypeLabel(type)
                val icmpLen = (ipEndOffset - ipPayloadOffset).coerceAtLeast(4)
                layers.add(
                    HeaderNode(
                        title = "ICMPv6",
                        value = "$icmp6Label (Type=$type, Code=$code)",
                        byteStart = ipPayloadOffset,
                        byteLength = icmpLen,
                        children = listOf(
                            HeaderNode("Type", "$type ($icmp6Label)", ipPayloadOffset, 1),
                            HeaderNode("Code", "$code", ipPayloadOffset + 1, 1)
                        )
                    )
                )
                infoSummary = icmp6Label
            }
        }

        val preferredIp = if (direction == PacketDirection.INBOUND) srcIp else dstIp
        val resolvedHost = reverseCache.resolvePreferredHost(
            sni = if (appProto == Protocol.TLS) sniOrHttpHost else null,
            httpHost = if (appProto != Protocol.TLS) sniOrHttpHost else null,
            lanDeviceName = resolvedDeviceName,
            ip = preferredIp
        ) ?: reverseCache.lookup(if (direction == PacketDirection.INBOUND) dstIp else srcIp)

        val (serviceLabel, providerLabel) = trafficClassifier.classify(
            protocol = appProto,
            srcPort = srcPort,
            dstPort = dstPort,
            hostOrSni = resolvedHost,
            tlsVersion = tlsVersion,
            tlsAlpn = tlsAlpn
        )

        val canonicalKey = canonicalFlowKey(transportProto, srcIp, srcPort, dstIp, dstPort)
        val summary = PacketSummary(
            id = packetId,
            timestampMicros = timestampMicros,
            direction = direction,
            ipVersion = ipVersion,
            srcIp = srcIp,
            dstIp = dstIp,
            srcPort = srcPort,
            dstPort = dstPort,
            transportProtocol = transportProto,
            appProtocol = appProto,
            lengthBytes = len,
            capturedLengthBytes = len,
            infoSummary = infoSummary,
            tcpFlags = tcpFlags,
            uid = uid,
            appName = appName,
            appPackage = appPackage,
            resolvedDeviceName = resolvedDeviceName,
            pcapFileOffset = pcapFileOffset,
            hasCleartextRisk = hasCleartextRisk,
            interfaceLabel = interfaceLabel,
            dstHostOrSni = resolvedHost,
            srcMac = srcMac,
            dstMac = dstMac,
            flowKey = canonicalKey,
            dnsRcode = dnsRcode,
            httpStatusCode = httpStatusCode,
            tlsVersion = tlsVersion,
            tlsAlpn = tlsAlpn,
            ja3Hash = ja3Hash,
            isLegacyTls = isLegacyTls,
            serviceLabel = serviceLabel,
            providerLabel = providerLabel,
            dnsTxId = dnsTxId,
            dnsIsResponse = dnsIsResponse,
            tcpSeq = tcpSeq,
            tcpPayloadLen = tcpPayloadLen
        )
        return DissectedPacket(summary, layers, rawBytes)
    }

    /**
     * Extracts raw L4 transport payload bytes for TCP/UDP stream reassembly.
     */
    fun extractTransportPayload(rawBytes: ByteArray, linkType: Int = PcapFileWriter.LINKTYPE_RAW): ByteArray {
        val len = rawBytes.size
        var offset = when (linkType) {
            PcapFileWriter.LINKTYPE_ETHERNET -> {
                if (len < 14) return ByteArray(0)
                if (u16(rawBytes, 12) == 0x8100) 18 else 14
            }
            PcapFileWriter.LINKTYPE_LINUX_SLL -> 16
            else -> 0
        }
        if (offset >= len) return ByteArray(0)
        val version = (rawBytes[offset].toInt() ushr 4) and 0x0F
        val ipProto: Int
        val endOffset: Int
        when (version) {
            4 -> {
                if (offset + 20 > len) return ByteArray(0)
                val ihl = (rawBytes[offset].toInt() and 0x0F) * 4
                if (ihl < 20 || offset + ihl > len) return ByteArray(0)
                val totalLen = u16(rawBytes, offset + 2).coerceAtLeast(ihl)
                ipProto = u8(rawBytes, offset + 9)
                endOffset = (offset + totalLen).coerceAtMost(len)
                offset += ihl
            }
            6 -> {
                if (offset + 40 > len) return ByteArray(0)
                val payloadLen = u16(rawBytes, offset + 4)
                ipProto = u8(rawBytes, offset + 6)
                offset += 40
                endOffset = (offset + payloadLen).coerceAtMost(len)
            }
            else -> return ByteArray(0)
        }

        val payloadStart = when (ipProto) {
            6 -> {
                if (offset + 20 > endOffset) return ByteArray(0)
                val tcpHeaderLen = ((u8(rawBytes, offset + 12) ushr 4) and 0x0F) * 4
                offset + tcpHeaderLen.coerceAtLeast(20)
            }
            17 -> {
                if (offset + 8 > endOffset) return ByteArray(0)
                offset + 8
            }
            else -> return ByteArray(0)
        }
        if (payloadStart >= endOffset) return ByteArray(0)
        return rawBytes.copyOfRange(payloadStart, endOffset)
    }

    fun extractPassiveObservation(packet: DissectedPacket): PassiveHostObservation? {
        val s = packet.summary
        if (s.appProtocol == Protocol.ARP && s.srcIp != "0.0.0.0") {
            return PassiveHostObservation(ip = s.srcIp, mac = s.srcMac, source = "Passive ARP")
        }
        if (s.appProtocol == Protocol.MDNS || s.appProtocol == Protocol.SSDP || s.appProtocol == Protocol.DHCP) {
            if (isPrivateLanIpv4(s.srcIp)) {
                return PassiveHostObservation(
                    ip = s.srcIp,
                    mac = s.srcMac,
                    hostname = s.dstHostOrSni,
                    source = "Passive ${s.appProtocol.label}"
                )
            }
        }
        if (isPrivateLanIpv4(s.dstIp)) {
            return PassiveHostObservation(ip = s.dstIp, hostname = s.dstHostOrSni, source = "Passive Traffic")
        }
        return null
    }

    private data class L7Result(
        val protocol: Protocol,
        val layer: HeaderNode? = null,
        val info: String? = null,
        val hostOrSni: String? = null,
        val hasCleartextRisk: Boolean = false,
        val dnsRcode: Int? = null,
        val dnsTxId: Int? = null,
        val dnsIsResponse: Boolean = false,
        val httpStatusCode: Int? = null,
        val tlsVersion: String? = null,
        val tlsAlpn: String? = null,
        val ja3Hash: String? = null,
        val isLegacyTls: Boolean = false
    )

    private fun dissectTcpPayload(
        bytes: ByteArray,
        offset: Int,
        length: Int,
        srcPort: Int,
        dstPort: Int
    ): L7Result {
        // 1. Check TLS Handshake / Record
        if (length >= 5) {
            val contentType = u8(bytes, offset)
            val tlsMajor = u8(bytes, offset + 1)
            val tlsMinor = u8(bytes, offset + 2)
            if (tlsMajor == 0x03 && tlsMinor in 0x00..0x04 && contentType in setOf(0x14, 0x15, 0x16, 0x17)) {
                if (contentType == 0x16 && length >= 10) {
                    val handshakeType = u8(bytes, offset + 5)
                    if (handshakeType == 0x01) {
                        val parsed = parseTlsClientHello(bytes, offset, length)
                        val sni = parsed.sni
                        val effectiveVer = parsed.negotiatedOrSupportedVersion ?: parsed.clientVersion
                        val verLabel = tlsVersionLabel(effectiveVer)
                        val legacy = effectiveVer <= 0x0302
                        val children = buildList {
                            add(HeaderNode("Record Content Type", "Handshake • ClientHello", offset, 1))
                            add(HeaderNode("TLS Version", verLabel, offset + 9, 2))
                            if (sni != null) {
                                add(HeaderNode("Server Name (SNI)", sni, parsed.sniStart, parsed.sniLen))
                            }
                            if (!parsed.alpn.isNullOrBlank()) {
                                add(HeaderNode("ALPN Protocols", parsed.alpn, offset, length))
                            }
                            add(HeaderNode("Cipher Suites", "${parsed.cipherCount} suites", parsed.ciphersStart, parsed.ciphersLen))
                            if (!parsed.ja3Hash.isNullOrBlank()) {
                                add(HeaderNode("JA3 Fingerprint", parsed.ja3Hash, offset, length))
                            }
                        }
                        val info = buildString {
                            append("Client Hello ($verLabel)")
                            if (sni != null) append(" SNI=$sni")
                            if (!parsed.alpn.isNullOrBlank()) append(" [${parsed.alpn}]")
                        }
                        return L7Result(
                            protocol = Protocol.TLS,
                            layer = HeaderNode("Transport Layer Security", info, offset, length, children),
                            info = info,
                            hostOrSni = sni,
                            tlsVersion = verLabel,
                            tlsAlpn = parsed.alpn,
                            ja3Hash = parsed.ja3Hash,
                            isLegacyTls = legacy
                        )
                    } else if (handshakeType == 0x02) {
                        val sh = parseTlsServerHello(bytes, offset, length)
                        val verLabel = tlsVersionLabel(sh.effectiveVersion)
                        val legacy = sh.effectiveVersion <= 0x0302
                        val info = buildString {
                            append("Server Hello ($verLabel)")
                            if (!sh.alpn.isNullOrBlank()) append(" [${sh.alpn}]")
                        }
                        val children = buildList {
                            add(HeaderNode("Record Content Type", "Handshake • ServerHello", offset, 1))
                            add(HeaderNode("Negotiated Version", verLabel, offset + 9, 2))
                            if (!sh.alpn.isNullOrBlank()) {
                                add(HeaderNode("Selected ALPN", sh.alpn, offset, length))
                            }
                        }
                        return L7Result(
                            protocol = Protocol.TLS,
                            layer = HeaderNode("Transport Layer Security", info, offset, length, children),
                            info = info,
                            tlsVersion = verLabel,
                            tlsAlpn = sh.alpn,
                            isLegacyTls = legacy
                        )
                    }
                }
                val recType = when (contentType) {
                    0x14 -> "Change Cipher Spec"
                    0x15 -> "Alert"
                    0x16 -> "Handshake"
                    else -> "Application Data"
                }
                return L7Result(
                    protocol = Protocol.TLS,
                    layer = HeaderNode("Transport Layer Security", "$recType ($length bytes)", offset, length),
                    info = "TLS $recType (Len=$length)"
                )
            }
        }

        // 2. Check HTTP/1.x cleartext
        val asciiHead = decodeSafeAscii(bytes, offset, length.coerceAtMost(512))
        val isHttp = HTTP_PREFIXES.any { asciiHead.startsWith(it) }
        if (isHttp) {
            val lines = asciiHead.split("\r\n", "\n")
            val firstLine = lines.firstOrNull().orEmpty().take(96)
            val statusCode = if (firstLine.startsWith("HTTP/1.")) {
                firstLine.split(" ").getOrNull(1)?.toIntOrNull()
            } else null
            val hostHeader = lines.firstOrNull { it.startsWith("Host:", ignoreCase = true) }
                ?.substringAfter(":", "")
                ?.trim()
                ?.takeIf { it.isNotBlank() }
            val children = buildList {
                add(HeaderNode("Request / Status Line", firstLine, offset, firstLine.length.coerceAtMost(length)))
                if (hostHeader != null) {
                    add(HeaderNode("Host", hostHeader, offset, length))
                }
                if (statusCode != null) {
                    add(HeaderNode("HTTP Status Code", "$statusCode", offset, firstLine.length.coerceAtMost(length)))
                }
            }
            return L7Result(
                protocol = Protocol.HTTP,
                layer = HeaderNode("Hypertext Transfer Protocol (Cleartext)", firstLine, offset, length, children),
                info = if (hostHeader != null) "$firstLine (Host: $hostHeader)" else firstLine,
                hostOrSni = hostHeader,
                hasCleartextRisk = true,
                httpStatusCode = statusCode
            )
        }

        if (srcPort in CLEARTEXT_TCP_PORTS || dstPort in CLEARTEXT_TCP_PORTS) {
            return L7Result(protocol = Protocol.TCP, hasCleartextRisk = true)
        }

        // 3. Port-based TLS fallback (e.g. continuation fragments)
        if (srcPort in TLS_PORTS || dstPort in TLS_PORTS) {
            return L7Result(protocol = Protocol.TLS)
        }

        return L7Result(protocol = Protocol.TCP)
    }

    private fun dissectUdpPayload(
        bytes: ByteArray,
        offset: Int,
        length: Int,
        srcPort: Int,
        dstPort: Int
    ): L7Result {
        if (srcPort == 53 || dstPort == 53 || srcPort == 5353 || dstPort == 5353) {
            val isMdns = srcPort == 5353 || dstPort == 5353
            val proto = if (isMdns) Protocol.MDNS else Protocol.DNS
            val dnsParsed = parseDnsPacket(bytes, offset, length, isMdns)
            if (dnsParsed != null) {
                return L7Result(
                    protocol = proto,
                    layer = dnsParsed.layer,
                    info = dnsParsed.info,
                    hostOrSni = dnsParsed.primaryDomain,
                    dnsRcode = dnsParsed.rcode,
                    dnsTxId = dnsParsed.txId,
                    dnsIsResponse = dnsParsed.isResponse
                )
            }
            return L7Result(protocol = proto)
        }

        if (srcPort == 1900 || dstPort == 1900) {
            val text = decodeSafeAscii(bytes, offset, length.coerceAtMost(512))
            val lines = text.split("\r\n", "\n")
            val firstLine = lines.firstOrNull().orEmpty().take(72)
            val server = lines.firstOrNull { it.startsWith("SERVER:", true) }?.substringAfter(":")?.trim()
            val st = lines.firstOrNull { it.startsWith("ST:", true) }?.substringAfter(":")?.trim()
            val info = listOfNotNull(firstLine.takeIf { it.isNotBlank() }, st?.let { "ST=$it" }, server).joinToString(" • ")
            return L7Result(
                protocol = Protocol.SSDP,
                layer = HeaderNode("SSDP / UPnP", info.ifBlank { "SSDP Datagram" }, offset, length),
                info = info.ifBlank { "SSDP Discovery" },
                hostOrSni = server ?: st
            )
        }

        if ((srcPort == 67 || srcPort == 68) && (dstPort == 67 || dstPort == 68)) {
            val dhcp = parseDhcpPacket(bytes, offset, length)
            return L7Result(
                protocol = Protocol.DHCP,
                layer = dhcp?.layer,
                info = dhcp?.info ?: "DHCP Packet",
                hostOrSni = dhcp?.hostname
            )
        }

        if (srcPort == 443 || dstPort == 443 || srcPort == 8443 || dstPort == 8443) {
            return L7Result(
                protocol = Protocol.QUIC,
                layer = HeaderNode("QUIC (Encrypted UDP)", "Payload $length bytes", offset, length),
                info = "QUIC Protected Payload ($srcPort → $dstPort, Len=$length)"
            )
        }

        return L7Result(protocol = Protocol.UDP)
    }

    private data class TlsClientHelloResult(
        val clientVersion: Int,
        val negotiatedOrSupportedVersion: Int?,
        val sni: String?,
        val sniStart: Int,
        val sniLen: Int,
        val alpn: String?,
        val ja3Hash: String?,
        val cipherCount: Int,
        val ciphersStart: Int,
        val ciphersLen: Int
    )

    private data class TlsServerHelloResult(
        val effectiveVersion: Int,
        val alpn: String?
    )

    private fun isGrease(value: Int): Boolean = (value and 0x0F0F) == 0x0A0A

    private fun parseTlsClientHello(bytes: ByteArray, offset: Int, length: Int): TlsClientHelloResult {
        val end = offset + length
        var pos = offset + 5 // skip 5-byte TLS record header
        if (pos + 4 > end) return TlsClientHelloResult(0x0303, null, null, offset, 0, null, null, 0, offset, 0)
        // handshake type (1B) + handshake length (3B)
        pos += 4
        if (pos + 2 + 32 > end) return TlsClientHelloResult(0x0303, null, null, offset, 0, null, null, 0, offset, 0)
        val clientVer = u16(bytes, pos)
        pos += 2 + 32 // version + 32-byte random

        if (pos + 1 > end) return TlsClientHelloResult(clientVer, null, null, offset, 0, null, null, 0, offset, 0)
        val sessionIdLen = u8(bytes, pos)
        pos += 1 + sessionIdLen

        if (pos + 2 > end) return TlsClientHelloResult(clientVer, null, null, offset, 0, null, null, 0, offset, 0)
        val ciphersStart = pos + 2
        val cipherSuitesLen = u16(bytes, pos)
        val cipherCount = cipherSuitesLen / 2
        val ja3Ciphers = ArrayList<Int>(cipherCount)
        var cPos = ciphersStart
        while (cPos + 2 <= (ciphersStart + cipherSuitesLen).coerceAtMost(end)) {
            val cs = u16(bytes, cPos)
            if (!isGrease(cs)) ja3Ciphers.add(cs)
            cPos += 2
        }
        pos += 2 + cipherSuitesLen

        if (pos + 1 > end) return TlsClientHelloResult(clientVer, null, null, offset, 0, null, null, cipherCount, ciphersStart, cipherSuitesLen)
        val compLen = u8(bytes, pos)
        pos += 1 + compLen

        if (pos + 2 > end) return TlsClientHelloResult(clientVer, null, null, offset, 0, null, null, cipherCount, ciphersStart, cipherSuitesLen)
        val extTotalLen = u16(bytes, pos)
        pos += 2
        val extEnd = (pos + extTotalLen).coerceAtMost(end)

        var sni: String? = null
        var sniStart = offset
        var sniLen = 0
        var alpn: String? = null
        var supportedVersion: Int? = null
        val ja3Exts = ArrayList<Int>()
        val ja3Curves = ArrayList<Int>()
        val ja3PointFormats = ArrayList<Int>()

        while (pos + 4 <= extEnd) {
            val extType = u16(bytes, pos)
            val extLen = u16(bytes, pos + 2)
            val extDataStart = pos + 4
            if (extDataStart + extLen > extEnd) break

            if (!isGrease(extType)) ja3Exts.add(extType)

            when (extType) {
                0x0000 -> if (extLen >= 5) {
                    val nameType = u8(bytes, extDataStart + 2)
                    val hostLen = u16(bytes, extDataStart + 3)
                    val hostStart = extDataStart + 5
                    if (nameType == 0 && hostStart + hostLen <= extDataStart + extLen) {
                        sni = String(bytes, hostStart, hostLen, Charsets.US_ASCII)
                        sniStart = hostStart
                        sniLen = hostLen
                    }
                }
                0x0010 -> if (extLen >= 3) {
                    val listLen = u16(bytes, extDataStart)
                    var aPos = extDataStart + 2
                    val aEnd = (aPos + listLen).coerceAtMost(extDataStart + extLen)
                    val protos = ArrayList<String>()
                    while (aPos < aEnd) {
                        val pLen = u8(bytes, aPos++)
                        if (aPos + pLen > aEnd) break
                        protos.add(String(bytes, aPos, pLen, Charsets.US_ASCII))
                        aPos += pLen
                    }
                    if (protos.isNotEmpty()) alpn = protos.joinToString(", ")
                }
                0x002b -> if (extLen >= 3) {
                    val listLen = u8(bytes, extDataStart)
                    var vPos = extDataStart + 1
                    val vEnd = (vPos + listLen).coerceAtMost(extDataStart + extLen)
                    var bestVer = 0
                    while (vPos + 2 <= vEnd) {
                        val ver = u16(bytes, vPos)
                        if (!isGrease(ver) && ver > bestVer) bestVer = ver
                        vPos += 2
                    }
                    if (bestVer > 0) supportedVersion = bestVer
                }
                0x000a -> if (extLen >= 2) {
                    val listLen = u16(bytes, extDataStart)
                    var gPos = extDataStart + 2
                    val gEnd = (gPos + listLen).coerceAtMost(extDataStart + extLen)
                    while (gPos + 2 <= gEnd) {
                        val grp = u16(bytes, gPos)
                        if (!isGrease(grp)) ja3Curves.add(grp)
                        gPos += 2
                    }
                }
                0x000b -> if (extLen >= 1) {
                    val fmtLen = u8(bytes, extDataStart)
                    var fPos = extDataStart + 1
                    val fEnd = (fPos + fmtLen).coerceAtMost(extDataStart + extLen)
                    while (fPos < fEnd) {
                        ja3PointFormats.add(u8(bytes, fPos))
                        fPos++
                    }
                }
            }
            pos = extDataStart + extLen
        }

        val ja3Raw = "$clientVer,${ja3Ciphers.joinToString("-")},${ja3Exts.joinToString("-")},${ja3Curves.joinToString("-")},${ja3PointFormats.joinToString("-")}"
        val ja3Md5 = md5Hex(ja3Raw)

        return TlsClientHelloResult(
            clientVersion = clientVer,
            negotiatedOrSupportedVersion = supportedVersion,
            sni = sni,
            sniStart = sniStart,
            sniLen = sniLen,
            alpn = alpn,
            ja3Hash = ja3Md5,
            cipherCount = cipherCount,
            ciphersStart = ciphersStart,
            ciphersLen = cipherSuitesLen.coerceAtMost(end - ciphersStart)
        )
    }

    private fun parseTlsServerHello(bytes: ByteArray, offset: Int, length: Int): TlsServerHelloResult {
        val end = offset + length
        var pos = offset + 5 + 4
        if (pos + 34 > end) return TlsServerHelloResult(0x0303, null)
        val serverVer = u16(bytes, pos)
        pos += 34
        if (pos + 1 > end) return TlsServerHelloResult(serverVer, null)
        val sessLen = u8(bytes, pos)
        pos += 1 + sessLen + 2 + 1 // cipher suite (2B) + compression (1B)
        if (pos + 2 > end) return TlsServerHelloResult(serverVer, null)
        val extTotal = u16(bytes, pos)
        pos += 2
        val extEnd = (pos + extTotal).coerceAtMost(end)

        var chosenVer = serverVer
        var alpn: String? = null
        while (pos + 4 <= extEnd) {
            val extType = u16(bytes, pos)
            val extLen = u16(bytes, pos + 2)
            val extDataStart = pos + 4
            if (extDataStart + extLen > extEnd) break
            when (extType) {
                0x002b -> if (extLen >= 2) {
                    val v = u16(bytes, extDataStart)
                    if (!isGrease(v)) chosenVer = v
                }
                0x0010 -> if (extLen >= 3) {
                    val listLen = u16(bytes, extDataStart)
                    var aPos = extDataStart + 2
                    val aEnd = (aPos + listLen).coerceAtMost(extDataStart + extLen)
                    if (aPos < aEnd) {
                        val pLen = u8(bytes, aPos++)
                        if (aPos + pLen <= aEnd) {
                            alpn = String(bytes, aPos, pLen, Charsets.US_ASCII)
                        }
                    }
                }
            }
            pos = extDataStart + extLen
        }
        return TlsServerHelloResult(chosenVer, alpn)
    }

    private fun md5Hex(input: String): String {
        val digest = MessageDigest.getInstance("MD5").digest(input.toByteArray(Charsets.US_ASCII))
        return digest.joinToString("") { b -> (b.toInt() and 0xFF).toString(16).padStart(2, '0') }
    }

    private data class DnsParsedResult(
        val layer: HeaderNode,
        val info: String,
        val primaryDomain: String?,
        val txId: Int,
        val isResponse: Boolean,
        val rcode: Int
    )

    private fun parseDnsPacket(
        bytes: ByteArray,
        offset: Int,
        length: Int,
        isMdns: Boolean
    ): DnsParsedResult? {
        if (length < 12) return null
        val end = offset + length
        val txId = u16(bytes, offset)
        val flags = u16(bytes, offset + 2)
        val isResponse = (flags and 0x8000) != 0
        val rcode = flags and 0x000F
        val qdCount = u16(bytes, offset + 4).coerceAtMost(16)
        val anCount = u16(bytes, offset + 6).coerceAtMost(32)

        var cursor = offset + 12
        val queries = ArrayList<String>(qdCount)
        val children = ArrayList<HeaderNode>()
        children.add(HeaderNode("Transaction ID", "0x${txId.toString(16).padStart(4, '0')}", offset, 2))
        children.add(HeaderNode("Type", if (isResponse) "Response (${dnsRcodeName(rcode)})" else "Query", offset + 2, 2))

        var primaryDomain: String? = null
        for (i in 0 until qdCount) {
            val nameStart = cursor
            val (qname, nextPos) = readDnsName(bytes, cursor, offset, end) ?: break
            cursor = nextPos
            if (cursor + 4 > end) break
            val qtype = u16(bytes, cursor)
            cursor += 4
            if (primaryDomain == null && qname.isNotBlank()) primaryDomain = qname
            val typeStr = dnsTypeName(qtype)
            queries.add("$typeStr $qname")
            children.add(HeaderNode("Query", "$typeStr $qname", nameStart, (cursor - nameStart).coerceAtLeast(1)))
        }

        val answerSummaries = ArrayList<String>()
        for (i in 0 until anCount) {
            val ansStart = cursor
            val (aname, nextPos) = readDnsName(bytes, cursor, offset, end) ?: break
            cursor = nextPos
            if (cursor + 10 > end) break
            val rtype = u16(bytes, cursor)
            val rdLength = u16(bytes, cursor + 8)
            cursor += 10
            if (cursor + rdLength > end) break

            val targetDomain = aname.ifBlank { primaryDomain }
            when (rtype) {
                1 -> if (rdLength == 4) {
                    val ip = formatIpv4(bytes, cursor)
                    answerSummaries.add("A $ip")
                    if (!targetDomain.isNullOrBlank()) {
                        cacheDnsMapping(ip, targetDomain)
                    }
                    children.add(HeaderNode("Answer (A)", "$aname -> $ip", ansStart, (cursor + 4 - ansStart)))
                }
                28 -> if (rdLength == 16) {
                    val ip = formatIpv6(bytes, cursor)
                    answerSummaries.add("AAAA $ip")
                    if (!targetDomain.isNullOrBlank()) {
                        cacheDnsMapping(ip, targetDomain)
                    }
                    children.add(HeaderNode("Answer (AAAA)", "$aname -> $ip", ansStart, (cursor + 16 - ansStart)))
                }
                5, 12 -> {
                    val (cname, _) = readDnsName(bytes, cursor, offset, end) ?: ("" to cursor)
                    if (cname.isNotBlank()) {
                        answerSummaries.add("${dnsTypeName(rtype)} $cname")
                        children.add(HeaderNode("Answer (${dnsTypeName(rtype)})", "$aname -> $cname", ansStart, (cursor + rdLength - ansStart)))
                    }
                }
            }
            cursor += rdLength
        }

        val prefix = if (isMdns) "mDNS" else "DNS"
        val info = buildString {
            append(if (isResponse) "$prefix Response" else "$prefix Query")
            if (isResponse && rcode != 0) append(" [${dnsRcodeName(rcode)}]")
            if (queries.isNotEmpty()) append(" ${queries.first()}")
            if (answerSummaries.isNotEmpty()) append(" -> ${answerSummaries.take(2).joinToString(", ")}")
        }
        return DnsParsedResult(
            layer = HeaderNode(if (isMdns) "Multicast DNS" else "Domain Name System", info, offset, length, children),
            info = info,
            primaryDomain = primaryDomain,
            txId = txId,
            isResponse = isResponse,
            rcode = rcode
        )
    }

    private fun readDnsName(
        bytes: ByteArray,
        startPos: Int,
        dnsBaseOffset: Int,
        endOffset: Int
    ): Pair<String, Int>? {
        var pos = startPos
        var jumped = false
        var returnPos = startPos
        var jumps = 0
        val labels = ArrayList<String>()

        while (pos < endOffset && jumps < 16) {
            val lenByte = u8(bytes, pos)
            if (lenByte == 0) {
                if (!jumped) returnPos = pos + 1
                break
            }
            if ((lenByte and 0xC0) == 0xC0) {
                if (pos + 1 >= endOffset) return null
                val ptr = ((lenByte and 0x3F) shl 8) or u8(bytes, pos + 1)
                if (!jumped) returnPos = pos + 2
                val target = dnsBaseOffset + ptr
                if (target < dnsBaseOffset || target >= endOffset) return null
                pos = target
                jumped = true
                jumps++
            } else {
                val labelLen = lenByte and 0x3F
                pos++
                if (pos + labelLen > endOffset) return null
                labels.add(String(bytes, pos, labelLen, Charsets.US_ASCII))
                pos += labelLen
                if (!jumped) returnPos = pos
            }
        }
        return labels.joinToString(".") to returnPos
    }

    private data class DhcpParsedResult(val layer: HeaderNode, val info: String, val hostname: String?)

    private fun parseDhcpPacket(bytes: ByteArray, offset: Int, length: Int): DhcpParsedResult? {
        if (length < 240) return null
        val end = offset + length
        val op = u8(bytes, offset)
        val chaddr = formatMac(bytes, offset + 28)
        val magic = ByteBuffer.wrap(bytes, offset + 236, 4).order(ByteOrder.BIG_ENDIAN).int
        if (magic != 0x63825363) return null

        var msgType = if (op == 1) "Request" else "Reply"
        var hostname: String? = null
        var pos = offset + 240
        while (pos < end) {
            val code = u8(bytes, pos++)
            if (code == 255) break
            if (code == 0) continue
            if (pos >= end) break
            val optLen = u8(bytes, pos++)
            if (pos + optLen > end) break
            when (code) {
                53 -> if (optLen >= 1) {
                    msgType = when (u8(bytes, pos)) {
                        1 -> "Discover"
                        2 -> "Offer"
                        3 -> "Request"
                        4 -> "Decline"
                        5 -> "ACK"
                        6 -> "NAK"
                        7 -> "Release"
                        8 -> "Inform"
                        else -> msgType
                    }
                }
                12 -> if (optLen > 0) {
                    hostname = String(bytes, pos, optLen, Charsets.US_ASCII).trim()
                }
            }
            pos += optLen
        }

        val info = buildString {
            append("DHCP $msgType ($chaddr)")
            if (!hostname.isNullOrBlank()) append(" Host=$hostname")
        }
        val layer = HeaderNode(
            title = "Dynamic Host Configuration Protocol",
            value = info,
            byteStart = offset,
            byteLength = length,
            children = buildList {
                add(HeaderNode("Message Type", msgType, offset, 1))
                add(HeaderNode("Client MAC", chaddr, offset + 28, 6))
                if (!hostname.isNullOrBlank()) {
                    add(HeaderNode("Hostname (Opt 12)", hostname, offset + 240, length - 240))
                }
            }
        )
        return DhcpParsedResult(layer, info, hostname)
    }

    private data class ArpParsedResult(
        val node: HeaderNode,
        val senderMac: String,
        val senderIp: String,
        val targetMac: String,
        val targetIp: String,
        val info: String
    )

    private fun dissectArp(bytes: ByteArray, offset: Int): ArpParsedResult {
        val opcode = u16(bytes, offset + 6)
        val senderMac = formatMac(bytes, offset + 8)
        val senderIp = formatIpv4(bytes, offset + 14)
        val targetMac = formatMac(bytes, offset + 18)
        val targetIp = formatIpv4(bytes, offset + 24)
        val info = when (opcode) {
            1 -> "Who has $targetIp? Tell $senderIp"
            2 -> "$senderIp is at $senderMac"
            else -> "ARP Opcode $opcode ($senderIp -> $targetIp)"
        }
        val node = HeaderNode(
            title = "Address Resolution Protocol",
            value = info,
            byteStart = offset,
            byteLength = 28,
            children = listOf(
                HeaderNode("Opcode", if (opcode == 1) "Request (1)" else if (opcode == 2) "Reply (2)" else "$opcode", offset + 6, 2),
                HeaderNode("Sender MAC", senderMac, offset + 8, 6),
                HeaderNode("Sender IP", senderIp, offset + 14, 4),
                HeaderNode("Target MAC", targetMac, offset + 18, 6),
                HeaderNode("Target IP", targetIp, offset + 24, 4)
            )
        )
        return ArpParsedResult(node, senderMac, senderIp, targetMac, targetIp, info)
    }

    private fun cacheDnsMapping(ip: String, domain: String) {
        reverseCache.put(ip, domain)
    }

    private fun dnsRcodeName(rcode: Int): String = when (rcode) {
        0 -> "NOERROR"
        1 -> "FORMERR"
        2 -> "SERVFAIL"
        3 -> "NXDOMAIN"
        4 -> "NOTIMP"
        5 -> "REFUSED"
        else -> "RCODE($rcode)"
    }

    private fun u8(bytes: ByteArray, idx: Int): Int = bytes[idx].toInt() and 0xFF
    private fun u16(bytes: ByteArray, idx: Int): Int =
        ((bytes[idx].toInt() and 0xFF) shl 8) or (bytes[idx + 1].toInt() and 0xFF)

    private fun u32(bytes: ByteArray, idx: Int): Long =
        ((bytes[idx].toLong() and 0xFF) shl 24) or
            ((bytes[idx + 1].toLong() and 0xFF) shl 16) or
            ((bytes[idx + 2].toLong() and 0xFF) shl 8) or
            (bytes[idx + 3].toLong() and 0xFF)

    private fun formatIpv4(bytes: ByteArray, offset: Int): String =
        "${u8(bytes, offset)}.${u8(bytes, offset + 1)}.${u8(bytes, offset + 2)}.${u8(bytes, offset + 3)}"

    private fun formatIpv6(bytes: ByteArray, offset: Int): String =
        runCatching {
            InetAddress.getByAddress(bytes.copyOfRange(offset, offset + 16)).hostAddress ?: "::"
        }.getOrDefault("::")

    private fun formatMac(bytes: ByteArray, offset: Int): String =
        (0 until 6).joinToString(":") { i ->
            (bytes[offset + i].toInt() and 0xFF).toString(16).padStart(2, '0').uppercase()
        }

    private fun decodeSafeAscii(bytes: ByteArray, offset: Int, len: Int): String {
        val sb = StringBuilder(len)
        for (i in offset until (offset + len).coerceAtMost(bytes.size)) {
            val c = bytes[i].toInt() and 0xFF
            if (c in 32..126 || c == 10 || c == 13 || c == 9) {
                sb.append(c.toChar())
            } else {
                sb.append('.')
            }
        }
        return sb.toString()
    }

    private fun protoName(proto: Int): String = when (proto) {
        1 -> "ICMP"
        6 -> "TCP"
        17 -> "UDP"
        58 -> "ICMPv6"
        else -> "IP($proto)"
    }

    private fun tlsVersionLabel(ver: Int): String = when (ver) {
        0x0300 -> "SSL 3.0"
        0x0301 -> "TLS 1.0"
        0x0302 -> "TLS 1.1"
        0x0303 -> "TLS 1.2"
        0x0304 -> "TLS 1.3"
        else -> "0x${ver.toString(16)}"
    }

    private fun dnsTypeName(qtype: Int): String = when (qtype) {
        1 -> "A"
        5 -> "CNAME"
        12 -> "PTR"
        15 -> "MX"
        16 -> "TXT"
        28 -> "AAAA"
        33 -> "SRV"
        65 -> "HTTPS"
        else -> "TYPE$qtype"
    }

    private fun icmpTypeLabel(type: Int, code: Int): String = when (type) {
        0 -> "Echo (ping) reply"
        3 -> "Destination unreachable (code $code)"
        8 -> "Echo (ping) request"
        11 -> "Time exceeded"
        else -> "ICMP type=$type code=$code"
    }

    private fun icmpV6TypeLabel(type: Int): String = when (type) {
        1 -> "Destination Unreachable"
        128 -> "Echo Request"
        129 -> "Echo Reply"
        133 -> "Router Solicitation"
        134 -> "Router Advertisement"
        135 -> "Neighbor Solicitation"
        136 -> "Neighbor Advertisement"
        else -> "ICMPv6 type=$type"
    }

    companion object {
        private val TLS_PORTS = setOf(443, 8443, 853, 993, 995, 465, 5228)
        private val CLEARTEXT_TCP_PORTS = setOf(21, 23, 80, 8080)
        private val HTTP_PREFIXES = listOf("GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "HTTP/1.")

        fun canonicalFlowKey(proto: Protocol, ipA: String, portA: Int, ipB: String, portB: Int): String {
            val epA = "$ipA:$portA"
            val epB = "$ipB:$portB"
            return if (epA <= epB) "${proto.name}|$epA|$epB" else "${proto.name}|$epB|$epA"
        }

        fun isPrivateLanIpv4(ip: String): Boolean {
            val parts = ip.split(".")
            if (parts.size != 4) return false
            val b0 = parts[0].toIntOrNull() ?: return false
            val b1 = parts[1].toIntOrNull() ?: return false
            return b0 == 10 || (b0 == 172 && b1 in 16..31) || (b0 == 192 && b1 == 168)
        }
    }
}
