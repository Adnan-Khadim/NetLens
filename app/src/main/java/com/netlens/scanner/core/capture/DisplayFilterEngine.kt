package com.netlens.scanner.core.capture

import com.netlens.scanner.core.capture.model.CapturedFlow
import com.netlens.scanner.core.capture.model.PacketSummary
import com.netlens.scanner.core.capture.model.Protocol
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Parses and evaluates Wireshark-style diagnostic display filter queries as well as plain-text searches.
 */
@Singleton
class DisplayFilterEngine @Inject constructor() {

    interface CompiledFilter {
        fun matches(packet: PacketSummary): Boolean
        fun matchesFlow(flow: CapturedFlow): Boolean
    }

    private object MatchAllFilter : CompiledFilter {
        override fun matches(packet: PacketSummary): Boolean = true
        override fun matchesFlow(flow: CapturedFlow): Boolean = true
    }

    private interface Expr {
        fun eval(packet: PacketSummary): Boolean
        fun evalFlow(flow: CapturedFlow): Boolean
    }

    fun compile(query: String, bookmarkedIds: Set<Long> = emptySet()): CompiledFilter {
        val trimmed = query.trim()
        if (trimmed.isEmpty()) return MatchAllFilter

        val tokens = tokenize(trimmed)
        if (tokens != null) {
            val parser = Parser(tokens, bookmarkedIds)
            val ast = parser.parseOrNull()
            if (ast != null && parser.isAtEnd()) {
                return object : CompiledFilter {
                    override fun matches(packet: PacketSummary): Boolean = ast.eval(packet)
                    override fun matchesFlow(flow: CapturedFlow): Boolean = ast.evalFlow(flow)
                }
            }
        }

        // Plain-text fallback search
        val needle = trimmed.lowercase()
        return object : CompiledFilter {
            override fun matches(packet: PacketSummary): Boolean {
                return packet.srcIp.lowercase().contains(needle) ||
                    packet.dstIp.lowercase().contains(needle) ||
                    packet.srcPort.toString() == needle ||
                    packet.dstPort.toString() == needle ||
                    packet.appProtocol.label.lowercase().contains(needle) ||
                    packet.transportProtocol.label.lowercase().contains(needle) ||
                    (packet.appName?.lowercase()?.contains(needle) == true) ||
                    (packet.appPackage?.lowercase()?.contains(needle) == true) ||
                    (packet.resolvedDeviceName?.lowercase()?.contains(needle) == true) ||
                    (packet.dstHostOrSni?.lowercase()?.contains(needle) == true) ||
                    (packet.serviceLabel?.lowercase()?.contains(needle) == true) ||
                    (packet.providerLabel?.lowercase()?.contains(needle) == true) ||
                    packet.infoSummary.lowercase().contains(needle)
            }

            override fun matchesFlow(flow: CapturedFlow): Boolean {
                return flow.srcIp.lowercase().contains(needle) ||
                    flow.dstIp.lowercase().contains(needle) ||
                    flow.srcPort.toString() == needle ||
                    flow.dstPort.toString() == needle ||
                    flow.protocol.label.lowercase().contains(needle) ||
                    flow.appName.lowercase().contains(needle) ||
                    (flow.appPackage?.lowercase()?.contains(needle) == true) ||
                    (flow.resolvedDeviceName?.lowercase()?.contains(needle) == true) ||
                    (flow.dstHostOrSni?.lowercase()?.contains(needle) == true) ||
                    (flow.serviceLabel?.lowercase()?.contains(needle) == true) ||
                    (flow.providerLabel?.lowercase()?.contains(needle) == true)
            }
        }
    }

    private enum class TokenType { LPAREN, RPAREN, AND, OR, NOT, OP, WORD }
    private data class Token(val type: TokenType, val text: String)

    private fun tokenize(input: String): List<Token>? {
        val tokens = ArrayList<Token>()
        var i = 0
        var hasStructuredSyntax = false

        while (i < input.length) {
            val c = input[i]
            when {
                c.isWhitespace() -> i++
                c == '(' -> {
                    tokens.add(Token(TokenType.LPAREN, "("))
                    hasStructuredSyntax = true
                    i++
                }
                c == ')' -> {
                    tokens.add(Token(TokenType.RPAREN, ")"))
                    hasStructuredSyntax = true
                    i++
                }
                c == '&' && i + 1 < input.length && input[i + 1] == '&' -> {
                    tokens.add(Token(TokenType.AND, "&&"))
                    hasStructuredSyntax = true
                    i += 2
                }
                c == '|' && i + 1 < input.length && input[i + 1] == '|' -> {
                    tokens.add(Token(TokenType.OR, "||"))
                    hasStructuredSyntax = true
                    i += 2
                }
                c == '!' && i + 1 < input.length && input[i + 1] == '=' -> {
                    tokens.add(Token(TokenType.OP, "!="))
                    hasStructuredSyntax = true
                    i += 2
                }
                c == '!' -> {
                    tokens.add(Token(TokenType.NOT, "!"))
                    hasStructuredSyntax = true
                    i++
                }
                c == '=' && i + 1 < input.length && input[i + 1] == '=' -> {
                    tokens.add(Token(TokenType.OP, "=="))
                    hasStructuredSyntax = true
                    i += 2
                }
                c == '>' && i + 1 < input.length && input[i + 1] == '=' -> {
                    tokens.add(Token(TokenType.OP, ">="))
                    hasStructuredSyntax = true
                    i += 2
                }
                c == '<' && i + 1 < input.length && input[i + 1] == '=' -> {
                    tokens.add(Token(TokenType.OP, "<="))
                    hasStructuredSyntax = true
                    i += 2
                }
                c == '>' -> {
                    tokens.add(Token(TokenType.OP, ">"))
                    hasStructuredSyntax = true
                    i++
                }
                c == '<' -> {
                    tokens.add(Token(TokenType.OP, "<"))
                    hasStructuredSyntax = true
                    i++
                }
                c == '"' || c == '\'' -> {
                    val quote = c
                    i++
                    val start = i
                    while (i < input.length && input[i] != quote) i++
                    tokens.add(Token(TokenType.WORD, input.substring(start, i)))
                    if (i < input.length) i++
                }
                else -> {
                    val start = i
                    while (i < input.length) {
                        val ch = input[i]
                        if (ch.isWhitespace() || ch == '(' || ch == ')' || ch == '&' || ch == '|' ||
                            ch == '!' || ch == '=' || ch == '>' || ch == '<'
                        ) {
                            break
                        }
                        i++
                    }
                    val word = input.substring(start, i)
                    when (word.lowercase()) {
                        "and" -> {
                            tokens.add(Token(TokenType.AND, word))
                            hasStructuredSyntax = true
                        }
                        "or" -> {
                            tokens.add(Token(TokenType.OR, word))
                            hasStructuredSyntax = true
                        }
                        "not" -> {
                            tokens.add(Token(TokenType.NOT, word))
                            hasStructuredSyntax = true
                        }
                        "contains" -> {
                            tokens.add(Token(TokenType.OP, "contains"))
                            hasStructuredSyntax = true
                        }
                        else -> {
                            if (word.lowercase() in BARE_KEYWORDS) hasStructuredSyntax = true
                            tokens.add(Token(TokenType.WORD, word))
                        }
                    }
                }
            }
        }
        return if (hasStructuredSyntax && tokens.isNotEmpty()) tokens else null
    }

    private inner class Parser(
        private val tokens: List<Token>,
        private val bookmarkedIds: Set<Long>
    ) {
        private var pos = 0

        fun isAtEnd(): Boolean = pos >= tokens.size

        fun parseOrNull(): Expr? {
            var left = parseAnd() ?: return null
            while (match(TokenType.OR)) {
                val right = parseAnd() ?: return null
                val l = left
                left = object : Expr {
                    override fun eval(packet: PacketSummary) = l.eval(packet) || right.eval(packet)
                    override fun evalFlow(flow: CapturedFlow) = l.evalFlow(flow) || right.evalFlow(flow)
                }
            }
            return left
        }

        private fun parseAnd(): Expr? {
            var left = parseUnary() ?: return null
            while (match(TokenType.AND)) {
                val right = parseUnary() ?: return null
                val l = left
                left = object : Expr {
                    override fun eval(packet: PacketSummary) = l.eval(packet) && right.eval(packet)
                    override fun evalFlow(flow: CapturedFlow) = l.evalFlow(flow) && right.evalFlow(flow)
                }
            }
            return left
        }

        private fun parseUnary(): Expr? {
            if (match(TokenType.NOT)) {
                val inner = parseUnary() ?: return null
                return object : Expr {
                    override fun eval(packet: PacketSummary) = !inner.eval(packet)
                    override fun evalFlow(flow: CapturedFlow) = !inner.evalFlow(flow)
                }
            }
            return parsePrimary()
        }

        private fun parsePrimary(): Expr? {
            if (match(TokenType.LPAREN)) {
                val inner = parseOrNull() ?: return null
                if (!match(TokenType.RPAREN)) return null
                return inner
            }
            val word = peekWord() ?: return null
            pos++
            val opTok = tokens.getOrNull(pos)
            if (opTok?.type == TokenType.OP) {
                pos++
                val valueWord = peekWord() ?: return null
                pos++
                return buildComparison(word.lowercase(), opTok.text.lowercase(), valueWord)
            }
            return buildBarePredicate(word.lowercase(), bookmarkedIds)
        }

        private fun match(type: TokenType): Boolean {
            if (pos < tokens.size && tokens[pos].type == type) {
                pos++
                return true
            }
            return false
        }

        private fun peekWord(): String? =
            if (pos < tokens.size && tokens[pos].type == TokenType.WORD) tokens[pos].text else null
    }

    private fun buildBarePredicate(keyword: String, bookmarkedIds: Set<Long>): Expr? {
        val proto = KEYWORD_TO_PROTO[keyword]
        if (proto != null) {
            return object : Expr {
                override fun eval(packet: PacketSummary): Boolean =
                    packet.appProtocol == proto || packet.transportProtocol == proto

                override fun evalFlow(flow: CapturedFlow): Boolean =
                    flow.protocol == proto ||
                        (proto == Protocol.TCP && flow.protocol in TCP_BASED) ||
                        (proto == Protocol.UDP && flow.protocol in UDP_BASED)
            }
        }
        return when (keyword) {
            "cleartext" -> object : Expr {
                override fun eval(packet: PacketSummary) = isCleartextPacket(packet)
                override fun evalFlow(flow: CapturedFlow) = flow.hasCleartextRisk || flow.hasPlainDnsRisk
            }
            "err", "rst", "tcp.rst" -> object : Expr {
                override fun eval(packet: PacketSummary) = packet.tcpFlags?.isError == true
                override fun evalFlow(flow: CapturedFlow) = flow.hasError
            }
            "tcp.retransmit", "retransmit" -> object : Expr {
                override fun eval(packet: PacketSummary) = packet.isRetransmit
                override fun evalFlow(flow: CapturedFlow) = flow.retransmitCount > 0
            }
            "dns.error" -> object : Expr {
                override fun eval(packet: PacketSummary) = packet.dnsRcode != null && packet.dnsRcode != 0
                override fun evalFlow(flow: CapturedFlow) = flow.protocol == Protocol.DNS && flow.hasError
            }
            "http.error" -> object : Expr {
                override fun eval(packet: PacketSummary) = packet.httpStatusCode != null && packet.httpStatusCode >= 400
                override fun evalFlow(flow: CapturedFlow) = flow.protocol == Protocol.HTTP && flow.hasError
            }
            "errors" -> object : Expr {
                override fun eval(packet: PacketSummary) = isErrorPacket(packet)
                override fun evalFlow(flow: CapturedFlow) = flow.hasError
            }
            "legacy_tls" -> object : Expr {
                override fun eval(packet: PacketSummary) = packet.isLegacyTls
                override fun evalFlow(flow: CapturedFlow) =
                    flow.tlsVersion == "TLS 1.0" || flow.tlsVersion == "TLS 1.1" || flow.tlsVersion == "SSL 3.0"
            }
            "lan" -> object : Expr {
                override fun eval(packet: PacketSummary) = isLanPacket(packet)
                override fun evalFlow(flow: CapturedFlow) = isLanFlow(flow)
            }
            "external" -> object : Expr {
                override fun eval(packet: PacketSummary) = isExternalAddress(packet.dstIp)
                override fun evalFlow(flow: CapturedFlow) = isExternalAddress(flow.dstIp)
            }
            "new_domain" -> object : Expr {
                override fun eval(packet: PacketSummary) = packet.isNewDomain
                override fun evalFlow(flow: CapturedFlow) = flow.isNewDomain
            }
            "bookmarked" -> object : Expr {
                override fun eval(packet: PacketSummary) = packet.id in bookmarkedIds
                override fun evalFlow(flow: CapturedFlow) = false
            }
            else -> null
        }
    }

    private fun buildComparison(field: String, op: String, value: String): Expr? {
        val vLower = value.lowercase()
        val negate = op == "!="
        val containsMode = op == "contains"

        fun cmpStr(actual: String?): Boolean {
            val a = actual?.lowercase().orEmpty()
            val matched = if (containsMode) a.contains(vLower) else a == vLower
            return if (negate) !matched else matched
        }

        fun cmpNum(actual: Int?, threshold: Int): Boolean {
            if (actual == null) return false
            return when (op) {
                ">" -> actual > threshold
                "<" -> actual < threshold
                ">=" -> actual >= threshold
                "<=" -> actual <= threshold
                "==" -> actual == threshold
                "!=" -> actual != threshold
                else -> false
            }
        }

        return when (field) {
            "ip" -> object : Expr {
                override fun eval(packet: PacketSummary): Boolean {
                    val m = packet.srcIp.equals(value, true) || packet.dstIp.equals(value, true)
                    return if (negate) !m else m
                }

                override fun evalFlow(flow: CapturedFlow): Boolean {
                    val m = flow.srcIp.equals(value, true) || flow.dstIp.equals(value, true)
                    return if (negate) !m else m
                }
            }
            "ip.src" -> object : Expr {
                override fun eval(packet: PacketSummary) = cmpStr(packet.srcIp)
                override fun evalFlow(flow: CapturedFlow) = cmpStr(flow.srcIp)
            }
            "ip.dst" -> object : Expr {
                override fun eval(packet: PacketSummary) = cmpStr(packet.dstIp)
                override fun evalFlow(flow: CapturedFlow) = cmpStr(flow.dstIp)
            }
            "port" -> {
                val p = value.toIntOrNull() ?: return null
                object : Expr {
                    override fun eval(packet: PacketSummary): Boolean {
                        val m = packet.srcPort == p || packet.dstPort == p
                        return if (negate) !m else m
                    }

                    override fun evalFlow(flow: CapturedFlow): Boolean {
                        val m = flow.srcPort == p || flow.dstPort == p
                        return if (negate) !m else m
                    }
                }
            }
            "tcp.port" -> {
                val p = value.toIntOrNull() ?: return null
                object : Expr {
                    override fun eval(packet: PacketSummary): Boolean {
                        val m = packet.transportProtocol == Protocol.TCP && (packet.srcPort == p || packet.dstPort == p)
                        return if (negate) !m else m
                    }

                    override fun evalFlow(flow: CapturedFlow): Boolean {
                        val m = flow.protocol in TCP_BASED && (flow.srcPort == p || flow.dstPort == p)
                        return if (negate) !m else m
                    }
                }
            }
            "udp.port" -> {
                val p = value.toIntOrNull() ?: return null
                object : Expr {
                    override fun eval(packet: PacketSummary): Boolean {
                        val m = packet.transportProtocol == Protocol.UDP && (packet.srcPort == p || packet.dstPort == p)
                        return if (negate) !m else m
                    }

                    override fun evalFlow(flow: CapturedFlow): Boolean {
                        val m = flow.protocol in UDP_BASED && (flow.srcPort == p || flow.dstPort == p)
                        return if (negate) !m else m
                    }
                }
            }
            "rtt" -> {
                val threshold = value.toIntOrNull() ?: return null
                object : Expr {
                    override fun eval(packet: PacketSummary) = cmpNum(packet.tcpRttMs ?: packet.dnsLatencyMs, threshold)
                    override fun evalFlow(flow: CapturedFlow) = cmpNum(flow.tcpRttMs ?: flow.dnsLatencyMs, threshold)
                }
            }
            "app" -> object : Expr {
                override fun eval(packet: PacketSummary): Boolean {
                    val m = (packet.appName?.lowercase()?.contains(vLower) == true) ||
                        (packet.appPackage?.lowercase()?.contains(vLower) == true)
                    return if (negate) !m else m
                }

                override fun evalFlow(flow: CapturedFlow): Boolean {
                    val m = flow.appName.lowercase().contains(vLower) ||
                        (flow.appPackage?.lowercase()?.contains(vLower) == true)
                    return if (negate) !m else m
                }
            }
            "host", "sni", "dns.qry" -> object : Expr {
                override fun eval(packet: PacketSummary): Boolean {
                    val m = packet.dstHostOrSni?.lowercase()?.contains(vLower) == true
                    return if (negate) !m else m
                }

                override fun evalFlow(flow: CapturedFlow): Boolean {
                    val m = flow.dstHostOrSni?.lowercase()?.contains(vLower) == true
                    return if (negate) !m else m
                }
            }
            "proto" -> object : Expr {
                override fun eval(packet: PacketSummary): Boolean {
                    val m = packet.appProtocol.label.equals(value, true) || packet.transportProtocol.label.equals(value, true)
                    return if (negate) !m else m
                }

                override fun evalFlow(flow: CapturedFlow): Boolean {
                    val m = flow.protocol.label.equals(value, true)
                    return if (negate) !m else m
                }
            }
            "risk" -> object : Expr {
                override fun eval(packet: PacketSummary): Boolean {
                    val m = isCleartextPacket(packet) && vLower == "cleartext"
                    return if (negate) !m else m
                }

                override fun evalFlow(flow: CapturedFlow): Boolean {
                    val m = (flow.hasCleartextRisk || flow.hasPlainDnsRisk) && vLower == "cleartext"
                    return if (negate) !m else m
                }
            }
            else -> null
        }
    }

    companion object {
        private val KEYWORD_TO_PROTO = mapOf(
            "tcp" to Protocol.TCP,
            "udp" to Protocol.UDP,
            "dns" to Protocol.DNS,
            "tls" to Protocol.TLS,
            "http" to Protocol.HTTP,
            "icmp" to Protocol.ICMP,
            "icmpv6" to Protocol.ICMPV6,
            "quic" to Protocol.QUIC,
            "mdns" to Protocol.MDNS,
            "ssdp" to Protocol.SSDP,
            "dhcp" to Protocol.DHCP,
            "arp" to Protocol.ARP
        )

        private val BARE_KEYWORDS = KEYWORD_TO_PROTO.keys + setOf(
            "cleartext", "err", "rst", "tcp.rst", "tcp.retransmit", "retransmit",
            "dns.error", "http.error", "errors", "legacy_tls", "lan", "external",
            "new_domain", "bookmarked"
        )
        private val TCP_BASED = setOf(Protocol.TCP, Protocol.TLS, Protocol.HTTP)
        private val UDP_BASED = setOf(Protocol.UDP, Protocol.DNS, Protocol.QUIC, Protocol.MDNS, Protocol.SSDP, Protocol.DHCP)

        fun isCleartextPacket(packet: PacketSummary): Boolean =
            packet.hasCleartextRisk ||
                packet.appProtocol == Protocol.HTTP ||
                (packet.appProtocol == Protocol.DNS && packet.dstPort == 53) ||
                packet.srcPort == 21 || packet.dstPort == 21 ||
                packet.srcPort == 23 || packet.dstPort == 23

        fun isErrorPacket(packet: PacketSummary): Boolean =
            packet.tcpFlags?.isError == true ||
                (packet.dnsRcode != null && packet.dnsRcode != 0) ||
                (packet.httpStatusCode != null && packet.httpStatusCode >= 400)

        fun isLanAddress(ip: String): Boolean {
            if (ip.isBlank() || ip == "0.0.0.0") return false
            if (PacketDissector.isPrivateLanIpv4(ip)) return true
            if (ip.startsWith("169.254.") || ip.startsWith("127.") || ip.startsWith("224.") || ip == "255.255.255.255") return true
            val low = ip.lowercase()
            return low.startsWith("fe80:") || low.startsWith("fc") || low.startsWith("fd") || low == "::1" || low.startsWith("ff")
        }

        fun isExternalAddress(ip: String): Boolean {
            if (ip.isBlank() || ip == "0.0.0.0") return false
            if (isLanAddress(ip)) return false
            // Exclude virtual VPN TUN endpoint subnet if destination is TUN itself
            if (ip.startsWith("10.215.173.")) return false
            return true
        }

        fun isLanPacket(packet: PacketSummary): Boolean =
            packet.appProtocol == Protocol.MDNS ||
                packet.appProtocol == Protocol.SSDP ||
                packet.appProtocol == Protocol.ARP ||
                (isLanAddress(packet.srcIp) && !packet.srcIp.startsWith("10.215.173.")) ||
                (isLanAddress(packet.dstIp) && !packet.dstIp.startsWith("10.215.173."))

        fun isLanFlow(flow: CapturedFlow): Boolean =
            flow.protocol == Protocol.MDNS ||
                flow.protocol == Protocol.SSDP ||
                flow.protocol == Protocol.ARP ||
                (isLanAddress(flow.srcIp) && !flow.srcIp.startsWith("10.215.173.")) ||
                (isLanAddress(flow.dstIp) && !flow.dstIp.startsWith("10.215.173."))
    }
}
