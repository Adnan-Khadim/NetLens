package com.netlens.scanner.core.capture

import com.netlens.scanner.core.capture.model.PacketDirection
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Abstraction for forwarding packets read from the Android VPN TUN interface.
 * Designed so a native JNI lwIP / zdtun engine can replace the pure-Kotlin socket forwarder seamlessly.
 */
interface PacketForwarder {
    interface SocketProtector {
        fun protect(socket: DatagramSocket): Boolean
        fun protect(socket: Socket): Boolean
    }

    fun start(
        tunInput: FileInputStream,
        tunOutput: FileOutputStream,
        protector: SocketProtector,
        isRecordingPaused: () -> Boolean,
        onPacketCaptured: (rawIpPacket: ByteArray, direction: PacketDirection) -> Unit,
        onError: (Throwable) -> Unit
    )

    fun stop()
}

/**
 * Pure-Kotlin protected-socket NAT/proxy forwarder for non-root VpnService capture.
 * Handles UDP NAT sessions and TCP proxy streams, supporting Smart Pause (forwarding continues
 * uninterrupted while packet recording is paused).
 */
class ProtectedSocketPacketForwarder : PacketForwarder {

    private val running = AtomicBoolean(false)
    private var scope: CoroutineScope? = null
    private var tunThread: Thread? = null
    private val writeLock = Any()

    private val udpSessions = ConcurrentHashMap<String, UdpNatSession>()
    private val tcpSessions = ConcurrentHashMap<String, TcpProxySession>()

    private data class UdpNatSession(
        val key: String,
        val clientIp: ByteArray,
        val clientPort: Int,
        val remoteIp: ByteArray,
        val remotePort: Int,
        val socket: DatagramSocket,
        @Volatile var lastActiveMs: Long = System.currentTimeMillis()
    )

    private class TcpProxySession(
        val key: String,
        val clientIp: ByteArray,
        val clientPort: Int,
        val remoteIp: ByteArray,
        val remotePort: Int,
        val clientInitialSeq: Long,
        @Volatile var clientNextSeq: Long,
        val serverSeq: AtomicLong,
        @Volatile var socket: Socket? = null,
        @Volatile var connected: Boolean = false,
        @Volatile var closed: Boolean = false,
        @Volatile var lastActiveMs: Long = System.currentTimeMillis(),
        val pendingWrites: ArrayDeque<ByteArray> = ArrayDeque()
    )

    override fun start(
        tunInput: FileInputStream,
        tunOutput: FileOutputStream,
        protector: PacketForwarder.SocketProtector,
        isRecordingPaused: () -> Boolean,
        onPacketCaptured: (rawIpPacket: ByteArray, direction: PacketDirection) -> Unit,
        onError: (Throwable) -> Unit
    ) {
        stop()
        running.set(true)
        val localScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        scope = localScope

        // Periodic idle session reaper
        localScope.launch {
            while (isActive && running.get()) {
                delay(15_000L)
                val now = System.currentTimeMillis()
                udpSessions.entries.removeIf { (_, session) ->
                    val expired = now - session.lastActiveMs > UDP_IDLE_TIMEOUT_MS
                    if (expired) runCatching { session.socket.close() }
                    expired
                }
                tcpSessions.entries.removeIf { (_, session) ->
                    val expired = session.closed || (now - session.lastActiveMs > TCP_IDLE_TIMEOUT_MS)
                    if (expired) closeTcpSession(session)
                    expired
                }
            }
        }

        tunThread = Thread({
            val buffer = ByteArray(MAX_MTU_READ)
            try {
                while (running.get()) {
                    val len = tunInput.read(buffer)
                    if (len < 0) break
                    if (len == 0) continue

                    val pkt = buffer.copyOf(len)
                    if (!isRecordingPaused()) {
                        onPacketCaptured(pkt, PacketDirection.OUTBOUND)
                    }

                    val version = (pkt[0].toInt() ushr 4) and 0x0F
                    if (version == 4 && pkt.size >= 20) {
                        handleIpv4Outbound(
                            pkt = pkt,
                            tunOutput = tunOutput,
                            protector = protector,
                            scope = localScope,
                            isRecordingPaused = isRecordingPaused,
                            onPacketCaptured = onPacketCaptured
                        )
                    }
                }
            } catch (t: Throwable) {
                if (running.get()) onError(t)
            }
        }, "NetLens-TUN-Loop").apply {
            priority = Thread.MAX_PRIORITY
            start()
        }
    }

    override fun stop() {
        running.set(false)
        tunThread?.interrupt()
        tunThread = null
        scope?.cancel()
        scope = null
        udpSessions.values.forEach { runCatching { it.socket.close() } }
        udpSessions.clear()
        tcpSessions.values.forEach { closeTcpSession(it) }
        tcpSessions.clear()
    }

    private fun handleIpv4Outbound(
        pkt: ByteArray,
        tunOutput: FileOutputStream,
        protector: PacketForwarder.SocketProtector,
        scope: CoroutineScope,
        isRecordingPaused: () -> Boolean,
        onPacketCaptured: (ByteArray, PacketDirection) -> Unit
    ) {
        val ihl = (pkt[0].toInt() and 0x0F) * 4
        if (ihl < 20 || pkt.size < ihl) return
        val totalLen = u16(pkt, 2).coerceAtMost(pkt.size)
        val proto = pkt[9].toInt() and 0xFF
        val srcIpBytes = pkt.copyOfRange(12, 16)
        val dstIpBytes = pkt.copyOfRange(16, 20)

        when (proto) {
            17 -> handleUdpOutbound(
                pkt, ihl, totalLen, srcIpBytes, dstIpBytes, tunOutput, protector, scope, isRecordingPaused, onPacketCaptured
            )
            6 -> handleTcpOutbound(
                pkt, ihl, totalLen, srcIpBytes, dstIpBytes, tunOutput, protector, scope, isRecordingPaused, onPacketCaptured
            )
        }
    }

    private fun handleUdpOutbound(
        pkt: ByteArray,
        ihl: Int,
        totalLen: Int,
        srcIpBytes: ByteArray,
        dstIpBytes: ByteArray,
        tunOutput: FileOutputStream,
        protector: PacketForwarder.SocketProtector,
        scope: CoroutineScope,
        isRecordingPaused: () -> Boolean,
        onPacketCaptured: (ByteArray, PacketDirection) -> Unit
    ) {
        if (ihl + 8 > totalLen) return
        val srcPort = u16(pkt, ihl)
        val dstPort = u16(pkt, ihl + 2)
        val payloadLen = (totalLen - ihl - 8).coerceAtLeast(0)
        val payload = pkt.copyOfRange(ihl + 8, ihl + 8 + payloadLen)
        val key = "${formatIp(srcIpBytes)}:$srcPort->${formatIp(dstIpBytes)}:$dstPort"

        var session = udpSessions[key]
        if (session == null) {
            val socket = DatagramSocket()
            if (!protector.protect(socket)) {
                socket.close()
                return
            }
            socket.soTimeout = 45_000
            session = UdpNatSession(
                key = key,
                clientIp = srcIpBytes,
                clientPort = srcPort,
                remoteIp = dstIpBytes,
                remotePort = dstPort,
                socket = socket
            )
            udpSessions[key] = session

            scope.launch {
                val recvBuf = ByteArray(4096)
                try {
                    while (running.get() && !socket.isClosed) {
                        val dp = DatagramPacket(recvBuf, recvBuf.size)
                        socket.receive(dp)
                        session.lastActiveMs = System.currentTimeMillis()
                        val respPayload = dp.data.copyOf(dp.length)
                        val replyPkt = buildIpv4UdpPacket(
                            srcIp = session.remoteIp,
                            dstIp = session.clientIp,
                            srcPort = session.remotePort,
                            dstPort = session.clientPort,
                            payload = respPayload
                        )
                        writeToTun(tunOutput, replyPkt)
                        if (!isRecordingPaused()) {
                            onPacketCaptured(replyPkt, PacketDirection.INBOUND)
                        }
                    }
                } catch (_: Throwable) {
                    udpSessions.remove(key)
                    runCatching { socket.close() }
                }
            }
        }

        session.lastActiveMs = System.currentTimeMillis()
        scope.launch {
            runCatching {
                val remoteAddr = InetAddress.getByAddress(dstIpBytes)
                session.socket.send(DatagramPacket(payload, payload.size, remoteAddr, dstPort))
            }.onFailure {
                udpSessions.remove(key)
                runCatching { session.socket.close() }
            }
        }
    }

    private fun handleTcpOutbound(
        pkt: ByteArray,
        ihl: Int,
        totalLen: Int,
        srcIpBytes: ByteArray,
        dstIpBytes: ByteArray,
        tunOutput: FileOutputStream,
        protector: PacketForwarder.SocketProtector,
        scope: CoroutineScope,
        isRecordingPaused: () -> Boolean,
        onPacketCaptured: (ByteArray, PacketDirection) -> Unit
    ) {
        if (ihl + 20 > totalLen) return
        val srcPort = u16(pkt, ihl)
        val dstPort = u16(pkt, ihl + 2)
        val seq = u32(pkt, ihl + 4)
        val tcpHeaderLen = (((pkt[ihl + 12].toInt() and 0xFF) ushr 4) and 0x0F) * 4
        if (tcpHeaderLen < 20 || ihl + tcpHeaderLen > totalLen) return
        val flags = pkt[ihl + 13].toInt() and 0xFF
        val isFin = (flags and 0x01) != 0
        val isSyn = (flags and 0x02) != 0
        val isRst = (flags and 0x04) != 0
        val isAck = (flags and 0x10) != 0
        val payload = pkt.copyOfRange(ihl + tcpHeaderLen, totalLen)

        val key = "${formatIp(srcIpBytes)}:$srcPort->${formatIp(dstIpBytes)}:$dstPort"

        if (isRst) {
            tcpSessions.remove(key)?.let { closeTcpSession(it) }
            return
        }

        if (isSyn && !isAck) {
            tcpSessions.remove(key)?.let { closeTcpSession(it) }
            val srvSeq = AtomicLong((System.nanoTime() and 0x7FFF_FFFFL) + 1000L)
            val session = TcpProxySession(
                key = key,
                clientIp = srcIpBytes,
                clientPort = srcPort,
                remoteIp = dstIpBytes,
                remotePort = dstPort,
                clientInitialSeq = seq,
                clientNextSeq = (seq + 1L) and 0xFFFF_FFFFL,
                serverSeq = srvSeq
            )
            tcpSessions[key] = session

            scope.launch {
                val socket = Socket()
                if (!protector.protect(socket)) {
                    runCatching { socket.close() }
                    sendTcpReset(session, tunOutput, isRecordingPaused, onPacketCaptured)
                    tcpSessions.remove(key)
                    return@launch
                }
                try {
                    socket.tcpNoDelay = true
                    socket.soTimeout = 30_000
                    val remoteAddr = InetAddress.getByAddress(dstIpBytes)
                    socket.connect(InetSocketAddress(remoteAddr, dstPort), 5000)
                    session.socket = socket
                    session.connected = true
                    session.lastActiveMs = System.currentTimeMillis()

                    // Send SYN+ACK to TUN client
                    val synAck = buildIpv4TcpPacket(
                        srcIp = session.remoteIp,
                        dstIp = session.clientIp,
                        srcPort = session.remotePort,
                        dstPort = session.clientPort,
                        seq = srvSeq.getAndIncrement(),
                        ack = session.clientNextSeq,
                        flags = 0x12, // SYN | ACK
                        payload = ByteArray(0)
                    )
                    writeToTun(tunOutput, synAck)
                    if (!isRecordingPaused()) onPacketCaptured(synAck, PacketDirection.INBOUND)

                    // Flush any queued writes
                    synchronized(session.pendingWrites) {
                        while (session.pendingWrites.isNotEmpty()) {
                            val data = session.pendingWrites.removeFirst()
                            socket.getOutputStream().write(data)
                        }
                        socket.getOutputStream().flush()
                    }

                    // Stream inbound data from remote socket back to TUN
                    val inStream = socket.getInputStream()
                    val buf = ByteArray(TCP_MSS)
                    while (running.get() && !session.closed && !socket.isClosed) {
                        val n = inStream.read(buf)
                        if (n < 0) {
                            val finPkt = buildIpv4TcpPacket(
                                srcIp = session.remoteIp,
                                dstIp = session.clientIp,
                                srcPort = session.remotePort,
                                dstPort = session.clientPort,
                                seq = srvSeq.getAndIncrement(),
                                ack = session.clientNextSeq,
                                flags = 0x11, // FIN | ACK
                                payload = ByteArray(0)
                            )
                            writeToTun(tunOutput, finPkt)
                            if (!isRecordingPaused()) onPacketCaptured(finPkt, PacketDirection.INBOUND)
                            break
                        }
                        if (n > 0) {
                            session.lastActiveMs = System.currentTimeMillis()
                            val chunk = buf.copyOf(n)
                            val seqNum = srvSeq.getAndAdd(n.toLong())
                            val dataPkt = buildIpv4TcpPacket(
                                srcIp = session.remoteIp,
                                dstIp = session.clientIp,
                                srcPort = session.remotePort,
                                dstPort = session.clientPort,
                                seq = seqNum,
                                ack = session.clientNextSeq,
                                flags = 0x18, // PSH | ACK
                                payload = chunk
                            )
                            writeToTun(tunOutput, dataPkt)
                            if (!isRecordingPaused()) onPacketCaptured(dataPkt, PacketDirection.INBOUND)
                        }
                    }
                } catch (_: Throwable) {
                    if (!session.closed) {
                        sendTcpReset(session, tunOutput, isRecordingPaused, onPacketCaptured)
                    }
                } finally {
                    tcpSessions.remove(key)
                    closeTcpSession(session)
                }
            }
            return
        }

        val session = tcpSessions[key] ?: return
        session.lastActiveMs = System.currentTimeMillis()

        if (payload.isNotEmpty()) {
            val expected = session.clientNextSeq
            if (seq == expected || seq > expected) {
                session.clientNextSeq = (seq + payload.size.toLong()) and 0xFFFF_FFFFL
                scope.launch {
                    runCatching {
                        val s = session.socket
                        if (session.connected && s != null && !s.isClosed) {
                            s.getOutputStream().write(payload)
                            s.getOutputStream().flush()
                        } else {
                            synchronized(session.pendingWrites) {
                                session.pendingWrites.addLast(payload)
                            }
                        }
                    }.onFailure {
                        tcpSessions.remove(key)
                        closeTcpSession(session)
                    }
                }
            }
            // Send ACK back to client
            val ackPkt = buildIpv4TcpPacket(
                srcIp = session.remoteIp,
                dstIp = session.clientIp,
                srcPort = session.remotePort,
                dstPort = session.clientPort,
                seq = session.serverSeq.get(),
                ack = session.clientNextSeq,
                flags = 0x10, // ACK
                payload = ByteArray(0)
            )
            writeToTun(tunOutput, ackPkt)
        }

        if (isFin) {
            session.clientNextSeq = (session.clientNextSeq + 1L) and 0xFFFF_FFFFL
            val ackFin = buildIpv4TcpPacket(
                srcIp = session.remoteIp,
                dstIp = session.clientIp,
                srcPort = session.remotePort,
                dstPort = session.clientPort,
                seq = session.serverSeq.get(),
                ack = session.clientNextSeq,
                flags = 0x10,
                payload = ByteArray(0)
            )
            writeToTun(tunOutput, ackFin)
            tcpSessions.remove(key)
            closeTcpSession(session)
        }
    }

    private fun sendTcpReset(
        session: TcpProxySession,
        tunOutput: FileOutputStream,
        isRecordingPaused: () -> Boolean,
        onPacketCaptured: (ByteArray, PacketDirection) -> Unit
    ) {
        val rst = buildIpv4TcpPacket(
            srcIp = session.remoteIp,
            dstIp = session.clientIp,
            srcPort = session.remotePort,
            dstPort = session.clientPort,
            seq = session.serverSeq.get(),
            ack = session.clientNextSeq,
            flags = 0x14, // RST | ACK
            payload = ByteArray(0)
        )
        writeToTun(tunOutput, rst)
        if (!isRecordingPaused()) onPacketCaptured(rst, PacketDirection.INBOUND)
    }

    private fun writeToTun(tunOutput: FileOutputStream, packet: ByteArray) {
        synchronized(writeLock) {
            runCatching {
                tunOutput.write(packet)
            }
        }
    }

    private fun closeTcpSession(session: TcpProxySession) {
        session.closed = true
        runCatching { session.socket?.close() }
        session.socket = null
    }

    private fun buildIpv4UdpPacket(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val totalLen = 20 + 8 + payload.size
        val pkt = ByteArray(totalLen)
        fillIpv4Header(pkt, totalLen, 17, srcIp, dstIp)

        // UDP header
        pkt[20] = (srcPort ushr 8).toByte()
        pkt[21] = (srcPort and 0xFF).toByte()
        pkt[22] = (dstPort ushr 8).toByte()
        pkt[23] = (dstPort and 0xFF).toByte()
        val udpLen = 8 + payload.size
        pkt[24] = (udpLen ushr 8).toByte()
        pkt[25] = (udpLen and 0xFF).toByte()
        System.arraycopy(payload, 0, pkt, 28, payload.size)

        val csum = transportChecksum(srcIp, dstIp, 17, pkt, 20, udpLen)
        pkt[26] = (csum ushr 8).toByte()
        pkt[27] = (csum and 0xFF).toByte()
        return pkt
    }

    private fun buildIpv4TcpPacket(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        seq: Long,
        ack: Long,
        flags: Int,
        payload: ByteArray
    ): ByteArray {
        val totalLen = 20 + 20 + payload.size
        val pkt = ByteArray(totalLen)
        fillIpv4Header(pkt, totalLen, 6, srcIp, dstIp)

        // TCP header
        pkt[20] = (srcPort ushr 8).toByte()
        pkt[21] = (srcPort and 0xFF).toByte()
        pkt[22] = (dstPort ushr 8).toByte()
        pkt[23] = (dstPort and 0xFF).toByte()
        put32(pkt, 24, seq)
        put32(pkt, 28, ack)
        pkt[32] = 0x50.toByte() // 5 * 4 = 20 bytes
        pkt[33] = (flags and 0xFF).toByte()
        pkt[34] = 0xFF.toByte() // 65535 window
        pkt[35] = 0xFF.toByte()
        System.arraycopy(payload, 0, pkt, 40, payload.size)

        val tcpLen = 20 + payload.size
        val csum = transportChecksum(srcIp, dstIp, 6, pkt, 20, tcpLen)
        pkt[36] = (csum ushr 8).toByte()
        pkt[37] = (csum and 0xFF).toByte()
        return pkt
    }

    private fun fillIpv4Header(
        pkt: ByteArray,
        totalLen: Int,
        proto: Int,
        srcIp: ByteArray,
        dstIp: ByteArray
    ) {
        pkt[0] = 0x45.toByte()
        pkt[1] = 0x00
        pkt[2] = (totalLen ushr 8).toByte()
        pkt[3] = (totalLen and 0xFF).toByte()
        pkt[4] = 0x00
        pkt[5] = 0x01
        pkt[6] = 0x40.toByte() // Don't Fragment
        pkt[7] = 0x00
        pkt[8] = 64.toByte() // TTL
        pkt[9] = proto.toByte()
        System.arraycopy(srcIp, 0, pkt, 12, 4)
        System.arraycopy(dstIp, 0, pkt, 16, 4)

        val ipSum = ipChecksum(pkt, 0, 20)
        pkt[10] = (ipSum ushr 8).toByte()
        pkt[11] = (ipSum and 0xFF).toByte()
    }

    private fun ipChecksum(buf: ByteArray, offset: Int, len: Int): Int {
        var sum = 0L
        var i = offset
        while (i + 1 < offset + len) {
            sum += ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < offset + len) {
            sum += (buf[i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }

    private fun transportChecksum(
        srcIp: ByteArray,
        dstIp: ByteArray,
        proto: Int,
        buf: ByteArray,
        offset: Int,
        len: Int
    ): Int {
        var sum = 0L
        for (i in 0 until 4 step 2) {
            sum += ((srcIp[i].toInt() and 0xFF) shl 8) or (srcIp[i + 1].toInt() and 0xFF)
            sum += ((dstIp[i].toInt() and 0xFF) shl 8) or (dstIp[i + 1].toInt() and 0xFF)
        }
        sum += proto.toLong()
        sum += len.toLong()

        var i = offset
        while (i + 1 < offset + len) {
            sum += ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < offset + len) {
            sum += (buf[i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        val result = (sum.inv() and 0xFFFF).toInt()
        return if (proto == 17 && result == 0) 0xFFFF else result
    }

    private fun u16(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)

    private fun u32(b: ByteArray, off: Int): Long =
        ((b[off].toLong() and 0xFF) shl 24) or
            ((b[off + 1].toLong() and 0xFF) shl 16) or
            ((b[off + 2].toLong() and 0xFF) shl 8) or
            (b[off + 3].toLong() and 0xFF)

    private fun put32(b: ByteArray, off: Int, value: Long) {
        b[off] = ((value ushr 24) and 0xFF).toByte()
        b[off + 1] = ((value ushr 16) and 0xFF).toByte()
        b[off + 2] = ((value ushr 8) and 0xFF).toByte()
        b[off + 3] = (value and 0xFF).toByte()
    }

    private fun formatIp(b: ByteArray): String =
        "${b[0].toInt() and 0xFF}.${b[1].toInt() and 0xFF}.${b[2].toInt() and 0xFF}.${b[3].toInt() and 0xFF}"

    companion object {
        private const val MAX_MTU_READ = 32_768
        private const val TCP_MSS = 1360
        private const val UDP_IDLE_TIMEOUT_MS = 45_000L
        private const val TCP_IDLE_TIMEOUT_MS = 90_000L
    }
}
