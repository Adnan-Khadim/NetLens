package com.netlens.scanner.core.capture

import com.netlens.scanner.core.capture.model.Protocol
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest

class TlsJa3DissectorTest {

    @Test
    fun tlsClientHello_extractsSniAlpnTls13AndStripsGreaseForJa3() {
        val dissector = PacketDissector()
        val hello = buildClientHelloFixture(
            hostname = "edge.netlens.dev",
            alpnProtocols = listOf("h2", "http/1.1"),
            supportedVersion = 0x0304, // TLS 1.3
            includeGrease = true
        )
        val raw = wrapIpv4Tcp("10.215.173.1", "104.16.0.1", 55123, 443, hello)
        val dissected = dissector.dissect(raw, packetId = 1L, timestampMicros = 1_000_000L)

        assertEquals(Protocol.TLS, dissected.summary.appProtocol)
        assertEquals("edge.netlens.dev", dissected.summary.dstHostOrSni)
        assertEquals("TLS 1.3", dissected.summary.tlsVersion)
        assertEquals("h2, http/1.1", dissected.summary.tlsAlpn)
        assertFalse(dissected.summary.isLegacyTls)

        // Expected JA3 string (GREASE 0x0a0a and 0x1a1a stripped):
        // version=771 (0x0303), ciphers=4865-49195 (0x1301, 0xc02b), exts=0-16-43-10-11, curves=29-23 (0x001d, 0x0017), formats=0
        val expectedRaw = "771,4865-49195,0-16-43-10-11,29-23,0"
        val expectedMd5 = MessageDigest.getInstance("MD5")
            .digest(expectedRaw.toByteArray(Charsets.US_ASCII))
            .joinToString("") { b -> (b.toInt() and 0xFF).toString(16).padStart(2, '0') }

        assertNotNull(dissected.summary.ja3Hash)
        assertEquals(expectedMd5, dissected.summary.ja3Hash)
    }

    @Test
    fun tlsClientHello_flagsLegacyTls11() {
        val dissector = PacketDissector()
        val legacyHello = buildClientHelloFixture(
            hostname = "legacy.example.org",
            alpnProtocols = emptyList(),
            supportedVersion = null,
            clientVersion = 0x0302, // TLS 1.1
            includeGrease = false
        )
        val raw = wrapIpv4Tcp("10.215.173.1", "93.184.216.34", 55124, 443, legacyHello)
        val dissected = dissector.dissect(raw, packetId = 2L, timestampMicros = 2_000_000L)

        assertEquals("TLS 1.1", dissected.summary.tlsVersion)
        assertTrue(dissected.summary.isLegacyTls)
    }

    private fun buildClientHelloFixture(
        hostname: String,
        alpnProtocols: List<String>,
        supportedVersion: Int?,
        clientVersion: Int = 0x0303,
        includeGrease: Boolean
    ): ByteArray {
        val extOut = ByteArrayOutputStream()

        // 0x0000 SNI
        val hostBytes = hostname.toByteArray(Charsets.US_ASCII)
        val sniBody = ByteBuffer.allocate(5 + hostBytes.size).order(ByteOrder.BIG_ENDIAN)
            .putShort((3 + hostBytes.size).toShort())
            .put(0.toByte())
            .putShort(hostBytes.size.toShort())
            .put(hostBytes)
            .array()
        writeExt(extOut, 0x0000, sniBody)

        // GREASE extension 0x0a0a
        if (includeGrease) {
            writeExt(extOut, 0x0a0a, ByteArray(0))
        }

        // 0x0010 ALPN
        if (alpnProtocols.isNotEmpty()) {
            val alpnList = ByteArrayOutputStream()
            alpnProtocols.forEach { p ->
                val pb = p.toByteArray(Charsets.US_ASCII)
                alpnList.write(pb.size)
                alpnList.write(pb)
            }
            val listBytes = alpnList.toByteArray()
            val alpnBody = ByteBuffer.allocate(2 + listBytes.size).order(ByteOrder.BIG_ENDIAN)
                .putShort(listBytes.size.toShort())
                .put(listBytes)
                .array()
            writeExt(extOut, 0x0010, alpnBody)
        }

        // 0x002b supported_versions
        if (supportedVersion != null) {
            val svBody = byteArrayOf(0x02, (supportedVersion ushr 8).toByte(), (supportedVersion and 0xFF).toByte())
            writeExt(extOut, 0x002b, svBody)
        }

        // 0x000a supported_groups (GREASE 0x1a1a, x25519 0x001d, secp256r1 0x0017)
        val groups = if (includeGrease) listOf(0x1a1a, 0x001d, 0x0017) else listOf(0x001d, 0x0017)
        val grpBuf = ByteBuffer.allocate(2 + groups.size * 2).order(ByteOrder.BIG_ENDIAN)
        grpBuf.putShort((groups.size * 2).toShort())
        groups.forEach { grpBuf.putShort(it.toShort()) }
        writeExt(extOut, 0x000a, grpBuf.array())

        // 0x000b ec_point_formats (uncompressed = 0)
        writeExt(extOut, 0x000b, byteArrayOf(0x01, 0x00))

        val extBytes = extOut.toByteArray()
        val ciphers = if (includeGrease) listOf(0x0a0a, 0x1301, 0xc02b) else listOf(0x1301, 0xc02b)

        val body = ByteArrayOutputStream()
        body.write(byteArrayOf((clientVersion ushr 8).toByte(), (clientVersion and 0xFF).toByte()))
        body.write(ByteArray(32)) // Random
        body.write(0)             // Session ID len
        body.write(byteArrayOf(0x00, (ciphers.size * 2).toByte()))
        ciphers.forEach { cs ->
            body.write(byteArrayOf((cs ushr 8).toByte(), (cs and 0xFF).toByte()))
        }
        body.write(byteArrayOf(0x01, 0x00)) // Compression methods
        body.write(byteArrayOf(((extBytes.size ushr 8) and 0xFF).toByte(), (extBytes.size and 0xFF).toByte()))
        body.write(extBytes)

        val bodyBytes = body.toByteArray()
        val hsLen = bodyBytes.size
        val recLen = 4 + hsLen
        val rec = ByteArrayOutputStream()
        rec.write(0x16)
        rec.write(byteArrayOf(0x03, 0x01))
        rec.write(byteArrayOf(((recLen ushr 8) and 0xFF).toByte(), (recLen and 0xFF).toByte()))
        rec.write(0x01)
        rec.write(byteArrayOf(((hsLen ushr 16) and 0xFF).toByte(), ((hsLen ushr 8) and 0xFF).toByte(), (hsLen and 0xFF).toByte()))
        rec.write(bodyBytes)
        return rec.toByteArray()
    }

    private fun writeExt(out: ByteArrayOutputStream, type: Int, data: ByteArray) {
        out.write(byteArrayOf((type ushr 8).toByte(), (type and 0xFF).toByte()))
        out.write(byteArrayOf((data.size ushr 8).toByte(), (data.size and 0xFF).toByte()))
        out.write(data)
    }

    private fun wrapIpv4Tcp(srcIp: String, dstIp: String, srcPort: Int, dstPort: Int, payload: ByteArray): ByteArray {
        val totalLen = 40 + payload.size
        val buf = ByteBuffer.allocate(totalLen).order(ByteOrder.BIG_ENDIAN)
        buf.put(0x45.toByte())
        buf.put(0.toByte())
        buf.putShort(totalLen.toShort())
        buf.putShort(1)
        buf.putShort(0x4000.toShort())
        buf.put(64.toByte())
        buf.put(6.toByte())
        buf.putShort(0)
        srcIp.split(".").forEach { buf.put(it.toInt().toByte()) }
        dstIp.split(".").forEach { buf.put(it.toInt().toByte()) }
        buf.putShort(srcPort.toShort())
        buf.putShort(dstPort.toShort())
        buf.putInt(1)
        buf.putInt(0)
        buf.put(0x50.toByte())
        buf.put(0x18.toByte())
        buf.putShort(65535.toShort())
        buf.putShort(0)
        buf.putShort(0)
        buf.put(payload)
        return buf.array()
    }
}
