package com.netlens.scanner.core.capture

import java.io.BufferedInputStream
import java.io.EOFException
import java.io.File
import java.io.InputStream
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import javax.inject.Inject
import javax.inject.Singleton

data class PcapGlobalHeader(
    val byteOrder: ByteOrder,
    val versionMajor: Int,
    val versionMinor: Int,
    val snaplen: Int,
    val linkType: Int
)

data class RawPcapPacket(
    val timestampMicros: Long,
    val inclLen: Int,
    val origLen: Int,
    val linkType: Int,
    val rawBytes: ByteArray,
    val fileOffset: Long
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is RawPcapPacket) return false
        return timestampMicros == other.timestampMicros &&
            inclLen == other.inclLen &&
            origLen == other.origLen &&
            linkType == other.linkType &&
            fileOffset == other.fileOffset &&
            rawBytes.contentEquals(other.rawBytes)
    }

    override fun hashCode(): Int {
        var result = timestampMicros.hashCode()
        result = 31 * result + inclLen
        result = 31 * result + origLen
        result = 31 * result + linkType
        result = 31 * result + fileOffset.hashCode()
        result = 31 * result + rawBytes.contentHashCode()
        return result
    }
}

/**
 * Sequential, streaming, and random-access libpcap (.pcap) reader supporting both
 * little-endian and big-endian capture files.
 */
@Singleton
class PcapFileReader @Inject constructor() {

    fun readHeader(input: InputStream): PcapGlobalHeader? {
        val headerBytes = ByteArray(PcapFileWriter.GLOBAL_HEADER_SIZE)
        if (!readFully(input, headerBytes)) return null
        return parseGlobalHeader(headerBytes)
    }

    fun readAllPackets(input: InputStream, maxPackets: Int = 50_000): List<RawPcapPacket> {
        val result = ArrayList<RawPcapPacket>()
        readStream(input) { pkt ->
            if (result.size >= maxPackets) return@readStream false
            result.add(pkt)
            true
        }
        return result
    }

    fun readStream(input: InputStream, onPacket: (RawPcapPacket) -> Boolean) {
        val buffered = if (input is BufferedInputStream) input else BufferedInputStream(input, 32 * 1024)
        val header = readHeader(buffered) ?: return
        var offset = PcapFileWriter.GLOBAL_HEADER_SIZE.toLong()
        val recBuf = ByteArray(PcapFileWriter.RECORD_HEADER_SIZE)

        while (true) {
            if (!readFully(buffered, recBuf)) break
            val bb = ByteBuffer.wrap(recBuf).order(header.byteOrder)
            val tsSec = bb.int.toLong() and 0xFFFF_FFFFL
            val tsUsec = bb.int.toLong() and 0xFFFF_FFFFL
            val inclLen = bb.int
            val origLen = bb.int
            if (inclLen < 0 || inclLen > MAX_PACKET_BYTES) break

            val payload = ByteArray(inclLen)
            if (!readFully(buffered, payload)) break

            val timestampMicros = tsSec * 1_000_000L + tsUsec
            val keepGoing = onPacket(
                RawPcapPacket(
                    timestampMicros = timestampMicros,
                    inclLen = inclLen,
                    origLen = origLen.coerceAtLeast(inclLen),
                    linkType = header.linkType,
                    rawBytes = payload,
                    fileOffset = offset
                )
            )
            offset += PcapFileWriter.RECORD_HEADER_SIZE + inclLen
            if (!keepGoing) break
        }
    }

    fun readPacketAt(file: File, offset: Long): RawPcapPacket? {
        if (!file.exists() || offset < PcapFileWriter.GLOBAL_HEADER_SIZE) return null
        return runCatching {
            RandomAccessFile(file, "r").use { raf ->
                if (offset + PcapFileWriter.RECORD_HEADER_SIZE > raf.length()) return null
                val globalBuf = ByteArray(PcapFileWriter.GLOBAL_HEADER_SIZE)
                raf.seek(0L)
                raf.readFully(globalBuf)
                val header = parseGlobalHeader(globalBuf) ?: return null

                raf.seek(offset)
                val recBuf = ByteArray(PcapFileWriter.RECORD_HEADER_SIZE)
                raf.readFully(recBuf)
                val bb = ByteBuffer.wrap(recBuf).order(header.byteOrder)
                val tsSec = bb.int.toLong() and 0xFFFF_FFFFL
                val tsUsec = bb.int.toLong() and 0xFFFF_FFFFL
                val inclLen = bb.int
                val origLen = bb.int
                if (inclLen < 0 || inclLen > MAX_PACKET_BYTES) return null
                if (offset + PcapFileWriter.RECORD_HEADER_SIZE + inclLen > raf.length()) return null

                val payload = ByteArray(inclLen)
                raf.readFully(payload)
                RawPcapPacket(
                    timestampMicros = tsSec * 1_000_000L + tsUsec,
                    inclLen = inclLen,
                    origLen = origLen.coerceAtLeast(inclLen),
                    linkType = header.linkType,
                    rawBytes = payload,
                    fileOffset = offset
                )
            }
        }.getOrNull()
    }

    private fun parseGlobalHeader(headerBytes: ByteArray): PcapGlobalHeader? {
        if (headerBytes.size < PcapFileWriter.GLOBAL_HEADER_SIZE) return null
        val leMagic = ByteBuffer.wrap(headerBytes, 0, 4).order(ByteOrder.LITTLE_ENDIAN).int
        val order = when (leMagic) {
            PcapFileWriter.MAGIC_LE -> ByteOrder.LITTLE_ENDIAN
            PcapFileWriter.MAGIC_BE -> ByteOrder.BIG_ENDIAN
            else -> return null
        }
        val bb = ByteBuffer.wrap(headerBytes).order(order)
        bb.int // skip magic
        val major = bb.short.toInt() and 0xFFFF
        val minor = bb.short.toInt() and 0xFFFF
        bb.int // thiszone
        bb.int // sigfigs
        val snaplen = bb.int
        val linkType = bb.int
        return PcapGlobalHeader(
            byteOrder = order,
            versionMajor = major,
            versionMinor = minor,
            snaplen = snaplen,
            linkType = linkType
        )
    }

    private fun readFully(input: InputStream, dest: ByteArray): Boolean {
        var total = 0
        while (total < dest.size) {
            val n = try {
                input.read(dest, total, dest.size - total)
            } catch (_: EOFException) {
                return false
            }
            if (n <= 0) return false
            total += n
        }
        return true
    }

    companion object {
        const val MAX_PACKET_BYTES = 262_144
    }
}
