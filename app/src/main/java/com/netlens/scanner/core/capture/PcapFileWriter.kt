package com.netlens.scanner.core.capture

import java.io.BufferedOutputStream
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Streaming libpcap (.pcap) file writer producing standard little-endian PCAP files
 * readable by desktop Wireshark and [PcapFileReader].
 */
@Singleton
class PcapFileWriter @Inject constructor() {

    private var out: BufferedOutputStream? = null
    private var currentOffset: Long = 0L
    private var currentFile: File? = null
    private var currentLinkType: Int = LINKTYPE_RAW

    @Synchronized
    fun open(file: File, linkType: Int = LINKTYPE_RAW) {
        close()
        file.parentFile?.mkdirs()
        val stream = BufferedOutputStream(FileOutputStream(file), 32 * 1024)
        val header = ByteBuffer.allocate(GLOBAL_HEADER_SIZE).order(ByteOrder.LITTLE_ENDIAN)
        header.putInt(MAGIC_LE)
        header.putShort(2.toShort()) // version_major
        header.putShort(4.toShort()) // version_minor
        header.putInt(0)             // thiszone
        header.putInt(0)             // sigfigs
        header.putInt(DEFAULT_SNAPLEN)
        header.putInt(linkType)
        stream.write(header.array())
        stream.flush()
        out = stream
        currentFile = file
        currentLinkType = linkType
        currentOffset = GLOBAL_HEADER_SIZE.toLong()
    }

    /**
     * Appends a single packet record and returns the exact byte offset where the 16-byte
     * PCAP packet record header starts. Returns -1L if writer is not open.
     */
    @Synchronized
    fun writePacket(
        rawBytes: ByteArray,
        timestampMicros: Long,
        origLen: Int = rawBytes.size
    ): Long {
        val stream = out ?: return -1L
        val inclLen = rawBytes.size.coerceAtMost(DEFAULT_SNAPLEN)
        val startOffset = currentOffset
        val tsSec = (timestampMicros / 1_000_000L).toInt()
        val tsUsec = (timestampMicros % 1_000_000L).toInt().coerceAtLeast(0)

        val recHeader = ByteBuffer.allocate(RECORD_HEADER_SIZE).order(ByteOrder.LITTLE_ENDIAN)
        recHeader.putInt(tsSec)
        recHeader.putInt(tsUsec)
        recHeader.putInt(inclLen)
        recHeader.putInt(origLen.coerceAtLeast(inclLen))

        stream.write(recHeader.array())
        stream.write(rawBytes, 0, inclLen)
        currentOffset += RECORD_HEADER_SIZE + inclLen
        return startOffset
    }

    @Synchronized
    fun flush() {
        runCatching { out?.flush() }
    }

    @Synchronized
    fun close() {
        runCatching {
            out?.flush()
            out?.close()
        }
        out = null
    }

    @Synchronized
    fun activeFile(): File? = currentFile

    @Synchronized
    fun activeLinkType(): Int = currentLinkType

    @Synchronized
    fun bytesWritten(): Long = currentOffset

    companion object {
        const val MAGIC_LE: Int = 0xa1b2c3d4.toInt()
        const val MAGIC_BE: Int = 0xd4c3b2a1.toInt()
        const val LINKTYPE_ETHERNET: Int = 1
        const val LINKTYPE_RAW: Int = 101
        const val LINKTYPE_LINUX_SLL: Int = 113
        const val GLOBAL_HEADER_SIZE: Int = 24
        const val RECORD_HEADER_SIZE: Int = 16
        const val DEFAULT_SNAPLEN: Int = 65535
    }
}
