package com.ikar.assistant.security

import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.Closeable
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.util.concurrent.ExecutorService
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Loopback-only SOCKS5 relay for Hev. Outbound sockets are protected by the
 * owning VpnService so proxy traffic cannot recursively enter the TUN.
 *
 * Supports password-authenticated SOCKS5 CONNECT and UDP ASSOCIATE.
 * Unsupported commands, fragments, malformed addresses and failed protection
 * are rejected. The relay is deliberately not exposed on LAN interfaces.
 */
internal class LocalSocks5Relay(
    private val protectSocket: (Socket) -> Boolean,
    private val protectDatagram: (DatagramSocket) -> Boolean,
    private val username: String,
    private val password: String,
    private val onDnsResponse: (ByteArray) -> Unit = {},
    private val onDnsQuery: ((ByteArray) -> ByteArray?)? = null
) : Closeable {
    private val closed = AtomicBoolean(false)
    private val workers: ExecutorService = ThreadPoolExecutor(2, 16, 30, TimeUnit.SECONDS, ArrayBlockingQueue<Runnable>(64), ThreadPoolExecutor.AbortPolicy())
    private val clients = ConcurrentHashMap.newKeySet<Socket>()
    private var server: ServerSocket? = null
    private var acceptThread: Thread? = null

    @Synchronized
    fun start(): Int {
        check(!closed.get()) { "SOCKS5 relay is closed" }
        check(server == null) { "SOCKS5 relay already started" }
        val listener = ServerSocket()
        listener.reuseAddress = false
        listener.bind(InetSocketAddress(InetAddress.getByName(LOOPBACK), 0), 32)
        server = listener
        acceptThread = Thread({
            while (!closed.get()) {
                try {
                    val client = listener.accept()
                    clients.add(client)
                    try {
                        workers.execute { handleClient(client) }
                    } catch (_: RejectedExecutionException) {
                        clients.remove(client)
                        runCatching { client.close() }
                    }
                } catch (_: SocketException) {
                    if (!closed.get()) close()
                    break
                } catch (_: Exception) {
                    if (!closed.get()) close()
                    break
                }
            }
        }, "ikar-socks5-accept").apply {
            isDaemon = true
            start()
        }
        return listener.localPort
    }

    private fun handleClient(client: Socket) {
        client.use { socket ->
            try {
            socket.soTimeout = 15_000
            val input = DataInputStream(BufferedInputStream(socket.getInputStream()))
            val output = DataOutputStream(BufferedOutputStream(socket.getOutputStream()))
            try {
                if (input.readUnsignedByte() != 5) return
                val methods = input.readUnsignedByte()
                var passwordAuth = false
                repeat(methods) { if (input.readUnsignedByte() == 2) passwordAuth = true }
                output.write(byteArrayOf(5, if (passwordAuth) 2 else 0xff.toByte()))
                output.flush()
                if (!passwordAuth || !authenticate(input, output)) return

                if (input.readUnsignedByte() != 5) return
                val command = input.readUnsignedByte()
                input.readUnsignedByte() // RSV
                val destination = readAddress(input) ?: return
                socket.soTimeout = 0
                when (command) {
                    CMD_CONNECT -> handleConnect(socket, input, output, destination)
                    CMD_UDP_ASSOCIATE -> handleUdpAssociate(socket, output, destination)
                    else -> writeReply(output, REP_COMMAND_UNSUPPORTED)
                }
            } catch (_: Exception) {
                // A malformed or disconnected client is closed without a permissive fallback.
            }
            } finally {
                clients.remove(socket)
            }
        }
    }

    private fun authenticate(input: DataInputStream, output: DataOutputStream): Boolean {
        if (input.readUnsignedByte() != 1) return false
        val userLength = input.readUnsignedByte()
        if (userLength == 0) return false
        val suppliedUser = ByteArray(userLength)
        input.readFully(suppliedUser)
        val passwordLength = input.readUnsignedByte()
        if (passwordLength == 0) return false
        val suppliedPassword = ByteArray(passwordLength)
        input.readFully(suppliedPassword)
        val valid = credentialsMatch(
            username, password,
            String(suppliedUser, Charsets.UTF_8),
            String(suppliedPassword, Charsets.UTF_8)
        )
        output.write(byteArrayOf(1, if (valid) 0 else 1))
        output.flush()
        return valid
    }

    private fun handleConnect(
        client: Socket,
        input: DataInputStream,
        output: DataOutputStream,
        destination: InetSocketAddress
    ) {
        // DNS over TCP is handled locally before any upstream DNS socket is opened.
        if (destination.port == 53 && onDnsQuery != null) {
            handleDnsTcp(client, input, output)
            return
        }
        val upstream = Socket()
        try {
            if (!protectSocket(upstream)) {
                writeReply(output, REP_GENERAL_FAILURE)
                return
            }
            upstream.connect(destination, CONNECT_TIMEOUT_MS)
            upstream.soTimeout = 0
            writeReply(output, REP_SUCCEEDED, upstream.localAddress ?: InetAddress.getByName(LOOPBACK), upstream.localPort)
            val down = Thread({
                runCatching {
                    val dnsObserver = if (destination.port == 53) DnsTcpResponseObserver(onDnsResponse) else null
                    val source = upstream.getInputStream()
                    val sink = client.getOutputStream()
                    val buffer = ByteArray(16 * 1024)
                    while (true) {
                        val count = source.read(buffer)
                        if (count < 0) break
                        sink.write(buffer, 0, count)
                        sink.flush()
                        if (dnsObserver != null) dnsObserver.accept(buffer, count)
                    }
                }
                runCatching { client.shutdownOutput() }
            }, "ikar-socks5-down").apply { isDaemon = true; start() }
            runCatching { input.copyTo(upstream.getOutputStream()) }
            runCatching { upstream.shutdownOutput() }
            runCatching { down.join(COPY_JOIN_MS) }
        } catch (_: Exception) {
            runCatching { writeReply(output, REP_GENERAL_FAILURE) }
        } finally {
            runCatching { upstream.close() }
        }
    }

    private fun handleDnsTcp(client: Socket, input: DataInputStream, output: DataOutputStream) {
        try {
            writeReply(output, REP_SUCCEEDED, InetAddress.getByName(LOOPBACK), 53)
            val responseStream = DataOutputStream(BufferedOutputStream(client.getOutputStream()))
            while (!closed.get() && !client.isClosed) {
                val length = try { input.readUnsignedShort() } catch (_: java.io.EOFException) { break }
                if (length !in 12..MAX_DNS_MESSAGE) break
                val query = ByteArray(length)
                input.readFully(query)
                val response = runCatching { onDnsQuery?.invoke(query) }.getOrNull() ?: break
                if (response.size !in 12..MAX_DNS_MESSAGE) break
                responseStream.writeShort(response.size)
                responseStream.write(response)
                responseStream.flush()
            }
        } catch (_: Exception) {
            // Close only this DNS TCP flow; never fall back to unfiltered DNS.
        }
    }
    private fun handleUdpAssociate(
        control: Socket,
        output: DataOutputStream,
        @Suppress("UNUSED_PARAMETER") requested: InetSocketAddress
    ) {
        val relay = DatagramSocket(null)
        try {
            relay.reuseAddress = false
            relay.bind(InetSocketAddress(InetAddress.getByName(LOOPBACK), 0))
            if (!protectDatagram(relay)) {
                writeReply(output, REP_GENERAL_FAILURE)
                return
            }
            writeReply(output, REP_SUCCEEDED, InetAddress.getByName(LOOPBACK), relay.localPort)
            relay.soTimeout = UDP_TIMEOUT_MS
            val buffer = ByteArray(MAX_UDP_PACKET)
            var clientAddress: InetAddress? = null
            var clientPort = -1
            val responseBuffer = ByteArray(MAX_UDP_PACKET)
            while (!closed.get() && !control.isClosed && control.isConnected) {
                try {
                    val packet = DatagramPacket(buffer, buffer.size)
                    relay.receive(packet)
                    if (clientAddress == null) {
                        clientAddress = packet.address
                        clientPort = packet.port
                    }
                    if (packet.address != clientAddress || packet.port != clientPort) continue
                    val parsed = parseUdpFrame(packet.data, packet.offset, packet.length) ?: continue
                    if (parsed.first.port == 53 && onDnsQuery != null) {
                        // Filter DNS locally before any upstream resolution.
                        val dnsResponse = runCatching { onDnsQuery.invoke(parsed.second) }.getOrNull() ?: continue
                        if (dnsResponse.size !in 12..MAX_DNS_MESSAGE) continue
                        val framed = encodeUdpFrame(parsed.first.address, 53, dnsResponse)
                        relay.send(DatagramPacket(framed, framed.size, clientAddress, clientPort))
                        continue
                    }
                    val outbound = DatagramSocket(null)
                    try {
                        if (!protectDatagram(outbound)) continue
                        outbound.soTimeout = UDP_TIMEOUT_MS
                        outbound.connect(parsed.first)
                        outbound.send(DatagramPacket(parsed.second, parsed.second.size))
                        val response = DatagramPacket(responseBuffer, responseBuffer.size)
                        outbound.receive(response)
                        if (parsed.first.port == 53 && response.port == 53) {
                            runCatching { onDnsResponse(response.data.copyOf(response.length)) }
                        }
                        val framed = encodeUdpFrame(response.address, response.port, response.data.copyOf(response.length))
                        relay.send(DatagramPacket(framed, framed.size, clientAddress, clientPort))
                    } finally {
                        outbound.close()
                    }
                } catch (_: java.net.SocketTimeoutException) {
                    if (control.isClosed) break
                }
            }
        } catch (_: Exception) {
            // End this association; do not leave an unowned UDP relay alive.
        } finally {
            relay.close()
        }
    }

    private fun readAddress(input: DataInputStream): InetSocketAddress? {
        return try {
            when (val type = input.readUnsignedByte()) {
                ATYP_IPV4 -> {
                    val bytes = ByteArray(4); input.readFully(bytes)
                    InetSocketAddress(InetAddress.getByAddress(bytes), input.readUnsignedShort())
                }
                ATYP_DOMAIN -> null // No DNS resolution on the packet path; Hev supplies numeric IPs.
                ATYP_IPV6 -> {
                    val bytes = ByteArray(16); input.readFully(bytes)
                    InetSocketAddress(InetAddress.getByAddress(bytes), input.readUnsignedShort())
                }
                else -> null
            }
        } catch (_: Exception) { null }
    }

    private fun writeReply(
        output: DataOutputStream,
        code: Int,
        address: InetAddress = InetAddress.getByName(LOOPBACK),
        port: Int = 0
    ) {
        val bytes = address.address
        output.write(byteArrayOf(5, code.toByte(), 0, if (bytes.size == 16) ATYP_IPV6.toByte() else ATYP_IPV4.toByte()))
        output.write(bytes)
        output.writeShort(port)
        output.flush()
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        runCatching { server?.close() }
        server = null
        clients.toList().forEach { runCatching { it.close() } }
        clients.clear()
        acceptThread?.interrupt()
        acceptThread = null
        workers.shutdownNow()
    }

    companion object {
        private const val LOOPBACK = "127.0.0.1"
        private const val CONNECT_TIMEOUT_MS = 10_000
        private const val UDP_TIMEOUT_MS = 1_500
        private const val COPY_JOIN_MS = 1_000L
        private const val MAX_UDP_PACKET = 65_507
        private const val MAX_DNS_MESSAGE = 65_535
        private const val CMD_CONNECT = 1
        private const val CMD_UDP_ASSOCIATE = 3
        private const val REP_SUCCEEDED = 0
        private const val REP_GENERAL_FAILURE = 1
        private const val REP_COMMAND_UNSUPPORTED = 7
        private const val ATYP_IPV4 = 1
        private const val ATYP_DOMAIN = 3
        private const val ATYP_IPV6 = 4

        internal fun credentialsMatch(expectedUser: String, expectedPassword: String, user: String, pass: String): Boolean {
            val userOk = MessageDigest.isEqual(
                expectedUser.toByteArray(Charsets.UTF_8),
                user.toByteArray(Charsets.UTF_8)
            )
            val passOk = MessageDigest.isEqual(
                expectedPassword.toByteArray(Charsets.UTF_8),
                pass.toByteArray(Charsets.UTF_8)
            )
            return userOk && passOk
        }

        internal fun parseUdpFrame(data: ByteArray, offset: Int, length: Int): Pair<InetSocketAddress, ByteArray>? {
            if (offset < 0 || length < 10 || offset + length > data.size) return null
            if (data[offset] != 0.toByte() || data[offset + 1] != 0.toByte() || data[offset + 2] != 0.toByte()) return null
            var cursor = offset + 4
            val address = try {
                when (data[offset + 3].toInt() and 0xff) {
                    ATYP_IPV4 -> {
                        if (cursor + 4 > offset + length) return null
                        val bytes = data.copyOfRange(cursor, cursor + 4); cursor += 4
                        InetAddress.getByAddress(bytes)
                    }
                    ATYP_DOMAIN -> return null // Avoid recursive DNS through the VPN.
                    ATYP_IPV6 -> {
                        if (cursor + 16 > offset + length) return null
                        val bytes = data.copyOfRange(cursor, cursor + 16); cursor += 16
                        InetAddress.getByAddress(bytes)
                    }
                    else -> return null
                }
            } catch (_: Exception) { return null }
            if (cursor + 2 > offset + length) return null
            val port = ((data[cursor].toInt() and 0xff) shl 8) or (data[cursor + 1].toInt() and 0xff)
            cursor += 2
            if (port == 0 || cursor >= offset + length) return null
            return InetSocketAddress(address, port) to data.copyOfRange(cursor, offset + length)
        }

        private fun encodeUdpFrame(address: InetAddress, port: Int, payload: ByteArray): ByteArray {
            val raw = address.address
            val type = if (raw.size == 16) ATYP_IPV6 else ATYP_IPV4
            val frame = ByteArray(4 + raw.size + 2 + payload.size)
            frame[3] = type.toByte()
            System.arraycopy(raw, 0, frame, 4, raw.size)
            val p = 4 + raw.size
            frame[p] = (port ushr 8).toByte()
            frame[p + 1] = port.toByte()
            System.arraycopy(payload, 0, frame, p + 2, payload.size)
            return frame
        }
    }
}


/**
 * Observes length-prefixed DNS-over-TCP responses without changing the forwarded
 * byte stream. Handles arbitrary TCP segmentation and caps retained data.
 */
internal class DnsTcpResponseObserver(
    private val onResponse: (ByteArray) -> Unit
) {
    private var pending = ByteArray(0)

    @Synchronized
    fun accept(chunk: ByteArray, length: Int) {
        if (length <= 0 || length > chunk.size) return
        if (pending.size + length > MAX_BUFFER) {
            pending = ByteArray(0)
            return
        }
        val merged = ByteArray(pending.size + length)
        System.arraycopy(pending, 0, merged, 0, pending.size)
        System.arraycopy(chunk, 0, merged, pending.size, length)
        var cursor = 0
        while (cursor + 2 <= merged.size) {
            val messageLength = ((merged[cursor].toInt() and 0xff) shl 8) or
                (merged[cursor + 1].toInt() and 0xff)
            if (messageLength !in 12..MAX_DNS_MESSAGE) {
                pending = ByteArray(0)
                return
            }
            val end = cursor + 2 + messageLength
            if (end > merged.size) break
            val message = merged.copyOfRange(cursor + 2, end)
            runCatching { onResponse(message) }
            cursor = end
        }
        pending = merged.copyOfRange(cursor, merged.size)
    }

    companion object {
        private const val MAX_DNS_MESSAGE = 65_535
        private const val MAX_BUFFER = (MAX_DNS_MESSAGE + 2) * 2
    }
}
