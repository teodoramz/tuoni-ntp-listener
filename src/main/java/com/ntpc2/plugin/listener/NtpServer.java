package com.ntpc2.plugin.listener;

import com.ntpc2.plugin.protocol.NtpProtocol;
import com.ntpc2.plugin.protocol.NtpProtocol.NtpMessage;
import com.ntpc2.plugin.protocol.NtpPacket;
import com.shelldot.tuoni.plugin.sdk.listener.ListenerContext;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;

public class NtpServer {

    private static final Logger log = LoggerFactory.getLogger(NtpServer.class);
    private static final int MAX_PACKET_SIZE = 65000;
    private static final int CHUNK_HEADER_SIZE = 7;
    private static final int MAX_CMD_PAYLOAD = 1100;

    private final int port;
    private final byte[] psk;
    private final ListenerContext listenerContext;
    private final Map<String, NtpSession> sessions = new ConcurrentHashMap<>();
    private final Map<String, ChunkAssembly> pendingChunks = new ConcurrentHashMap<>();
    private final Map<Integer, Queue<byte[]>> pendingServerChunks = new ConcurrentHashMap<>();
    private short serverChunkIdCounter = 0;

    private volatile DatagramSocket socket;
    private volatile Thread receiverThread;
    private volatile boolean running = false;

    public NtpServer(int port, byte[] psk, ListenerContext listenerContext) {
        this.port = port;
        this.psk = psk;
        this.listenerContext = listenerContext;
    }

    public void start() throws Exception {
        socket = new DatagramSocket(port);
        socket.setReceiveBufferSize(65535);
        socket.setSendBufferSize(65535);
        try {
            socket.setOption(jdk.net.ExtendedSocketOptions.IP_DONTFRAGMENT, false);
            log.info("Disabled IP_DONTFRAGMENT on UDP socket - large packets will be IP-fragmented");
        } catch (Exception e) {
            log.warn("Could not disable IP_DONTFRAGMENT: {}", e.getMessage());
        }
        running = true;

        receiverThread = new Thread(this::receiveLoop, "ntp-listener-" + port);
        receiverThread.setDaemon(true);
        receiverThread.start();

        log.info("NTP server started on UDP port {}", port);
    }

    public void stop() {
        running = false;
        sessions.values().forEach(NtpSession::shutdown);
        sessions.clear();
        pendingChunks.clear();
        if (socket != null && !socket.isClosed()) {
            socket.close();
        }
        if (receiverThread != null) {
            receiverThread.interrupt();
        }
        log.info("NTP server stopped");
    }

    private void receiveLoop() {
        byte[] buf = new byte[MAX_PACKET_SIZE];

        while (running) {
            try {
                DatagramPacket packet = new DatagramPacket(buf, buf.length);
                socket.receive(packet);
                handlePacket(packet);
            } catch (java.net.SocketException e) {
                if (running) log.error("Socket error", e);
            } catch (Exception e) {
                if (running) log.error("Error receiving packet", e);
            }
        }
    }

    private void handlePacket(DatagramPacket packet) {
        try {
            NtpPacket ntp = NtpPacket.parseClientRequest(packet.getData(), packet.getLength());
            if (ntp == null) return;

            if (ntp.mode != 3) {
                sendPlainNtpResponse(packet, ntp);
                return;
            }

            byte[] extPayload = ntp.extractExtensionPayload();
            if (extPayload == null) {
                sendPlainNtpResponse(packet, ntp);
                return;
            }

            if (extPayload.length < NtpProtocol.SESSION_TOKEN_LEN + 1) {
                sendPlainNtpResponse(packet, ntp);
                return;
            }

            /* Extract session token to look up session */
            int token = ByteBuffer.wrap(extPayload, 0, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
            String srcIp = packet.getAddress().getHostAddress();
            String sessionKey = srcIp + ":" + token;

            NtpSession session = sessions.computeIfAbsent(sessionKey,
                k -> new NtpSession(token, srcIp, listenerContext));
            session.touch();

            /* Decode: AEAD if session has shared secret, XOR otherwise */
            NtpMessage rawMsg;
            boolean useAead = session.hasSharedSecret();
            if (useAead) {
                rawMsg = NtpProtocol.decodeAead(extPayload, session.getSharedSecret());
                if (rawMsg == null) {
                    log.warn("AEAD decode failed for session {} (extPayload len={}, secret present={}), dropping",
                        token, extPayload.length, session.hasSharedSecret());
                    sendPlainNtpResponse(packet, ntp);
                    return;
                }
            } else {
                rawMsg = NtpProtocol.decodeXor(extPayload, psk);
            }

            if (rawMsg == null) {
                sendPlainNtpResponse(packet, ntp);
                return;
            }

            log.debug("NTP msg from {} token={} type={} payloadLen={} aead={}",
                srcIp, token, rawMsg.msgType(), rawMsg.payload().length, useAead);

            NtpMessage msg = rawMsg;

            // Handle chunked messages — reassemble before processing
            if (msg.msgType() == NtpProtocol.MSG_CHUNK_START ||
                msg.msgType() == NtpProtocol.MSG_CHUNK ||
                msg.msgType() == NtpProtocol.MSG_CHUNK_END) {

                NtpMessage assembled = handleChunk(sessionKey, msg);
                if (assembled != null) {
                    msg = assembled;
                } else {
                    byte[] ack = encodeResponse(session, token, NtpProtocol.MSG_ACK, new byte[0]);
                    sendExtensionResponse(packet, ntp, ack);
                    return;
                }
            }

            byte[] responseData = null;

            switch (msg.msgType()) {
                case NtpProtocol.MSG_REGISTER -> {
                    byte[] regPayload = msg.payload();
                    byte[] serverPubKey = null;

                    /* Extract agent X25519 public key (first 32 bytes) and perform key exchange */
                    if (regPayload.length >= 32 + 5) {
                        byte[] agentPubKey = Arrays.copyOfRange(regPayload, 0, 32);
                        byte[] metadataBytes = Arrays.copyOfRange(regPayload, 32, regPayload.length);
                        session.handleRegistration(trimTlv(metadataBytes));
                        serverPubKey = session.performKeyExchange(agentPubKey);
                        log.info("X25519 key exchange completed for session {}", token);
                    } else {
                        session.handleRegistration(trimTlv(regPayload));
                    }

                    /* Send ACK with server public key (XOR encrypted — registration phase) */
                    byte[] ackPayload = serverPubKey != null ? serverPubKey : new byte[0];
                    responseData = NtpProtocol.encodeXor(token, NtpProtocol.MSG_ACK, ackPayload, psk);
                }
                case NtpProtocol.MSG_DATA_UP -> {
                    ByteBuffer payload = ByteBuffer.wrap(msg.payload()).order(ByteOrder.LITTLE_ENDIAN);
                    if (payload.remaining() >= 4) {
                        int metaLen = payload.getInt();
                        if (metaLen > 0 && metaLen <= payload.remaining()) {
                            byte[] metaBytes = new byte[metaLen];
                            payload.get(metaBytes);
                            byte[] dataBytes = new byte[payload.remaining()];
                            payload.get(dataBytes);
                            dataBytes = trimTlv(dataBytes);

                            if (!session.isRegistered()) {
                                session.handleRegistration(trimTlv(metaBytes));
                            }
                            if (dataBytes.length > 0) {
                                session.handleDataUp(metaBytes, dataBytes);
                            }
                        }
                    }

                    responseData = getNextResponse(session, token);
                }
                case NtpProtocol.MSG_HEARTBEAT -> {
                    session.notifyCallback();
                    responseData = getNextResponse(session, token);
                }
                default -> {
                    responseData = encodeResponse(session, token, NtpProtocol.MSG_ACK, new byte[0]);
                }
            }

            sendExtensionResponse(packet, ntp, responseData);

        } catch (Exception e) {
            log.error("Failed to handle NTP packet", e);
        }
    }

    private byte[] encodeResponse(NtpSession session, int token, byte msgType, byte[] payload) {
        if (session.hasSharedSecret()) {
            return NtpProtocol.encodeAead(token, msgType, payload,
                session.getSharedSecret(), session.nextServerNonce());
        } else {
            return NtpProtocol.encodeXor(token, msgType, payload, psk);
        }
    }

    private byte[] getNextResponse(NtpSession session, int token) {
        Queue<byte[]> pending = pendingServerChunks.get(token);
        if (pending != null && !pending.isEmpty()) {
            byte[] next = pending.poll();
            if (pending.isEmpty()) pendingServerChunks.remove(token);
            return next;
        }

        byte[] cmdData = session.pollPendingCommand();
        if (cmdData == null) {
            return encodeResponse(session, token, NtpProtocol.MSG_ACK, new byte[0]);
        }

        if (cmdData.length <= MAX_CMD_PAYLOAD) {
            log.info("Sending {} bytes DATA_DOWN to session {} on heartbeat", cmdData.length, token);
            return encodeResponse(session, token, NtpProtocol.MSG_DATA_DOWN, cmdData);
        }

        int maxChunkData = MAX_CMD_PAYLOAD - CHUNK_HEADER_SIZE;
        int chunkId = serverChunkIdCounter++;
        int totalChunks = (cmdData.length + maxChunkData - 1) / maxChunkData;
        log.info("Chunking {} bytes into {} chunks for session {}", cmdData.length, totalChunks, token);

        Queue<byte[]> chunks = new ConcurrentLinkedQueue<>();
        for (int seq = 0; seq < totalChunks; seq++) {
            int offset = seq * maxChunkData;
            int len = Math.min(maxChunkData, cmdData.length - offset);
            byte[] chunkPayload = new byte[CHUNK_HEADER_SIZE + len];
            chunkPayload[0] = (byte) ((chunkId >> 8) & 0xFF);
            chunkPayload[1] = (byte) (chunkId & 0xFF);
            chunkPayload[2] = (byte) ((seq >> 8) & 0xFF);
            chunkPayload[3] = (byte) (seq & 0xFF);
            chunkPayload[4] = NtpProtocol.MSG_DATA_DOWN;
            chunkPayload[5] = (byte) ((len >> 8) & 0xFF);
            chunkPayload[6] = (byte) (len & 0xFF);
            System.arraycopy(cmdData, offset, chunkPayload, CHUNK_HEADER_SIZE, len);

            byte chunkType;
            if (seq == 0) chunkType = NtpProtocol.MSG_CHUNK_START;
            else if (seq == totalChunks - 1) chunkType = NtpProtocol.MSG_CHUNK_END;
            else chunkType = NtpProtocol.MSG_CHUNK;
            chunks.add(encodeResponse(session, token, chunkType, chunkPayload));
        }

        byte[] first = chunks.poll();
        if (!chunks.isEmpty()) {
            pendingServerChunks.put(token, chunks);
        }
        return first;
    }

    /*
     * Chunk protocol:
     *   Chunk payload = [2-byte chunk_id][2-byte seq_no][1-byte original_msg_type][2-byte data_len][data...]
     *   MSG_CHUNK_START: first chunk (seq=0), creates assembly
     *   MSG_CHUNK: middle chunks (seq=1..N-1)
     *   MSG_CHUNK_END: last chunk, triggers reassembly
     *   data_len is the exact data length (NTP extension padding may add extra bytes)
     */
    private NtpMessage handleChunk(String sessionKey, NtpMessage msg) {
        byte[] p = msg.payload();
        if (p.length < 7) return null;

        int chunkId = ((p[0] & 0xFF) << 8) | (p[1] & 0xFF);
        int seqNo = ((p[2] & 0xFF) << 8) | (p[3] & 0xFF);
        byte origType = p[4];
        int dataLen = ((p[5] & 0xFF) << 8) | (p[6] & 0xFF);
        int end = Math.min(7 + dataLen, p.length);
        byte[] chunkData = Arrays.copyOfRange(p, 7, end);

        String assemblyKey = sessionKey + ":" + chunkId;

        if (msg.msgType() == NtpProtocol.MSG_CHUNK_START) {
            ChunkAssembly assembly = new ChunkAssembly(origType, msg.sessionToken());
            assembly.addChunk(seqNo, chunkData);
            pendingChunks.put(assemblyKey, assembly);
            log.debug("Chunk START: session={} chunkId={} seq={} origType={} dataLen={}", sessionKey, chunkId, seqNo, origType, chunkData.length);
            return null;
        }

        ChunkAssembly assembly = pendingChunks.get(assemblyKey);
        if (assembly == null) {
            log.debug("Chunk for unknown assembly: chunkId={}", chunkId);
            return null;
        }

        assembly.addChunk(seqNo, chunkData);

        if (msg.msgType() == NtpProtocol.MSG_CHUNK_END) {
            pendingChunks.remove(assemblyKey);
            byte[] fullPayload = assembly.assemble();
            log.debug("Chunk END: session={} chunkId={} totalChunks={} totalBytes={}",
                sessionKey, chunkId, assembly.chunks.size(), fullPayload.length);
            return new NtpMessage(assembly.sessionToken, assembly.originalMsgType, fullPayload);
        }

        log.debug("Chunk MID: session={} chunkId={} seq={} dataLen={}", sessionKey, chunkId, seqNo, chunkData.length);
        return null;
    }

    private static class ChunkAssembly {
        final byte originalMsgType;
        final int sessionToken;
        final TreeMap<Integer, byte[]> chunks = new TreeMap<>();
        final long created = System.currentTimeMillis();

        ChunkAssembly(byte originalMsgType, int sessionToken) {
            this.originalMsgType = originalMsgType;
            this.sessionToken = sessionToken;
        }

        void addChunk(int seqNo, byte[] data) {
            chunks.put(seqNo, data);
        }

        byte[] assemble() {
            int total = 0;
            for (byte[] c : chunks.values()) total += c.length;
            byte[] result = new byte[total];
            int off = 0;
            for (byte[] c : chunks.values()) {
                System.arraycopy(c, 0, result, off, c.length);
                off += c.length;
            }
            return result;
        }
    }

    private void sendExtensionResponse(DatagramPacket packet, NtpPacket ntp, byte[] responseData) {
        try {
            NtpPacket respPacket = new NtpPacket();
            byte[] response = respPacket.buildServerResponse(ntp.transmitTimestamp, responseData);
            DatagramPacket reply = new DatagramPacket(
                response, response.length, packet.getAddress(), packet.getPort());
            socket.send(reply);
        } catch (java.net.SocketException e) {
            log.warn("Send failed ({}), falling back to plain NTP", e.getMessage());
            sendPlainNtpResponse(packet, ntp);
        } catch (Exception e) {
            log.error("Failed to send extension response", e);
            sendPlainNtpResponse(packet, ntp);
        }
    }

    private static byte[] trimTlv(byte[] data) {
        if (data == null || data.length <= 5) return data;
        int childLen = ByteBuffer.wrap(data, 1, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
        int exactSize = 5 + childLen;
        if (childLen > 0 && exactSize > 0 && exactSize < data.length) {
            return Arrays.copyOf(data, exactSize);
        }
        return data;
    }

    private void sendPlainNtpResponse(DatagramPacket packet, NtpPacket ntp) {
        try {
            NtpPacket respPacket = new NtpPacket();
            byte[] response = respPacket.buildServerResponse(ntp.transmitTimestamp, null);
            DatagramPacket reply = new DatagramPacket(
                response, response.length, packet.getAddress(), packet.getPort());
            socket.send(reply);
        } catch (Exception e) {
            log.debug("Failed to send plain NTP response", e);
        }
    }
}
