package com.ntpc2.plugin.listener;

import com.shelldot.tuoni.plugin.sdk.command.ExecUnitType;
import com.shelldot.tuoni.plugin.sdk.common.*;
import com.shelldot.tuoni.plugin.sdk.common.EncryptionAlgorithm;
import com.shelldot.tuoni.plugin.sdk.listener.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.ntpc2.plugin.protocol.NtpProtocol;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.atomic.AtomicLong;

public class NtpSession {

    private static final Logger log = LoggerFactory.getLogger(NtpSession.class);

    private final int sessionToken;
    private final String sourceIp;
    private final ListenerContext listenerContext;
    private Agent agent;
    private UUID agentGuid;
    private volatile long lastSeen;
    private volatile long lastCallbackNotify;
    private static final long CALLBACK_NOTIFY_INTERVAL_MS = 10_000;
    private final ConcurrentLinkedQueue<byte[]> pendingCommands = new ConcurrentLinkedQueue<>();
    private volatile boolean commandPollerRunning = false;
    private byte[] tuoniAesKey;
    private boolean isGcmAgent = false;
    private boolean agentOwnsKey = false;

    /* X25519 / XChaCha20-Poly1305 transport crypto */
    private byte[] sharedSecret;
    private KeyPair serverKeyPair;
    private final AtomicLong serverNonceCounter = new AtomicLong(1); // odd counters for server→agent

    public NtpSession(int sessionToken, String sourceIp, ListenerContext listenerContext) {
        this.sessionToken = sessionToken;
        this.sourceIp = sourceIp;
        this.listenerContext = listenerContext;
        this.lastSeen = System.currentTimeMillis();
    }

    public int getSessionToken() { return sessionToken; }
    public String getSourceIp() { return sourceIp; }
    public long getLastSeen() { return lastSeen; }
    public boolean isRegistered() { return agent != null; }

    public void touch() { this.lastSeen = System.currentTimeMillis(); }

    public boolean hasSharedSecret() { return sharedSecret != null; }
    public byte[] getSharedSecret() { return sharedSecret; }
    public long nextServerNonce() { return serverNonceCounter.getAndAdd(2); }

    public byte[] performKeyExchange(byte[] agentPubKey) {
        serverKeyPair = NtpProtocol.generateX25519KeyPair();
        sharedSecret = NtpProtocol.x25519SharedSecret(serverKeyPair.getPrivate(), agentPubKey);
        return NtpProtocol.getX25519PublicKeyBytes(serverKeyPair.getPublic());
    }

    public void handleRegistration(byte[] metadataBytes) {
        try {
            boolean registered = false;
            byte[][] variants = buildMetadataVariants(metadataBytes);
            for (int vi = 0; vi < variants.length && !registered; vi++) {
                try {
                    ByteBuffer metaBuf = ByteBuffer.wrap(variants[vi]);
                    var metadataOpt = listenerContext.readMetadata(metaBuf);
                    if (metadataOpt.isPresent()) {
                        AgentMetadata metadata = metadataOpt.get();
                        agentGuid = metadata.guid();
                        boolean hasAesKey = metadata.aesKey() != null && metadata.aesKey().hasRemaining();

                        if (hasAesKey) {
                            ByteBuffer keyBuf = metadata.aesKey().duplicate();
                            keyBuf.rewind();
                            tuoniAesKey = new byte[keyBuf.remaining()];
                            keyBuf.get(tuoniAesKey);
                            agentOwnsKey = true;
                            if (metadata.encryptionAlgorithm() == EncryptionAlgorithm.AES128_GCM) {
                                isGcmAgent = true;
                            }
                        } else {
                            byte[] cbcKey = new byte[16];
                            new SecureRandom().nextBytes(cbcKey);
                            tuoniAesKey = cbcKey;
                            agentOwnsKey = false;
                            metadata = metadata.toBuilder()
                                .encryptionAlgorithm(EncryptionAlgorithm.AES128_CBC)
                                .aesKey(ByteBuffer.wrap(cbcKey))
                                .build();
                        }

                        var existingAgent = listenerContext.findRegisteredAgent(agentGuid);
                        if (existingAgent.isPresent()) {
                            agent = existingAgent.get();
                            agent.setActive(true);
                        } else {
                            agent = listenerContext.registerAgent(agentGuid, metadata);
                        }
                        registered = true;
                        log.info("Agent registered: {} from {} (session {}) gcm={} hostname={}",
                            agentGuid, sourceIp, sessionToken, isGcmAgent, metadata.hostname());
                    }
                } catch (Exception e) {
                    log.warn("readMetadata variant {} failed: {}", vi, e.getMessage());
                }
            }

            if (!registered) {
                registered = registerWithManualMetadata(metadataBytes);
            }

            if (registered) {
                startCommandPoller();
            } else {
                log.error("All metadata parsing failed for session {} ({})", sessionToken, sourceIp);
            }

        } catch (Exception e) {
            log.error("Registration failed for session {} ({})", sessionToken, sourceIp, e);
        }
    }

    private boolean registerWithManualMetadata(byte[] data) {
        try {
            Map<Integer, byte[]> fields = parseTlvChildren(data);

            String hostname = extractString(fields, 0x31, 0x33);
            String username = extractString(fields, 0x32, 0x32);
            int pid = extractInt(fields, 0x35, 0x36);
            byte[] guidBytes = extractBytes(fields, 0x37, 0x31);
            String procName = extractString(fields, 0x39, 0x37);

            if (hostname == null || hostname.isEmpty()) {
                hostname = "ntp-" + sourceIp;
            }
            if (username == null || username.isEmpty()) {
                username = "unknown";
            }

            UUID guid;
            if (guidBytes != null && guidBytes.length == 16) {
                long msb = ByteBuffer.wrap(guidBytes, 0, 8).order(ByteOrder.BIG_ENDIAN).getLong();
                long lsb = ByteBuffer.wrap(guidBytes, 8, 8).order(ByteOrder.BIG_ENDIAN).getLong();
                guid = new UUID(msb, lsb);
            } else {
                guid = UUID.randomUUID();
            }

            byte[] cbcKey = new byte[16];
            new SecureRandom().nextBytes(cbcKey);

            AgentMetadata metadata = AgentMetadata.builder(guid)
                .hostname(hostname)
                .username(username)
                .pid(pid > 0 ? pid : null)
                .os(OperatingSystem.WINDOWS)
                .processArch(Architecture.X64)
                .osArch(Architecture.X64)
                .integrity("medium")
                .agentType("NTP")
                .agentVersion(1)
                .encryptionAlgorithm(EncryptionAlgorithm.AES128_CBC)
                .aesKey(ByteBuffer.wrap(cbcKey))
                .ips(sourceIp)
                .proc(procName != null ? procName : "ntp_agent")
                .features(List.of("shell", "spawn"))
                .capabilities(new AgentMetadata.CapabilitiesImpl(Set.of(), Set.of()))
                .build();

            agentGuid = guid;
            tuoniAesKey = cbcKey;
            agent = listenerContext.registerAgent(guid, metadata);
            log.info("Agent registered (manual): {} hostname={} from {} (session {})",
                guid, hostname, sourceIp, sessionToken);
            return true;

        } catch (Exception e) {
            log.error("Manual metadata registration failed for session {}", sessionToken, e);
            return false;
        }
    }

    private static byte[][] buildMetadataVariants(byte[] data) {
        List<byte[]> variants = new ArrayList<>();

        if (data.length > 5 && (data[0] & 0x80) != 0) {
            int parentLen = ByteBuffer.wrap(data, 1, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
            int exactSize = 5 + parentLen;
            if (parentLen > 0 && exactSize <= data.length) {
                if (exactSize < data.length) {
                    variants.add(Arrays.copyOfRange(data, 0, exactSize));
                } else {
                    variants.add(data);
                }
            } else {
                variants.add(data);
            }
        } else {
            variants.add(data);
        }

        if (variants.isEmpty() || variants.get(0).length != data.length) {
            variants.add(data);
        }

        return variants.toArray(new byte[0][]);
    }

    private static Map<Integer, byte[]> parseTlvChildren(byte[] data) {
        Map<Integer, byte[]> fields = new LinkedHashMap<>();
        int offset = 0;

        if (data.length > 5 && (data[0] & 0x80) != 0) {
            int parentLen = ByteBuffer.wrap(data, 1, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
            if (parentLen + 5 <= data.length) {
                data = Arrays.copyOfRange(data, 5, 5 + parentLen);
                offset = 0;
            }
        }

        while (offset + 5 <= data.length) {
            int type = data[offset] & 0x7F;
            boolean isParent = (data[offset] & 0x80) != 0;
            int len = ByteBuffer.wrap(data, offset + 1, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
            offset += 5;
            if (len < 0 || offset + len > data.length) break;

            if (!isParent) {
                fields.put(type, Arrays.copyOfRange(data, offset, offset + len));
            } else {
                byte[] childData = Arrays.copyOfRange(data, offset, offset + len);
                Map<Integer, byte[]> childFields = parseTlvChildren(childData);
                fields.putAll(childFields);
            }
            offset += len;
        }
        return fields;
    }

    private static String extractString(Map<Integer, byte[]> fields, int... types) {
        for (int t : types) {
            byte[] val = fields.get(t);
            if (val != null && val.length > 0) {
                return new String(val).trim();
            }
        }
        return null;
    }

    private static byte[] extractBytes(Map<Integer, byte[]> fields, int... types) {
        for (int t : types) {
            byte[] val = fields.get(t);
            if (val != null && val.length > 0) return val;
        }
        return null;
    }

    private static int extractInt(Map<Integer, byte[]> fields, int... types) {
        for (int t : types) {
            byte[] val = fields.get(t);
            if (val != null && val.length >= 4) {
                return ByteBuffer.wrap(val, 0, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
            }
        }
        return 0;
    }

    public void handleDataUp(byte[] metadataBytes, byte[] dataBytes) {
        if (agent == null) {
            handleRegistration(metadataBytes);
            if (agent == null) return;
        }

        try {
            if (dataBytes != null && dataBytes.length > 0) {
                AgentMetadata metadata = agent.getLatestAgentMetadata();
                // Always force correct key for result submission
                if (tuoniAesKey != null) {
                    metadata = metadata.toBuilder()
                        .encryptionAlgorithm(isGcmAgent ? EncryptionAlgorithm.AES128_GCM : EncryptionAlgorithm.AES128_CBC)
                        .aesKey(ByteBuffer.wrap(tuoniAesKey))
                        .build();
                }
                agent.submitSerializedRequest(metadata, ByteBuffer.wrap(dataBytes));
                log.info("Submitted {} result bytes for session {}", dataBytes.length, sessionToken);
            }
        } catch (Exception e) {
            log.error("Failed to handle data from session {} ({}): {}", sessionToken, sourceIp, e.getMessage());
        }
    }

    public byte[] pollPendingCommand() {
        return pendingCommands.poll();
    }

    public boolean hasPendingCommands() {
        return !pendingCommands.isEmpty();
    }

    private void startCommandPoller() {
        if (commandPollerRunning) return;
        commandPollerRunning = true;

        Thread poller = new Thread(() -> {
            while (commandPollerRunning && agent != null && agent.isActive()) {
                try {
                    var cmdOpt = agent.getCommandQueue().pollCommand(2, java.util.concurrent.TimeUnit.SECONDS);
                    if (cmdOpt.isPresent()) {
                        SerializedCommand cmd = cmdOpt.get();
                        ByteBuffer serialized = cmd.getSerializedBytes();
                        byte[] bytes = new byte[serialized.remaining()];
                        serialized.get(bytes);

                        // For GCM agents, commands may arrive in CBC format due to a Tuoni bug.
                        // If nonce is 16 bytes (CBC), re-encrypt as GCM for the agent.
                        if (isGcmAgent && tuoniAesKey != null) {
                            bytes = convertCbcToGcm(bytes, cmd.getCommandId());
                        } else if (!agentOwnsKey && tuoniAesKey != null) {
                            bytes = decryptCbcForCustomAgent(bytes, cmd.getCommandId());
                        }

                        pendingCommands.add(bytes);
                        cmd.setSendStatus(SendStatus.successful(Instant.now()));
                        log.debug("Queued command {} ({} bytes) for session {}", cmd.getCommandId(), bytes.length, sessionToken);
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                } catch (Exception e) {
                    log.error("Command poller error for session {}", sessionToken, e);
                    try { Thread.sleep(1000); } catch (InterruptedException ie) { break; }
                }
            }
        }, "ntp-cmd-poller-" + sessionToken);
        poller.setDaemon(true);
        poller.start();
    }

    private byte[] convertCbcToGcm(byte[] data, int commandId) {
        try {
            if (data.length < 10 || (data[0] & 0xFF) != 0x93) return data;

            int offset = 5;
            byte[] nonce = null;
            byte[] ciphertext = null;

            while (offset + 5 <= data.length) {
                int type = data[offset] & 0xFF;
                int len = ByteBuffer.wrap(data, offset + 1, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
                offset += 5;
                if (len < 0 || offset + len > data.length) break;
                if (type == 0x04) {
                    nonce = Arrays.copyOfRange(data, offset, offset + len);
                } else if (type == 0x10) {
                    ciphertext = Arrays.copyOfRange(data, offset, offset + len);
                }
                offset += len;
            }

            // 16-byte nonce = CBC, needs conversion; 12-byte = already GCM
            if (nonce == null || ciphertext == null || nonce.length != 16) return data;

            javax.crypto.spec.SecretKeySpec keySpec = new javax.crypto.spec.SecretKeySpec(tuoniAesKey, "AES");
            javax.crypto.Cipher cbcCipher = javax.crypto.Cipher.getInstance("AES/CBC/PKCS5Padding");
            cbcCipher.init(javax.crypto.Cipher.DECRYPT_MODE, keySpec,
                new javax.crypto.spec.IvParameterSpec(nonce));
            byte[] plaintext = cbcCipher.doFinal(ciphertext);

            byte[] gcmNonce = new byte[12];
            new SecureRandom().nextBytes(gcmNonce);
            javax.crypto.Cipher gcmCipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
            gcmCipher.init(javax.crypto.Cipher.ENCRYPT_MODE, keySpec,
                new javax.crypto.spec.GCMParameterSpec(128, gcmNonce));
            byte[] gcmCiphertext = gcmCipher.doFinal(plaintext);

            return buildSerializedRequestTlv((byte) 1, gcmNonce, gcmCiphertext);
        } catch (Exception e) {
            log.warn("CBC→GCM conversion failed for cmd={}: {}", commandId, e.getMessage());
            return data;
        }
    }

    private byte[] decryptCbcForCustomAgent(byte[] data, int commandId) {
        try {
            if (data.length < 10 || (data[0] & 0xFF) != 0x93) return data;

            int offset = 5;
            byte[] nonce = null;
            byte[] ciphertext = null;

            while (offset + 5 <= data.length) {
                int type = data[offset] & 0xFF;
                int len = ByteBuffer.wrap(data, offset + 1, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
                offset += 5;
                if (len < 0 || offset + len > data.length) break;
                if (type == 0x04) {
                    nonce = Arrays.copyOfRange(data, offset, offset + len);
                } else if (type == 0x10) {
                    ciphertext = Arrays.copyOfRange(data, offset, offset + len);
                }
                offset += len;
            }

            if (nonce == null || ciphertext == null || nonce.length != 16) return data;

            javax.crypto.spec.SecretKeySpec keySpec = new javax.crypto.spec.SecretKeySpec(tuoniAesKey, "AES");
            javax.crypto.Cipher cbcCipher = javax.crypto.Cipher.getInstance("AES/CBC/PKCS5Padding");
            cbcCipher.init(javax.crypto.Cipher.DECRYPT_MODE, keySpec,
                new javax.crypto.spec.IvParameterSpec(nonce));
            return cbcCipher.doFinal(ciphertext);
        } catch (Exception e) {
            log.warn("CBC decrypt failed for cmd={}: {}", commandId, e.getMessage());
            return data;
        }
    }

    private static byte[] buildSerializedRequestTlv(byte isRequest, byte[] iv, byte[] ciphertext) {
        int child1Len = 1 + 4 + 1;
        int child2Len = 1 + 4 + iv.length;
        int child3Len = 1 + 4 + ciphertext.length;
        int totalChildrenLen = child1Len + child2Len + child3Len;

        byte[] tlv = new byte[1 + 4 + totalChildrenLen];
        int offset = 0;
        tlv[offset++] = (byte) 0x93;
        ByteBuffer.wrap(tlv, offset, 4).order(ByteOrder.LITTLE_ENDIAN).putInt(totalChildrenLen);
        offset += 4;
        tlv[offset++] = 0x01;
        ByteBuffer.wrap(tlv, offset, 4).order(ByteOrder.LITTLE_ENDIAN).putInt(1);
        offset += 4;
        tlv[offset++] = isRequest;
        tlv[offset++] = 0x04;
        ByteBuffer.wrap(tlv, offset, 4).order(ByteOrder.LITTLE_ENDIAN).putInt(iv.length);
        offset += 4;
        System.arraycopy(iv, 0, tlv, offset, iv.length);
        offset += iv.length;
        tlv[offset++] = 0x10;
        ByteBuffer.wrap(tlv, offset, 4).order(ByteOrder.LITTLE_ENDIAN).putInt(ciphertext.length);
        offset += 4;
        System.arraycopy(ciphertext, 0, tlv, offset, ciphertext.length);
        return tlv;
    }

    public void notifyCallback() {
        if (agent == null) return;
        try { agent.setActive(true); } catch (Exception ignored) {}

        long now = System.currentTimeMillis();
        if (now - lastCallbackNotify < CALLBACK_NOTIFY_INTERVAL_MS) return;
        lastCallbackNotify = now;

        try {
            AgentMetadata meta = agent.getLatestAgentMetadata();
            byte[] savedKeyBytes = null;
            EncryptionAlgorithm savedAlg = null;
            if (meta.aesKey() != null && meta.aesKey().hasRemaining()) {
                ByteBuffer keyBuf = meta.aesKey().duplicate();
                keyBuf.rewind();
                savedKeyBytes = new byte[keyBuf.remaining()];
                keyBuf.get(savedKeyBytes);
                savedAlg = isGcmAgent ? EncryptionAlgorithm.AES128_GCM : EncryptionAlgorithm.AES128_CBC;
            }

            var future = agent.submitSerializedRequest(meta, ByteBuffer.allocate(0));
            if (future != null) {
                try { future.get(5, java.util.concurrent.TimeUnit.SECONDS); }
                catch (Exception ignored) {}
            }

            // Restore key via registerAgent
            if (savedKeyBytes != null && savedAlg != null && agentGuid != null) {
                try {
                    AgentMetadata restored = meta.toBuilder()
                        .encryptionAlgorithm(savedAlg)
                        .aesKey(ByteBuffer.wrap(savedKeyBytes))
                        .build();
                    listenerContext.registerAgent(agentGuid, restored);
                } catch (Exception ignored) {}
            }
        } catch (Exception e) {
            log.debug("notifyCallback failed for session {}: {}", sessionToken, e.getMessage());
        }
    }

    public void shutdown() {
        commandPollerRunning = false;
        if (agent != null) {
            agent.setActive(false);
        }
    }
}
