package com.ntpc2.plugin.protocol;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.*;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class NtpProtocol {

    public static final byte MSG_REGISTER = 0x00;
    public static final byte MSG_DATA_UP = 0x01;
    public static final byte MSG_DATA_DOWN = 0x02;
    public static final byte MSG_HEARTBEAT = 0x03;
    public static final byte MSG_ACK = 0x04;
    public static final byte MSG_CHUNK_START = 0x05;
    public static final byte MSG_CHUNK = 0x06;
    public static final byte MSG_CHUNK_END = 0x07;

    public static final int SESSION_TOKEN_LEN = 4;
    public static final int AEAD_NONCE_SIZE = 24;
    public static final int AEAD_TAG_SIZE = 16;
    public static final int X25519_KEY_SIZE = 32;

    public record NtpMessage(int sessionToken, byte msgType, byte[] payload) {}

    /* XOR-based decode (registration phase) */
    public static NtpMessage decodeXor(byte[] extensionPayload, byte[] psk) {
        if (extensionPayload == null || extensionPayload.length < SESSION_TOKEN_LEN + 1)
            return null;

        ByteBuffer buf = ByteBuffer.wrap(extensionPayload).order(ByteOrder.LITTLE_ENDIAN);
        int sessionToken = buf.getInt();
        byte msgType = buf.get();

        byte[] encrypted = new byte[buf.remaining()];
        buf.get(encrypted);

        byte[] decrypted = xorCrypt(encrypted, psk, sessionToken);
        return new NtpMessage(sessionToken, msgType, decrypted);
    }

    /* XOR-based encode (registration response) */
    public static byte[] encodeXor(int sessionToken, byte msgType, byte[] payload, byte[] psk) {
        byte[] encrypted = xorCrypt(payload, psk, sessionToken);

        ByteBuffer buf = ByteBuffer.allocate(SESSION_TOKEN_LEN + 1 + encrypted.length)
                                    .order(ByteOrder.LITTLE_ENDIAN);
        buf.putInt(sessionToken);
        buf.put(msgType);
        buf.put(encrypted);
        return buf.array();
    }

    /* AEAD decode (post-registration, XChaCha20-Poly1305) */
    public static NtpMessage decodeAead(byte[] extensionPayload, byte[] sharedSecret) {
        if (extensionPayload == null ||
            extensionPayload.length < SESSION_TOKEN_LEN + AEAD_NONCE_SIZE + 2 + 1 + AEAD_TAG_SIZE)
            return null;

        ByteBuffer buf = ByteBuffer.wrap(extensionPayload).order(ByteOrder.LITTLE_ENDIAN);
        int sessionToken = buf.getInt();

        byte[] nonce = new byte[AEAD_NONCE_SIZE];
        buf.get(nonce);

        int aeadLen = buf.getShort() & 0xFFFF;
        if (aeadLen < 1 + AEAD_TAG_SIZE || aeadLen > buf.remaining()) return null;

        int ctLen = aeadLen - AEAD_TAG_SIZE;
        byte[] ciphertext = new byte[ctLen];
        buf.get(ciphertext);
        byte[] tag = new byte[AEAD_TAG_SIZE];
        buf.get(tag);

        byte[] aad = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(sessionToken).array();

        byte[] plaintext = xchacha20Poly1305Decrypt(sharedSecret, nonce, aad, ciphertext, tag);
        if (plaintext == null) return null;

        byte msgType = plaintext[0];
        byte[] payload = Arrays.copyOfRange(plaintext, 1, plaintext.length);
        return new NtpMessage(sessionToken, msgType, payload);
    }

    /* AEAD encode (post-registration, XChaCha20-Poly1305) */
    public static byte[] encodeAead(int sessionToken, byte msgType, byte[] payload,
                                     byte[] sharedSecret, long nonceCounter) {
        byte[] aad = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(sessionToken).array();
        byte[] nonce = new byte[AEAD_NONCE_SIZE];
        ByteBuffer.wrap(nonce).order(ByteOrder.LITTLE_ENDIAN).putLong(nonceCounter);

        byte[] plaintext = new byte[1 + payload.length];
        plaintext[0] = msgType;
        System.arraycopy(payload, 0, plaintext, 1, payload.length);

        byte[] ciphertext = new byte[plaintext.length];
        byte[] tag = new byte[AEAD_TAG_SIZE];
        xchacha20Poly1305Encrypt(sharedSecret, nonce, aad, plaintext, ciphertext, tag);

        int aeadLen = ciphertext.length + AEAD_TAG_SIZE;
        ByteBuffer out = ByteBuffer.allocate(SESSION_TOKEN_LEN + AEAD_NONCE_SIZE + 2 + ciphertext.length + AEAD_TAG_SIZE)
                                    .order(ByteOrder.LITTLE_ENDIAN);
        out.putInt(sessionToken);
        out.put(nonce);
        out.putShort((short) aeadLen);
        out.put(ciphertext);
        out.put(tag);
        return out.array();
    }

    /* ═══ X25519 key exchange ═══ */

    public static KeyPair generateX25519KeyPair() {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("X25519");
            return kpg.generateKeyPair();
        } catch (Exception e) {
            throw new RuntimeException("X25519 key generation failed", e);
        }
    }

    public static byte[] getX25519PublicKeyBytes(PublicKey pubKey) {
        byte[] encoded = pubKey.getEncoded();
        return Arrays.copyOfRange(encoded, encoded.length - 32, encoded.length);
    }

    public static byte[] x25519SharedSecret(PrivateKey privKey, byte[] peerPubKeyBytes) {
        try {
            KeyFactory kf = KeyFactory.getInstance("X25519");
            byte[] encoded = new byte[44];
            encoded[0] = 0x30; encoded[1] = 0x2a;
            encoded[2] = 0x30; encoded[3] = 0x05;
            encoded[4] = 0x06; encoded[5] = 0x03;
            encoded[6] = 0x2b; encoded[7] = 0x65; encoded[8] = 0x6e;
            encoded[9] = 0x03; encoded[10] = 0x21; encoded[11] = 0x00;
            System.arraycopy(peerPubKeyBytes, 0, encoded, 12, 32);
            java.security.spec.X509EncodedKeySpec spec = new java.security.spec.X509EncodedKeySpec(encoded);
            PublicKey peerPub = kf.generatePublic(spec);

            KeyAgreement ka = KeyAgreement.getInstance("X25519");
            ka.init(privKey);
            ka.doPhase(peerPub, true);
            return ka.generateSecret();
        } catch (Exception e) {
            throw new RuntimeException("X25519 key agreement failed", e);
        }
    }

    /* ═══ XChaCha20-Poly1305 ═══ */

    private static int[] chacha20QuarterRound(int[] state, int a, int b, int c, int d) {
        state[a] += state[b]; state[d] ^= state[a]; state[d] = Integer.rotateLeft(state[d], 16);
        state[c] += state[d]; state[b] ^= state[c]; state[b] = Integer.rotateLeft(state[b], 12);
        state[a] += state[b]; state[d] ^= state[a]; state[d] = Integer.rotateLeft(state[d], 8);
        state[c] += state[d]; state[b] ^= state[c]; state[b] = Integer.rotateLeft(state[b], 7);
        return state;
    }

    private static byte[] hchacha20(byte[] key, byte[] nonce16) {
        int[] state = new int[16];
        state[0] = 0x61707865; state[1] = 0x3320646e;
        state[2] = 0x79622d32; state[3] = 0x6b206574;
        for (int i = 0; i < 8; i++)
            state[4+i] = ByteBuffer.wrap(key, i*4, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
        for (int i = 0; i < 4; i++)
            state[12+i] = ByteBuffer.wrap(nonce16, i*4, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();

        for (int i = 0; i < 10; i++) {
            chacha20QuarterRound(state, 0, 4, 8, 12);
            chacha20QuarterRound(state, 1, 5, 9, 13);
            chacha20QuarterRound(state, 2, 6, 10, 14);
            chacha20QuarterRound(state, 3, 7, 11, 15);
            chacha20QuarterRound(state, 0, 5, 10, 15);
            chacha20QuarterRound(state, 1, 6, 11, 12);
            chacha20QuarterRound(state, 2, 7, 8, 13);
            chacha20QuarterRound(state, 3, 4, 9, 14);
        }

        byte[] subkey = new byte[32];
        ByteBuffer out = ByteBuffer.wrap(subkey).order(ByteOrder.LITTLE_ENDIAN);
        out.putInt(state[0]); out.putInt(state[1]); out.putInt(state[2]); out.putInt(state[3]);
        out.putInt(state[12]); out.putInt(state[13]); out.putInt(state[14]); out.putInt(state[15]);
        return subkey;
    }

    private static void xchacha20Poly1305Encrypt(byte[] key, byte[] nonce24, byte[] aad,
                                                   byte[] plaintext, byte[] ciphertext, byte[] tag) {
        byte[] subkey = hchacha20(key, Arrays.copyOf(nonce24, 16));
        byte[] subNonce = new byte[12];
        System.arraycopy(nonce24, 16, subNonce, 4, 8);

        try {
            SecretKeySpec keySpec = new SecretKeySpec(subkey, "ChaCha20");
            IvParameterSpec ivSpec = new IvParameterSpec(subNonce);
            Cipher cipher = Cipher.getInstance("ChaCha20-Poly1305");
            cipher.init(Cipher.ENCRYPT_MODE, keySpec, ivSpec);
            if (aad != null) cipher.updateAAD(aad);
            byte[] result = cipher.doFinal(plaintext);
            System.arraycopy(result, 0, ciphertext, 0, plaintext.length);
            System.arraycopy(result, plaintext.length, tag, 0, 16);
        } catch (Exception e) {
            throw new RuntimeException("XChaCha20-Poly1305 encrypt failed", e);
        }
    }

    private static byte[] xchacha20Poly1305Decrypt(byte[] key, byte[] nonce24, byte[] aad,
                                                     byte[] ciphertext, byte[] tag) {
        byte[] subkey = hchacha20(key, Arrays.copyOf(nonce24, 16));
        byte[] subNonce = new byte[12];
        System.arraycopy(nonce24, 16, subNonce, 4, 8);

        try {
            SecretKeySpec keySpec = new SecretKeySpec(subkey, "ChaCha20");
            IvParameterSpec ivSpec = new IvParameterSpec(subNonce);
            Cipher cipher = Cipher.getInstance("ChaCha20-Poly1305");
            cipher.init(Cipher.DECRYPT_MODE, keySpec, ivSpec);
            if (aad != null) cipher.updateAAD(aad);
            byte[] combined = new byte[ciphertext.length + tag.length];
            System.arraycopy(ciphertext, 0, combined, 0, ciphertext.length);
            System.arraycopy(tag, 0, combined, ciphertext.length, tag.length);
            return cipher.doFinal(combined);
        } catch (Exception e) {
            return null;
        }
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) sb.append(String.format("%02x", b));
        return sb.toString();
    }

    /* ═══ Legacy XOR crypto (registration only) ═══ */

    private static byte[] xorCrypt(byte[] data, byte[] psk, int token) {
        byte[] key = deriveKey(psk, token);
        byte[] result = new byte[data.length];
        for (int i = 0; i < data.length; i++) {
            result[i] = (byte) (data[i] ^ key[i % key.length]);
        }
        return result;
    }

    private static byte[] deriveKey(byte[] psk, int token) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(psk);
            md.update(ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(token).array());
            return md.digest();
        } catch (Exception e) {
            byte[] fallback = Arrays.copyOf(psk, 32);
            fallback[0] ^= (byte) token;
            fallback[1] ^= (byte) (token >> 8);
            fallback[2] ^= (byte) (token >> 16);
            fallback[3] ^= (byte) (token >> 24);
            return fallback;
        }
    }
}
