package com.ntpc2.plugin.protocol;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.time.Instant;

public class NtpPacket {

    public static final int NTP_HEADER_SIZE = 48;
    public static final long NTP_EPOCH_OFFSET = 2208988800L;
    public static final int EXT_TYPE_NTS_COOKIE = 0x0304;

    public int li;
    public int vn;
    public int mode;
    public int stratum;
    public int poll;
    public int precision;
    public int rootDelay;
    public int rootDispersion;
    public int refId;
    public long refTimestamp;
    public long originTimestamp;
    public long receiveTimestamp;
    public long transmitTimestamp;

    public byte[] extensionData;

    public static NtpPacket parseClientRequest(byte[] data, int length) {
        if (length < NTP_HEADER_SIZE) return null;

        NtpPacket pkt = new NtpPacket();
        ByteBuffer buf = ByteBuffer.wrap(data, 0, length).order(ByteOrder.BIG_ENDIAN);

        int flags = buf.get() & 0xFF;
        pkt.li = (flags >> 6) & 0x03;
        pkt.vn = (flags >> 3) & 0x07;
        pkt.mode = flags & 0x07;
        pkt.stratum = buf.get() & 0xFF;
        pkt.poll = buf.get() & 0xFF;
        pkt.precision = buf.get();
        pkt.rootDelay = buf.getInt();
        pkt.rootDispersion = buf.getInt();
        pkt.refId = buf.getInt();
        pkt.refTimestamp = buf.getLong();
        pkt.originTimestamp = buf.getLong();
        pkt.receiveTimestamp = buf.getLong();
        pkt.transmitTimestamp = buf.getLong();

        if (length > NTP_HEADER_SIZE) {
            pkt.extensionData = new byte[length - NTP_HEADER_SIZE];
            System.arraycopy(data, NTP_HEADER_SIZE, pkt.extensionData, 0, pkt.extensionData.length);
        }

        return pkt;
    }

    public static long currentNtpTimestamp() {
        Instant now = Instant.now();
        long ntpSec = now.getEpochSecond() + NTP_EPOCH_OFFSET;
        long ntpFrac = (long) (now.getNano() / 1e9 * 0x100000000L);
        return (ntpSec << 32) | (ntpFrac & 0xFFFFFFFFL);
    }

    public byte[] buildServerResponse(long clientTransmitTs, byte[] responseExtData) {
        long now = currentNtpTimestamp();

        int extLen = 0;
        byte[] extField = null;
        if (responseExtData != null && responseExtData.length > 0) {
            int contentLen = 4 + responseExtData.length;
            int padded = (contentLen + 3) & ~3;
            if (padded < 28) padded = 28;
            extField = new byte[padded];
            ByteBuffer eb = ByteBuffer.wrap(extField).order(ByteOrder.BIG_ENDIAN);
            eb.putShort((short) EXT_TYPE_NTS_COOKIE);
            eb.putShort((short) padded);
            eb.put(responseExtData);
            extLen = padded;
        }

        byte[] packet = new byte[NTP_HEADER_SIZE + extLen];
        ByteBuffer buf = ByteBuffer.wrap(packet).order(ByteOrder.BIG_ENDIAN);

        int flags = (0 << 6) | (4 << 3) | 4; // LI=0, VN=4, Mode=4 (server)
        buf.put((byte) flags);
        buf.put((byte) 2);    // stratum 2
        buf.put((byte) 6);    // poll
        buf.put((byte) -20);  // precision (~1 microsecond)
        buf.putInt(0x00000100); // root delay ~15ms
        buf.putInt(0x00000100); // root dispersion ~15ms
        buf.putInt(0x47505300); // reference ID "GPS\0"
        buf.putLong(now - (1L << 32)); // reference timestamp (recent past)
        buf.putLong(clientTransmitTs); // origin = client's transmit
        buf.putLong(now);              // receive timestamp
        buf.putLong(now + 100);        // transmit timestamp (slightly after receive)

        if (extField != null) {
            buf.put(extField);
        }

        return packet;
    }

    public byte[] extractExtensionPayload() {
        if (extensionData == null || extensionData.length < 4) return null;

        ByteBuffer eb = ByteBuffer.wrap(extensionData).order(ByteOrder.BIG_ENDIAN);
        int type = eb.getShort() & 0xFFFF;
        int len = eb.getShort() & 0xFFFF;

        if (type != EXT_TYPE_NTS_COOKIE) return null;
        if (len < 4 || len > extensionData.length) return null;

        int payloadLen = len - 4;
        byte[] payload = new byte[payloadLen];
        eb.get(payload, 0, payloadLen);
        return payload;
    }
}
