# NTP Listener Plugin for Tuoni C2

[![Release](https://img.shields.io/github/v/release/teodoramz/tuoni-ntp-listener)](https://github.com/teodoramz/tuoni-ntp-listener/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Tunnels Tuoni C2 traffic inside standard NTP packets on UDP/123. Traffic is indistinguishable from a machine synchronizing its clock.

**Encryption:** XChaCha20-Poly1305 AEAD with X25519 ephemeral key exchange. Forward secrecy per session.

**Platforms:** Windows x64 (PIC shellcode, 19 KB) · Windows x86 (native DLL, 31 KB) · Linux x64 (.so, 84 KB)

---

## Architecture

```mermaid
flowchart LR
    subgraph Target["Target Machine"]
        A["Tuoni Agent Core"] <-->|Named Pipe| B["NTP Beacon"]
    end
    subgraph Server["C2 Server (Docker)"]
        S["NTP Server"] <-->|SDK| SDK["Tuoni SDK"]
    end
    B <-->|"UDP/123 (NTP)"| S
```

| Component | Description |
|-----------|-------------|
| **NTP Server (Java)** | UDP listener on port 123. Parses NTP extensions, decrypts C2 data, relays to Tuoni SDK. |
| **Windows x64 Agent** | 19 KB PIC shellcode. PEB-walks APIs, creates named pipe, implements full crypto from scratch. |
| **Windows x86 Agent** | 31 KB DLL with direct imports. Same protocol/crypto. 888-byte reflective loader stub for SHELLCODE payloads. |
| **Linux x64 Agent** | 84 KB shared library. POSIX sockets, same NTP protocol and crypto. |

## Key Exchange and Encryption

```mermaid
sequenceDiagram
    participant A as Agent
    participant S as NTP Server
    Note over A: Generate X25519 keypair
    A->>S: REGISTER (PSK-XOR encrypted)<br/>[agent_pubkey | hostname | RSA metadata]
    Note over S: ECDH(server_priv, agent_pub)
    S->>A: ACK (PSK-XOR encrypted)<br/>[server_pubkey]
    Note over A,S: Shared secret established — XChaCha20-Poly1305 from here
    loop Heartbeat
        alt Plain NTP (~60%)
            A->>S: 48-byte NTP query
            S->>A: 48-byte NTP response
        else Extension NTP (~40%)
            A->>S: NTP + AEAD extension
            S->>A: NTP + AEAD extension
        end
    end
```

Three independent encryption layers:

| Layer | Algorithm | Scope |
|-------|-----------|-------|
| Registration | PSK-XOR (SHA-256 derived) | Used once during handshake |
| NTP Transport | XChaCha20-Poly1305 + X25519 | All traffic after registration. Per-session ephemeral keys, 24-byte nonces, forward secrecy. |
| Tuoni Agent | AES-128-GCM (RSA key exchange) | End-to-end agent ↔ SDK. Handled by Tuoni framework; transported opaquely. |

Nonce separation: agent uses even counters (0, 2, 4...), server uses odd (1, 3, 5...).

## Operating Modes

| Mode | Sleep | Jitter | Extension % | Use case |
|------|-------|--------|-------------|----------|
| `default` | 5s | 5s | 40% | Balanced operations |
| `stealth` | 30s | 60s | 15% | Long-term persistence |
| `fast` | 2s | 2s | 80% | Active recon |
| `paranoid` | 60s | 120s | 10% | Maximum stealth |

**Burst mode** activates automatically during chunked transfers: 50ms between packets instead of seconds. A 32 KB command delivers in ~1.5s.

**Multi-host failover:** configure multiple hosts; agent rotates on 3 consecutive timeouts, re-registers automatically.

## Chunked Transfer

NTP packets must stay under MTU (~1500 bytes). Commands and results exceeding ~1100 bytes are automatically split into chunks with a 7-byte header (chunk ID, sequence number, original type, data length). The receiver reassembles in order.

Large Tuoni commands (BOFs, 30-100 KB) and large results (tasklist, systeminfo) both use this mechanism transparently.

## Protocol

**Message types:**

| Type | Byte | Direction | Purpose |
|------|------|-----------|---------|
| REGISTER | 0x00 | Agent → Server | X25519 pubkey + RSA metadata |
| DATA_UP | 0x01 | Agent → Server | Command results |
| DATA_DOWN | 0x02 | Server → Agent | Commands |
| HEARTBEAT | 0x03 | Agent → Server | Keepalive / trigger delivery |
| ACK | 0x04 | Server → Agent | Acknowledgment |
| CHUNK_START/CHUNK/CHUNK_END | 0x05-07 | Either | Chunked transfer |

**Extension field format:** NTS Cookie type (0x0304, RFC 8915) containing session token (4B), nonce (24B), AEAD ciphertext, and Poly1305 tag (16B).

## Supported Payload Types

| OS | Arch | Agent Format | Payload Types | Status |
|----|------|-------------|---------------|--------|
| Windows | x64 | PIC Shellcode (19 KB) | EXECUTABLE, DEBUG_EXECUTABLE, SERVICE, DLL, SHELLCODE | Fully tested |
| Windows | x86 | Native DLL (31 KB) + reflective loader (888B) | EXECUTABLE, DEBUG_EXECUTABLE, SERVICE, DLL, SHELLCODE | Fully tested |
| Linux | x64 | Shared library (84 KB) | EXECUTABLE | Built, untested (no Linux template on community edition) |

The x86 agent uses a standard PE DLL because x86 lacks RIP-relative addressing for PIC with global data. For SHELLCODE payloads, an 888-byte PIC reflective loader stub handles PE mapping.

## Configuration

```json
{
  "host": "192.168.1.100",
  "port": 123,
  "mode": "default"
}
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `host` | string | — | Callback address |
| `hosts` | string[] | — | Additional failover addresses (primary host is always first) |
| `port` | int | 123 | UDP port |
| `sleep` | int | 5 | Base beacon interval (seconds) |
| `sleepRandom` | int | 5 | Random jitter (seconds) |
| `extensionRatio` | int | 40 | % of heartbeats carrying data |
| `mode` | string | `default` | Preset profile (overrides sleep/jitter/ratio) |

## Installation

Download the latest JAR from [Releases](../../releases) or build it yourself:

```bash
# Option 1: Download from releases
wget https://github.com/teodoramz/tuoni-plugin-test/releases/latest/download/ntp-listener-1.0.0.jar

# Option 2: Build from source
./gradlew listenerJar
# Output: build/libs/ntp-listener-1.0.0.jar
```

Deploy to Tuoni:

```bash
cp ntp-listener-1.0.0.jar /srv/tuoni/plugins/server/
docker restart tuoni-server
```

Verify the plugin loaded:

```bash
docker logs tuoni-server 2>&1 | grep -i "ntp"
```

Then in the Tuoni UI (https://localhost:12702):
1. Go to **Listeners** → **Create Listener**
2. Select **NTP Listener**
3. Set **host** to your server's IP address
4. Click **Create**
5. Go to **Payloads** → **Generate** → select the NTP listener
6. Deploy the generated payload to the target

A pre-built JAR is also included in `release/ntp-listener-1.0.0.jar`.

### Building Agents from Source

```bash
# Windows x64 (requires x86_64-w64-mingw32-gcc)
cd exec-code/windows-shellcode && bash build.sh

# Windows x86 (requires i686-w64-mingw32-gcc)
cd exec-code/windows-x86 && bash build.sh && bash build_stub.sh

# Linux x64 (requires g++)
cd exec-code/linux && bash build_linux.sh

# Package
./gradlew listenerJar
```

### Traffic Analysis

Example traffic capture (44 packets):

```
Time      Source       Dest         Length  Description
15:40:33  .156→.146     100 B    AEAD heartbeat
15:40:33  .146→.156     100 B    AEAD response
15:40:35  .156→.146      48 B    Plain NTP (cover traffic)
15:40:35  .146→.156      48 B    Standard NTP response
15:40:42  .156→.146     100 B    AEAD heartbeat
15:40:42  .146→.156     212 B    DATA_DOWN: command delivered
15:40:43  .156→.146     760 B    DATA_UP: result returned
15:40:43  .146→.156     100 B    AEAD ACK
15:40:47  .156→.146    1244 B    DATA_UP: chunked result
```

48-byte packets are indistinguishable from real NTP. Extension packets use NTS Cookie type (RFC 8915).

## Expected Delivery Times

| Mode | Avg delivery | Chunked (30 chunks) |
|------|-------------|---------------------|
| default | 12-25s | ~1.5s |
| fast | 3-5s | ~1.5s |
| stealth | 2-10 min | ~1.5s |
| paranoid | 10-30 min | ~1.5s |

## Project Structure

```
src/main/java/com/ntpc2/plugin/
  NtpListenerPlugin.java       Plugin entry, config schema
  listener/
    NtpListener.java            Lifecycle, payload generation
    NtpServer.java              UDP server, extension parsing, chunking
    NtpSession.java             Per-agent state, X25519, command queue
  protocol/
    NtpProtocol.java            XChaCha20-Poly1305, X25519, message framing
    NtpPacket.java              NTP packet builder/parser

exec-code/
  windows-shellcode/            x64 PIC shellcode (C)
  windows-x86/                  x86 DLL + reflective loader (C)
  linux/                        x64 shared library (C++)

src/main/resources/native/      Pre-built agent binaries
release/                        Ready-to-deploy JAR + pcap
```

## Known Limitations / Future improvements

- Commands delivered FIFO; large BOFs may take longer to serialize
- Max ~1100 bytes per NTP packet; larger payloads chunked automatically
- UDP has no delivery guarantees; lost chunks fail the transfer
- Port 123 requires root (Tuoni Docker runs as root)
- Some long-running commands (e.g. `svc-query`) may timeout due to NTP's low-bandwidth channel
- Linux agent built but untested (community edition lacks Linux payload template)

## Plugin ID

`ntpc2.listener.ntp` — JAR: `ntp-listener-0.1.0.jar`

## Dependencies and Credits

**Server:** Tuoni Plugin SDK (compile-only), SLF4J (compile-only), Gradle Shadow (build-time)

**Agent:** No external dependencies. All crypto (XChaCha20-Poly1305, X25519, SHA-256) implemented from scratch per RFC specifications.

**References:**
- [Sandman](https://github.com/Idov31/Sandman) — NTP-based backdoor (one-way stager, no persistent C2 channel).
- [ntpescape](https://github.com/evallen/ntpescape) — NTP covert channel concept (Go, one-way).
- [Tuoni TCP Listener](https://github.com/shell-dot/tuoni-example-plugins/tree/main/tcp-listener-plugin) — Reference listener plugin.

## License

[MIT](LICENSE).