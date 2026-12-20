# Changelog

## v0.1.0 — 2026-12-20

Initial release.

### Listener
- UDP server on port 123, fully compliant NTP v4 responses
- NTS Cookie extension fields (type 0x0304, RFC 8915) for encrypted data transport
- Per-agent session management with X25519 ephemeral key exchange
- XChaCha20-Poly1305 AEAD encryption on all post-registration traffic
- PSK-XOR registration handshake (SHA-256 derived key)
- Server-side command chunking for payloads exceeding ~1100 bytes
- Server-side reassembly of chunked agent uploads
- Configurable operating modes: default, stealth, fast, paranoid
- Multi-host failover with round-robin rotation (up to 8 hosts)
- Configurable extension ratio, sleep interval, and jitter

### Windows x64 Agent
- 19 KB position-independent shellcode (no imports, no PE headers)
- PEB walking for dynamic API resolution
- Named pipe IPC with Tuoni agent core (TLV protocol)
- Full XChaCha20-Poly1305 + X25519 crypto implemented in C
- Burst mode for fast chunk reassembly (50ms intervals)
- Agent-side upload chunking for large results

### Windows x86 Agent
- 31 KB native DLL with direct Windows API imports
- 888-byte PIC reflective DLL loader stub for SHELLCODE payloads
- Same protocol, encryption, and chunking as x64

### Linux x64 Agent
- 84 KB shared library (.so) with `run` entry point
- POSIX sockets, same NTP protocol and crypto as Windows agents

### Payload Support
- Windows x64: EXECUTABLE, DEBUG_EXECUTABLE, SERVICE, DLL, SHELLCODE
- Windows x86: EXECUTABLE, DEBUG_EXECUTABLE, SERVICE, DLL, SHELLCODE
- Linux x64: EXECUTABLE
