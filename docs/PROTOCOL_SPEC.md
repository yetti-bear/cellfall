# CellFall™ Wire Protocol & Cryptographic Routing Specification (v1)

## 1. Design Invariants

1. **Zero-IP Cryptographic Addressing**: Every identity is a `128-bit` `DestinationId` (`Truncated128(BLAKE3("cellfall.dest.v1" || Ed25519_Pub || X25519_Pub))`). Ad-hoc neighborhood meshes merge dynamically without DHCP, NAT, or subnet collisions.
2. **Zero-Flood Directed Unicast**: Unlike legacy broadcast-flooding LoRa meshes that suffer ALOHA airtime collapse above ~120 active urban nodes, CellFall™ stamps a 32-bit `NextHopHint` in every unicast header. Only the designated next-hop repeater forwards immediately; forward-cone neighbors overhear the forward as a **passive implicit link ACK** and only step in after `4 * ToA + 400 ms + SNR_jitter` if the primary repeater failed.
3. **Hard 2% Discovery Airtime Cap**: `ANNOUNCE` beacons are strictly gated by a token bucket refilling at `20,000 µs/sec` (`2.0%` interface airtime, `1.6 s` max burst).
4. **4-Tier Emergency QoS & Anti-Spam**:
   - `P0Sos` (`0`): Life-safety SOS & medical/hazard triage — reserved up to **35%** rolling 60s channel utilization; protected from DTN eviction.
   - `P1Verified` (`1`): Verified E2EE direct messages & control — admitted up to **25%** utilization.
   - `P2Public` (`2`): Unverified Captive-Portal newcomers & public traffic — requires a **16-bit BLAKE3 Micro-Proof-of-Work** (`HAS_POW`) and sheds above **18%** utilization.
   - `P3Bulk` (`3`): Ultra-compressed ~700-byte Codec2 `700C` voice clips (max 4 LoRa fragments) — admitted on 915 MHz LoRa only below **10%** utilization; unrestricted on BLE, Wi-Fi P2P, and 802.11ah Wi-Fi HaLow.

---

## 2. Fixed 44-Byte Wire Header

| Byte Offset | Width | Field | Description |
| :--- | :--- | :--- | :--- |
| `0` | `8 bits` | `Ver(2) \| QoS(2) \| FrameType(4)` | Protocol v1 (`0b01`), QoS `0..3`, FrameType `0..7` |
| `1` | `8 bits` | `HopLimit(4) \| HopCount(4)` | Decremented/incremented at each repeater (`0..15`) |
| `2..4` | `16 bits` | `Flags(5) \| PayloadLen(11)` | Big-endian: 5 transit/end-to-end flags + `0..2047` byte payload length |
| `4..8` | `32 bits` | `PacketId` | Truncated BLAKE3 packet identifier for deduplication & implicit ACK |
| `8..12` | `32 bits` | `NextHopHint` | First 4 bytes of designated next-hop repeater `DestinationId` (`0` = broadcast) |
| `12..28` | `128 bits` | `DestinationId` | Final recipient address (`0xFF..FF` = broadcast) |
| `28..44` | `128 bits` | `SourceId` | Originating sender address |

### Associated Data (`AAD`) Binding
`FrameHeader::aead_aad()` binds `Version`, `QoS`, `FrameType`, immutable `Flags` (masking out mutable `FALLBACK_ROUTE`), `PacketId`, `DestinationId`, and `SourceId` into the `ChaCha20-Poly1305` tag while permitting transit repeaters to update `HopLimit`, `HopCount`, `NextHopHint`, and `FALLBACK_ROUTE`.

---

## 3. Dual-X25519 End-to-End Encryption (48-Byte Overhead)

To maximize single-packet plaintext capacity inside a 220-byte LoRa MTU (`176 B` payload after the `44 B` header) while supporting asynchronous DTN Store-and-Forward delivery to sleeping phones without interactive handshakes:

1. Sender generates per-packet random ephemeral keypair `(e_priv, E_pub)` (`32 B`).
2. Computes dual ECDH shared secrets:
   - `dh_es = X25519(e_priv, Recipient_Static_X25519_Pub)` (per-packet ephemeral confidentiality)
   - `dh_ss = X25519(Sender_Static_X25519_Priv, Recipient_Static_X25519_Pub)` (sender authenticity without a 64-byte Ed25519 signature penalty!)
3. Derives `(Key[32], Nonce[12]) = BLAKE3_XOF("cellfall.aead.dual-x25519.v1" || E_pub || Recipient_Pub || dh_es || dh_ss)`.
4. Wire payload: `[E_pub (32 B) || Ciphertext (N B) || Poly1305_Tag (16 B)]` — leaving **128 bytes** of authenticated E2EE UTF-8 text in a single unfragmented LoRa hop.

---

## 4. Offline Phone Attestation Certificates (148 Bytes)

Before an outage, users may optionally verify their E.164 phone number once via SMS OTP to obtain a 148-byte `PhoneAttestationCert`:
- `phone_hash` (`16 B`): `Truncated128(BLAKE3_Keyed(PHONE_ATTESTATION_DOMAIN_KEY, normalized_E164))`
- `ed25519_pub` (`32 B`) + `x25519_pub` (`32 B`)
- `issued_day` (`2 B`) + `expires_day` (`2 B`)
- `issuer_sig` (`64 B`): `Ed25519` signature by the offline-embedded `TrustRoot`

During a grid-down disaster, family members type `(503) 555-0142` in the native app or Captive-Portal Web App and verify ownership **100% offline** inside `mesh-core` / `mesh-wasm`.

---

## Trademark Notice

**CellFall™** and **CELLFALL™** are trademarks of Yetti-Bear.
