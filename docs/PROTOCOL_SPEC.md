# CellFall™ Wire Protocol & Cryptographic Routing Specification (v2)

## 1. Design Invariants

1. **Zero-IP Cryptographic Addressing**: Every identity is a `128-bit` `DestinationId` (`Truncated128(BLAKE3("cellfall.dest.v1" || Ed25519_Pub || X25519_Pub))`). Ad-hoc neighborhood meshes merge dynamically without DHCP, NAT, or subnet collisions.
2. **Zero-Flood Dual-Hint Directed Unicast**: Unlike legacy broadcast-flooding LoRa meshes that suffer ALOHA airtime collapse above ~120 active urban nodes, CellFall™ `Wire v2` stamps both a 32-bit `NextHopHint` (designated downstream repeater) and a 32-bit `PrevHopHint` (actual forwarding repeater) in every 48-byte header. Only the designated next-hop repeater forwards immediately; forward-cone neighbors verify that an overheard forward originated from the designated `NextHopHint` (`PrevHopHint == expected_next_hop`) as an **authenticated passive implicit link ACK**, promoting an SNR-jittered backup repeater (`FALLBACK_ROUTE`) after `4 * ToA + 400 ms + jitter` only if the primary repeater failed.
3. **Hard 2% Discovery Airtime Cap & Monotonic Sequence Protection**: `ANNOUNCE` beacons carry a monotonic `announce_seq` signed under `Ed25519`, protect verified routes against hop-count spoofing, and are gated by a token bucket refilling at `20,000 µs/sec` (`2.0%` interface airtime, `1.6 s` max burst).
4. **4-Tier Emergency QoS & Header-Bound 16-Bit Micro-PoW (`cf.pow2:`)**:
   - All frames from unverified sources (across **all** QoS tiers, including `P0Sos` and `Announce`) must carry a valid **16-bit header-bound BLAKE3 Micro-Proof-of-Work** (`HAS_POW`, binding `source`, `destination`, `packet_id`, `qos`, `frame_type`, and payload) verified **before** deduplication state insertion.
   - `P0Sos` (`0`): Life-safety SOS & medical/hazard triage — reserved up to **35%** rolling 60s channel utilization; protected from DTN eviction; GPS coordinates coarsened to `~1.1 km` (`0.01°`) neighborhood precision.
   - `P1Verified` (`1`): Verified E2EE direct messages & signed control frames — admitted up to **25%** utilization.
   - `P2Public` (`2`): Unverified Captive-Portal newcomers & public traffic — sheds above **18%** utilization.
   - `P3Bulk` (`3`): Ultra-compressed ~700-byte Codec2 `700C` voice clips (max 4 LoRa fragments) — admitted on 915 MHz LoRa only below **10%** utilization; unrestricted on BLE, Wi-Fi P2P, and 802.11ah Wi-Fi HaLow.

---

## 2. Fixed 48-Byte Wire v2 Header

| Byte Offset | Width | Field | Description |
| :--- | :--- | :--- | :--- |
| `0` | `8 bits` | `Ver(2) \| QoS(2) \| FrameType(4)` | Protocol v2 (`0b10`), QoS `0..3`, FrameType `0..7` |
| `1` | `8 bits` | `HopLimit(4) \| HopCount(4)` | Decremented/incremented at each repeater (`0..15`) |
| `2..4` | `16 bits` | `Flags(5) \| PayloadLen(11)` | Big-endian: `REQ_ACK (b0)`, `IS_ATTESTED (b1)`, `HAS_POW (b2)`, `FALLBACK_ROUTE`/`WORMHOLE_TRANSIT (b3)`, `CODEC2_VOICE (b4)` + `0..2047` byte payload length |
| `4..8` | `32 bits` | `PacketId` | Domain-separated BLAKE3 packet identifier (post-validation 24h dedup) |
| `8..12` | `32 bits` | `NextHopHint` | First 4 bytes of designated next-hop repeater `DestinationId` (`0` = broadcast) |
| `12..16` | `32 bits` | `PrevHopHint` | First 4 bytes of actual transmitting node `DestinationId` (for implicit-ACK authentication) |
| `16..32` | `128 bits` | `DestinationId` | Final recipient address (`0xFF..FF` = broadcast) |
| `32..48` | `128 bits` | `SourceId` | Originating sender address |

### Associated Data (`AAD`) Binding
`FrameHeader::aead_aad()` binds `Version`, `QoS`, `FrameType`, immutable `Flags` (masking out mutable transit bits `FALLBACK_ROUTE`, `WORMHOLE_TRANSIT`, and `HAS_POW`), `PacketId`, `DestinationId`, and `SourceId` into the `ChaCha20-Poly1305` tag while permitting transit repeaters to update `HopLimit`, `HopCount`, `NextHopHint`, `PrevHopHint`, and transit route flags.

---

## 3. Hedged Dual-X25519 End-to-End Encryption (48-Byte Overhead)

To maximize single-packet plaintext capacity inside a 220-byte FCC Part 15.247 `500 kHz SF9 DTS` LoRa MTU (`172 B` payload after the `48 B` v2 header; `16-symbol` preamble, `284.9 ms` Time-on-Air `< 400 ms` dwell limit) while supporting asynchronous 72-hour DTN Store-and-Forward delivery to powered-off phones:

1. Sender derives a **hedged** per-packet ephemeral keypair `(e_priv, E_pub)` (`32 B`) by mixing `master_seed`, caller CSPRNG entropy, `AAD`, and `BLAKE3(plaintext)` so even degraded MCU/browser entropy sources never repeat nonces.
2. Computes dual ECDH shared secrets (rejecting low-order points in constant time):
   - `dh_es = X25519(e_priv, Recipient_Static_X25519_Pub)` (per-packet ephemeral confidentiality)
   - `dh_ss = X25519(Sender_Static_X25519_Priv, Recipient_Static_X25519_Pub)` (non-interactive sender authentication)
3. Derives `(Key[32], Nonce[12]) = BLAKE3_XOF("cellfall.aead.dual-x25519.v2" || E_pub || Sender_Pub || Recipient_Pub || dh_es || dh_ss)`.
4. Wire payload: `[E_pub (32 B) || Ciphertext (N B) || Poly1305_Tag (16 B)]` — leaving **124 bytes** of authenticated E2EE UTF-8 text in a single unfragmented LoRa packet (plus optional KCI-resistant inner `Ed25519` sender signature envelope via `seal_message_signed`).

---

## 4. Stateless `DeliveryAckReceipt` (148 Bytes) & Authenticated DTN Custody

1. **Destination-Signed Custody Release (`DeliveryAckReceipt`, `148 B`)**:
   `[recipient_ed25519_pub: 32B || recipient_x25519_pub: 32B || acked_packet_id: 4B || content_hash16: 16B || recipient_ed25519_sig: 64B]`.
   Any transit repeater holding DTN custody verifies `compute_destination_id(ed_pub, x_pub) == stored_destination` and the `Ed25519` signature **statelessly** before releasing flash/SRAM custody—preventing unauthenticated ACK-spoofing message blackholes, paired with a single bounded `32-second` end-to-end sender ARQ retry.
2. **Authenticated Exact-Set `CustodySyncRequest`**:
   Waking smartphones sign a timestamped pull request listing up to 16 already-held `packet_id`s (`0%` Bloom false-positive loss) so repeaters flush only genuinely undelivered DTN frames to the verified owner.
3. **Transitive `WORMHOLE_TRANSIT` Cost Bias (`Cost = 1,200`)**:
   `Announce` frames crossing a Starlink/WAN `BackhaulWormhole` carry `FrameFlags::WORMHOLE_TRANSIT` + split-horizon loop prevention, preserving the `1,200` (~12-hop) WAN cost penalty transitively across downstream sub-GHz repeaters.

---

## 5. Salted Memory-Hard Offline Phone Attestation Certificates (164 Bytes, v2)

Before an outage, users may verify their E.164 phone number to obtain a `164-byte` `PhoneAttestationCert`:
- `phone_salt` (`16 B`): Random per-certificate CSPRNG salt
- `phone_commit` (`16 B`): `Truncated128(Balloon_32KiB("cellfall.e164.commit.v2", phone_salt, normalized_E164))`
- `ed25519_pub` (`32 B`) + `x25519_pub` (`32 B`)
- `issued_day` (`2 B`, enforced `not-before`) + `expires_day` (`2 B`, enforced `not-after`)
- `issuer_sig` (`64 B`): `Ed25519` signature by the pinned `TrustRoot`

The per-certificate random salt + `32 KiB` (`8-pass`) data-dependent Balloon KDF defeats offline rainbow-table enumeration of the global telephone-number space while verifying a user-typed contact number **100% offline** inside `mesh-core` / `mesh-wasm`. Captive-portal browser migration uses a **12-word (`96-bit`) per-phrase-salted `32 KiB` Balloon transfer phrase** via manual copy/paste without exposing secret material in URL fragments.

---

## Trademark Notice

**CellFall™** and **CELLFALL™** are trademarks of Yetti-Bear.
