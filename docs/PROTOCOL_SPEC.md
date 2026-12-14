# CellFall™ Wire Protocol & Cryptographic Routing Specification (v2)

## 1. Design Invariants

1. **Zero-IP Cryptographic Addressing**: Every identity is a `128-bit` `DestinationId` (`Truncated128(BLAKE3("cellfall.dest.v1" || Ed25519_Pub || X25519_Pub))`). Ad-hoc neighborhood meshes merge dynamically without DHCP, NAT, or subnet collisions.
2. **Zero-Flood Dual-Hint Directed Unicast**: Unlike broadcast-flooding LoRa meshes that suffer ALOHA airtime collapse above ~120 active urban nodes, CellFall™ `Wire v2` stamps both a 32-bit `NextHopHint` (designated downstream repeater) and a 32-bit `PrevHopHint` (actual forwarding repeater) in every 48-byte header. Only the designated next-hop repeater forwards immediately; upstream forwarders and forward-cone backup repeaters check that an overheard downstream forward carries `PrevHopHint == expected_primary_prev_hint` (or `FALLBACK_ROUTE`) with matching end-to-end `(source, destination, frame_type, payload_without_pow)` and `hop_count >= pending.hop_count` (never `hop_count = 0` origin replay) as a link-layer passive implicit ACK, promoting an SNR-jittered backup repeater after `4 * ToA + 280..850 ms + jitter` only if the primary repeater failed. (`PrevHopHint` is a 32-bit link-coordination hint; end-to-end custody release requires a cryptographic `148-byte` `Ed25519`-signed `DeliveryAckReceipt`.)
3. **Hard 2% Discovery Airtime Cap, SEAD Per-Hop Hash-Chain & Reboot-Safe Sequence Protection**: `ANNOUNCE` beacons (`<= 168 B` + `4 B` PoW `<= 172 B`) carry a monotonic `announce_seq` (with persisted/wall-clock boot floor and `2 * route_expiry_s` stale-route GC), an 8-byte SEAD per-hop BLAKE3 hash-chain (`hop_anchor` signed under `Ed25519` at depth `MAX_HOP_CHAIN_DEPTH = 15` via `"cellfall.hopchain.seed.v2"` and `"cellfall.hopchain.step.v2"`, with `hop_token` advanced one step at each repeater to defeat hop-count reduction/replay), same-sequence replay rejection outside a 5-second multipath cost-refinement window, and a token bucket refilling at `20,000 µs/sec` (`2.0%` interface airtime, `1.6 s` max burst). Route trust elevation (`VerifiedDirect` / `VerifiedAttested`) occurs exclusively through cryptographic key/certificate verification (`verify_direct_contact_keys`, `verify_contact_certificate`).
4. **4-Tier Emergency QoS & Header-Bound 16-Bit Micro-PoW (`cf.pow2:`)**:
   - All frames from unverified sources across **all** QoS tiers—including `P0Sos`, `Announce`, `SosBroadcast`, `UnicastData`, and transit `DeliveryAck`s without a matching local custody/fallback/forwarded-`REQ_ACK` entry—must carry a valid **16-bit header-bound BLAKE3 Micro-Proof-of-Work** (`HAS_POW`, binding `"cf.pow2:" || source || destination || packet_id || qos || frame_type || immutable_pow_body`, stripping the mutable 8-byte `hop_token` on `Announce`) verified **before** deduplication state insertion.
   - `P0Sos` (`0`): Life-safety SOS & medical/hazard triage — reserved up to **35%** rolling 60s channel utilization (`SosBroadcast` additionally requires an origin `Ed25519` signature over `"cellfall.sos.v2"` and `+/- 3600 s` clock freshness); protected from cross-sender DTN eviction (`MAX_P0_PER_SOURCE = 2`, newcomer `P0Sos` never evicts another sender's active `P0Sos`); attached GPS coordinates coarsened via signed-safe Euclidean rounding to a `~1.1 km` (`0.01°` / `10,000` microdegree) neighborhood grid across all core, WASM, FFI, and firmware surfaces.
   - `P1Verified` (`1`): Verified E2EE direct messages & signed control frames — admitted up to **25%** utilization.
   - `P2Public` (`2`): Unverified Captive-Portal newcomers, `CustodySync` responses, & public traffic — sheds above **18%** utilization.
   - `P3Bulk` (`3`): Ultra-compressed ~700-byte Codec2 `700C` voice clips (max 4 LoRa fragments) — admitted on 915 MHz LoRa only below **10%** utilization; unrestricted on BLE, Wi-Fi P2P, and 802.11ah Wi-Fi HaLow (`<= 1,400 B` wire MTU).

---

## 2. Fixed 48-Byte Wire v2 Header

| Byte Offset | Width | Field | Description |
| :--- | :--- | :--- | :--- |
| `0` | `8 bits` | `Ver(2) \| QoS(2) \| FrameType(4)` | Protocol v2 (`0b10`), QoS `0..3`, FrameType `0..7` |
| `1` | `8 bits` | `HopLimit(4) \| HopCount(4)` | Decremented/incremented at each repeater (`0..15`) |
| `2..4` | `16 bits` | `Flags(5) \| PayloadLen(11)` | Big-endian: `REQ_ACK (b0)`, `IS_ATTESTED (b1)`, `HAS_POW (b2)`, `FALLBACK_ROUTE`/`WORMHOLE_TRANSIT (b3)`, `CODEC2_VOICE (b4)` + `0..2047` byte payload length |
| `4..8` | `32 bits` | `PacketId` | Big-endian `Truncated32(BLAKE3("cellfall.pktid.v2" \|\| source \|\| dest \|\| frame_type \|\| qos \|\| csprng_nonce_salt \|\| immutable_pow_body))` |
| `8..12` | `32 bits` | `NextHopHint` | First 4 bytes of designated next-hop repeater `DestinationId` (`0` = broadcast / stateless client ingress) |
| `12..16` | `32 bits` | `PrevHopHint` | First 4 bytes of actual transmitting node `DestinationId` (for implicit-ACK correlation & oracle-free reverse-path learning) |
| `16..32` | `128 bits` | `DestinationId` | Final recipient address (`0xFF..FF` = broadcast) |
| `32..48` | `128 bits` | `SourceId` | Originating sender address |

### Associated Data (`AAD`) Binding & 24-Hour Post-Validation Deduplication
- `FrameHeader::aead_aad()` produces `38 bytes` binding `Version`, `QoS`, `FrameType`, immutable `Flags` (masking mutable transit bits `FALLBACK_ROUTE`/`WORMHOLE_TRANSIT` and `HAS_POW`), `PacketId`, `DestinationId`, and `SourceId` into the `ChaCha20-Poly1305` authentication tag while permitting transit repeaters to update `HopLimit`, `HopCount`, `NextHopHint`, `PrevHopHint`, and transit flags.
- Post-validation deduplication combines a bounded exact `seen_packets` ring (`14-second` per-wave cooldown permitting up to `2..4` bounded `>= 23 s` end-to-end `UnicastData` ARQ retries by QoS class) with a zero-heap two-generation `2 x 12 h = 24-hour` `2,048-bit` (`512 B`, `"cellfall.bloom24h.v2"`) rotating Bloom filter suppressing replayed `DeliverLocal` and broadcast frames even after ring eviction.

---

## 3. Hedged Dual-X25519 End-to-End Encryption (48-Byte Base / 116-Byte KCI-Signed Overhead)

To maximize single-packet plaintext capacity inside a 220-byte FCC Part 15.247 `500 kHz SF9 DTS` LoRa MTU (`172 B` payload after the `48 B` v2 header; `16-symbol` preamble, `284.9 ms` Time-on-Air `< 400 ms` dwell limit; regional ETSI EN 300 220 `EU868 g3` profile enforces `10.0%` rolling 60s transmitter duty ceiling) while supporting asynchronous 72-hour DTN Store-and-Forward delivery to powered-off phones:

1. **Constant-Time Reflection Guard & Hedged Ephemeral Scalar**: Sender rejects self-reflection (`Sender_Pub == Recipient_Pub`) in constant time and derives a hedged per-packet ephemeral keypair `(e_priv, E_pub)` (`32 B`) via `BLAKE3("cellfall.hedged.ephem.v2" || caller_entropy || master_seed || Sender_Pub || Recipient_Pub || aad || BLAKE3(plaintext))` so degraded MCU/browser entropy sources never repeat AEAD nonces.
2. **Dual ECDH with Constant-Time Low-Order Point Rejection**: Computes both shared secrets and verifies `(dh_es.was_contributory() as u8) & (dh_ss.was_contributory() as u8) == 1`:
   - `dh_es = X25519(e_priv, Recipient_Static_X25519_Pub)` (per-packet ephemeral confidentiality)
   - `dh_ss = X25519(Sender_Static_X25519_Priv, Recipient_Static_X25519_Pub)` (non-interactive sender authentication)
3. **Domain- & Length-Separated BLAKE3 XOF Key Schedule**:
   `(Key[32], Nonce[12]) = BLAKE3_XOF("cellfall.aead.dual-x25519.v2" || E_pub || Sender_Pub || Recipient_Pub || dh_es || dh_ss || u32_be(aad.len()) || aad)`.
4. **Wire Envelope & Single-Packet Plaintext Capacity**:
   - `seal_message` (`48 B` AEAD overhead: `[E_pub (32 B) || Ciphertext (N B) || Poly1305_Tag (16 B)]`): leaves **`120 bytes`** of authenticated E2EE UTF-8 text in a single `220 B` LoRa packet alongside the `4 B` Micro-PoW trailer (`172 - 48 - 4 = 120 B`, or `124 B` when PoW-exempt).
   - `seal_signed_message` / `open_signed_message` (`116 B` KCI-resistant inner-signed overhead, exported across `mesh-core`, `mesh-wasm`, and `mesh-ffi`): encrypts `[timestamp_s: 4B BE || Ed25519_Sig: 64B || Plaintext]` inside the Dual-X25519 ciphertext (signing `"cellfall.kci.inner.v2:" || u16_be(aad.len()) || aad || Sender_Ed25519_Pub || Recipient_X25519_Pub || timestamp_s || Plaintext`), leaving **`52 bytes`** per single LoRa packet (`172 - 116 - 4 = 52 B`) or up to **`1,232 bytes`** on `1,400 B` BLE/Wi-Fi Direct/Wormhole frames while hiding sender signatures from passive RF observers.

---

## 4. Stateless `DeliveryAckReceipt` (148 Bytes), `CustodySyncRequest`, & Transitive Wormholes

1. **Destination-Signed Custody Release (`DeliveryAckReceipt`, `148 B`)**:
   Exact wire layout: `[acked_packet_id: 4B BE || content_hash16: 16B || dest_ed25519_pub: 32B || dest_x25519_pub: 32B || signature: 64B]` signed over `"cellfall.ack.v2" || acked_packet_id || content_hash16 || orig_source || orig_dest`.
   Transit repeaters holding DTN custody (`CustodyKey = (source, packet_id, content_hash16)`) verify `compute_destination_id(dest_ed25519_pub, dest_x25519_pub) == stored_destination`, `content_hash16 == stored_frame.content_hash16()`, and the `Ed25519` signature **statelessly** before releasing custody or cancelling a matching `PendingFallback`—preventing ACK-spoofing blackholes and self-signed fallback-cancellation attacks, paired with bounded `>= 23 s` (`28 s` mobile) end-to-end ARQ retries.
2. **Outer-Header-Bound Exact-Set `CustodySyncRequest` (`"cellfall.sync.v2b"`)**:
   Waking smartphones and captive-portal clients (`mesh-ffi`, `mesh-wasm`) sign `(target_destination, request_id, timestamp_s, requester_ed25519_pub, requester_x25519_pub, already_have)` (`BROADCAST` pulls unconditionally rejected; up to `4` known `packet_id`s on single-packet LoRa or up to `64` on BLE/Wi-Fi/Wormhole) and bind `request_id` to the outer `WireFrame` `packet_id`. Custodians enforce `+/- 300 s` wall-clock freshness (when synchronized), per-requester monotonic `timestamp_s`, `1 pull / 60 s` rate limiting, and `QoSClass::P2Public` airtime admission.
3. **Transitive `WORMHOLE_TRANSIT` Backhaul Routing (`Cost = 1,200`) & Authenticated `cellfall.sms.v3` Relay**:
   `mesh-gateway` validates 16-bit PoW + SEAD `verify_at_hop` on inbound `Announce` frames, advances the 8-byte SEAD `hop_token` via `advance_wire_hop_token`, stamps `FrameFlags::WORMHOLE_TRANSIT`, and forwards across connected `--wormhole-peer` links with split-horizon loop prevention so downstream sub-GHz repeaters preserve the `1,200` (~12-hop) WAN cost bias transitively. Outbound off-grid SMS requests (`tx_sms_relay`) sign length-prefixed `"cellfall.sms.v3"` transcripts with 16-bit Micro-PoW, replay cache, per-identity/per-WS/new-identity quotas, exact GSM 03.38 septet + single-segment UCS-2 accounting, and one-time 6-digit 24h sender-phone-verified reply codes.

---

## 5. Salted Memory-Hard Offline Phone Attestation Certificates (164 Bytes, v2) & 12-Word Phrase KDF

Before an outage, users may verify their E.164 phone number to obtain a `164-byte` `PhoneAttestationCert` (`"cellfall.phonecert.2"`):
- `phone_salt` (`16 B`): Random per-certificate CSPRNG salt
- `phone_commit` (`16 B`): `Truncated128(Balloon_64KiB_32Pass("cellfall.e164.commit.v2", phone_salt, normalized_E164))` (`2,048 x 32 B` blocks, `32` data-dependent passes = `67,584` BLAKE3 compressions)
- `ed25519_pub` (`32 B`) + `x25519_pub` (`32 B`)
- `issued_day` (`2 B`, enforced `not-before`) + `expires_day` (`2 B`, enforced `not-after`)
- `issuer_sig` (`64 B`): `Ed25519` signature by the client-pinned `TrustRoot`

The per-certificate 16-byte random salt + `64 KiB x 32-pass` memory-hard Balloon commitment defeats offline rainbow-table enumeration of the E.164 phone-number space while returning the certified `(DestinationId, Ed25519_Pub, X25519_Pub)` tuple **100% offline** inside `mesh-core`, `mesh-wasm`, and `mesh-ffi`. Captive-portal browser migration and mobile recovery encode `12` CSPRNG bytes (**`96 bits`** of total entropy) into a **12-word transfer phrase** stretched via `balloon_kdf_32k("cellfall.transferphrase.v2", &indices[0..4], &indices)` (`32 KiB` = `1,024 x 32 B` blocks, `8` passes = `9,216` BLAKE3 compressions, passing the phrase's leading 4 word indices as embedded domain salt) via manual clipboard copy without exposing secrets in URL fragments.

---

## Trademark Notice

**CellFall™** and **CELLFALL™** are trademarks of Yetti-Bear.
