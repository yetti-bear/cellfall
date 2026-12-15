use alloc::string::String;
use alloc::vec::Vec;
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, Tag};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::Zeroize;

use crate::wire::{sanitize_mesh_text, validate_safe_mesh_text, DestinationId, WireError};
use crate::wordlist2048::RECOVERY_WORDLIST_2048;

/// Default 16-bit BLAKE3 micro-Proof-of-Work required on frames from unverified sources.
pub const DEFAULT_PUBLIC_POW_BITS: u8 = 16;

/// BLAKE3 Micro-PoW difficulty for gateway SMS-relay requests (`"cellfall.sms.pow.v1"`), enforced by
/// `mesh-gateway` and mined by the WASM, FFI, web-portal and mobile clients (`H-3`).
pub const DEFAULT_SMS_POW_BITS: u8 = 18;

/// `blake3::Hasher::new_derive_key` context for the SMS-relay Micro-PoW (`H-3`, `P-17`).
pub const SMS_POW_DOMAIN: &str = "cellfall.sms.pow.v1";

/// Number of words in a `96-bit` (`12-byte`) salted memory-hard Captive-Portal transfer/pairing phrase (`A-03`).
pub const TRANSFER_PHRASE_WORDS: usize = 12;

/// Number of words in a lossless `264-bit` (`256-bit` master seed + `8-bit` BLAKE3 checksum) 1:1 recovery phrase (`P2-33`, `M-03`).
pub const RECOVERY_PHRASE_24_WORDS: usize = 24;

/// Memory-hard `#![no_std]` Balloon-style mixing parameters (`32 KiB` = `1024 x 32B` blocks, `8` passes = `8,192` dependent mixes).
const BALLOON_BLOCKS: usize = 1024;
const BALLOON_PASSES: u32 = 8;

/// 3-tier offline contact verification badge displayed in native & captive-portal UIs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TrustTier {
    /// Out-of-band QR scan, BLE tap, or confirmed personal safety phrase.
    VerifiedDirect,
    /// Validated offline against a pre-outage signed `PhoneAttestationCert`.
    VerifiedAttested,
    /// Unverified mid-outage newcomer or Captive-Portal alias (amber UI warning).
    UnverifiedEmergency,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    InvalidPublicKey,
    SignatureVerificationFailed,
    HopChainVerificationFailed,
    AeadDecryptionFailed,
    CertificateExpired,
    ReplayOrStaleMessage,
    PhoneMismatch,
    InvalidSeedPhrase,
    MalformedEnvelope,
    InsufficientProofOfWork,
}

/// `#![no_std]` Balloon-style memory-hard KDF (`A-03`, `A-04`, `P2-39`) parameterized by block count and passes.
pub fn balloon_kdf_params(
    blocks: usize,
    passes: u32,
    domain: &[u8],
    salt: &[u8],
    secret: &[u8],
) -> [u8; 32] {
    let n_blocks = blocks.max(64);
    let mut buf = Vec::with_capacity(n_blocks);
    let mut counter = 0u32;

    // 1. Expand phase
    let mut h0 = blake3::Hasher::new();
    h0.update(domain);
    h0.update(&counter.to_le_bytes());
    h0.update(salt);
    h0.update(secret);
    buf.push(*h0.finalize().as_bytes());
    counter += 1;

    for i in 1..n_blocks {
        let mut h = blake3::Hasher::new();
        h.update(domain);
        h.update(&counter.to_le_bytes());
        h.update(&buf[i - 1]);
        buf.push(*h.finalize().as_bytes());
        counter += 1;
    }

    // 2. Data-dependent random-access mixing passes
    for pass in 0..passes {
        for i in 0..n_blocks {
            let prev = buf[(i + n_blocks - 1) % n_blocks];
            let dep_idx = (u32::from_le_bytes([prev[0], prev[1], prev[2], prev[3]]) as usize
                ^ ((pass as usize) * 131 + i * 17))
                % n_blocks;
            let other = buf[dep_idx];

            let mut hm = blake3::Hasher::new();
            hm.update(&counter.to_le_bytes());
            hm.update(salt);
            hm.update(&prev);
            hm.update(&buf[i]);
            hm.update(&other);
            buf[i] = *hm.finalize().as_bytes();
            counter = counter.wrapping_add(1);
        }
    }

    buf[n_blocks - 1]
}

/// `#![no_std]` Balloon-style `32 KiB` memory-hard KDF (`A-03`) for 96-bit 12-word transfer phrases.
pub fn balloon_kdf_32k(domain: &[u8], salt: &[u8], secret: &[u8]) -> [u8; 32] {
    balloon_kdf_params(BALLOON_BLOCKS, BALLOON_PASSES, domain, salt, secret)
}

/// Node cryptographic identity (`Ed25519` signing + `X25519` Diffie-Hellman) derived from a 32B CSPRNG seed.
#[derive(Clone)]
pub struct IdentityKeypair {
    master_seed: [u8; 32],
    signing_key: SigningKey,
    dh_secret: StaticSecret,
    dh_public: X25519PublicKey,
    destination_id: DestinationId,
}

/// L-09: the `256-bit` master seed is wiped on drop; `SigningKey` and `StaticSecret` zeroize themselves
/// through the dalek `zeroize` features enabled in the workspace manifest.
impl Drop for IdentityKeypair {
    fn drop(&mut self) {
        self.master_seed.zeroize();
    }
}

impl IdentityKeypair {
    pub fn from_seed_ref(master_seed: &[u8; 32]) -> Self {
        let mut sign_seed = blake3::derive_key("cellfall.identity.ed25519.v1", master_seed);
        let mut dh_seed = blake3::derive_key("cellfall.identity.x25519.v1", master_seed);

        let signing_key = SigningKey::from_bytes(&sign_seed);
        let verifying_key = signing_key.verifying_key();
        let dh_secret = StaticSecret::from(dh_seed);
        // L-09: wipe the derived key-seed temporaries once the dalek keys own the material.
        sign_seed.zeroize();
        dh_seed.zeroize();
        let dh_public = X25519PublicKey::from(&dh_secret);
        let destination_id =
            compute_destination_id(&verifying_key.to_bytes(), dh_public.as_bytes());

        Self {
            master_seed: *master_seed,
            signing_key,
            dh_secret,
            dh_public,
            destination_id,
        }
    }

    pub fn from_seed(mut master_seed: [u8; 32]) -> Self {
        let kp = Self::from_seed_ref(&master_seed);
        master_seed.zeroize();
        kp
    }

    /// Encodes `12` random bytes (`96 bits` of entropy, `bytes[0..4]` acting as embedded 4-byte domain salt)
    /// into a `12-word` Captive-Portal transfer/backup phrase (`A-03`).
    pub fn encode_transfer_phrase(entropy_12b: &[u8; TRANSFER_PHRASE_WORDS]) -> String {
        let mut s = String::with_capacity(84);
        for (i, &b) in entropy_12b.iter().enumerate() {
            if i > 0 {
                s.push('-');
            }
            s.push_str(EMERGENCY_WORDLIST[b as usize]);
        }
        s
    }

    /// Stretches a `12-word` (`96-bit`) Captive-Portal transfer phrase using the `32 KiB` Balloon KDF
    /// with `indices[0..4]` passed as the salt input across all `12` phrase indices (`A-03`, `§4 #14`).
    pub fn from_transfer_phrase(phrase: &str) -> Result<Self, CryptoError> {
        let mut indices = [0u8; TRANSFER_PHRASE_WORDS];
        let mut count = 0usize;
        for token in phrase.split(|c: char| c.is_whitespace() || c == '-') {
            let trimmed = token.trim();
            if trimmed.is_empty() {
                continue;
            }
            if count >= TRANSFER_PHRASE_WORDS {
                return Err(CryptoError::InvalidSeedPhrase);
            }
            let lower = trimmed.to_ascii_lowercase();
            let idx = EMERGENCY_WORDLIST
                .iter()
                .position(|&w| w == lower)
                .ok_or(CryptoError::InvalidSeedPhrase)?;
            indices[count] = idx as u8;
            count += 1;
        }
        if count != TRANSFER_PHRASE_WORDS {
            return Err(CryptoError::InvalidSeedPhrase);
        }

        let per_phrase_salt = &indices[0..4];
        let seed = balloon_kdf_32k(b"cellfall.transferphrase.v2", per_phrase_salt, &indices);
        Ok(Self::from_seed(seed))
    }

    /// Encodes a `32-byte` (`256-bit`) master seed losslessly into a `24-word` (`24 x 11 = 264-bit`)
    /// recovery phrase (`256-bit` seed + `8-bit` `BLAKE3("cellfall.seed24.chk.v2" || seed)[0]` checksum, `P2-33`, `M-03`).
    pub fn encode_recovery_phrase_24(seed: &[u8; 32]) -> String {
        let mut h = blake3::Hasher::new();
        h.update(b"cellfall.seed24.chk.v2");
        h.update(seed);
        let chk = h.finalize().as_bytes()[0];

        let mut buf = [0u8; 33];
        buf[0..32].copy_from_slice(seed);
        buf[32] = chk;

        let mut out = String::with_capacity(192);
        for word_idx in 0..RECOVERY_PHRASE_24_WORDS {
            let bit_offset = word_idx * 11;
            let mut acc: u16 = 0;
            for b in 0..11 {
                let pos = bit_offset + b;
                let byte_val = buf[pos >> 3];
                let bit_val = (byte_val >> (7 - (pos & 7))) & 1;
                acc = (acc << 1) | (bit_val as u16);
            }
            if word_idx > 0 {
                out.push('-');
            }
            out.push_str(RECOVERY_WORDLIST_2048[(acc & 0x07FF) as usize]);
        }
        buf.fill(0);
        out
    }

    /// Decodes and verifies a `24-word` (`264-bit`) recovery phrase back into the exact `32-byte` (`256-bit`) master seed (`1:1`).
    pub fn decode_recovery_phrase_24(phrase: &str) -> Result<[u8; 32], CryptoError> {
        let mut indices = [0u16; RECOVERY_PHRASE_24_WORDS];
        let mut count = 0usize;
        for token in phrase.split(|c: char| c.is_whitespace() || c == '-') {
            let trimmed = token.trim();
            if trimmed.is_empty() {
                continue;
            }
            if count >= RECOVERY_PHRASE_24_WORDS {
                return Err(CryptoError::InvalidSeedPhrase);
            }
            let lower = trimmed.to_ascii_lowercase();
            let idx = RECOVERY_WORDLIST_2048
                .binary_search(&lower.as_str())
                .map_err(|_| CryptoError::InvalidSeedPhrase)?;
            indices[count] = idx as u16;
            count += 1;
        }
        if count != RECOVERY_PHRASE_24_WORDS {
            return Err(CryptoError::InvalidSeedPhrase);
        }

        let mut buf = [0u8; 33];
        for (word_idx, &val) in indices.iter().enumerate() {
            let bit_offset = word_idx * 11;
            for b in 0..11 {
                let bit_val = ((val >> (10 - b)) & 1) as u8;
                let pos = bit_offset + b;
                buf[pos >> 3] |= bit_val << (7 - (pos & 7));
            }
        }
        indices.fill(0);

        let mut seed = [0u8; 32];
        seed.copy_from_slice(&buf[0..32]);
        let actual_chk = buf[32];
        buf.fill(0);

        let mut h = blake3::Hasher::new();
        h.update(b"cellfall.seed24.chk.v2");
        h.update(&seed);
        let expected_chk = h.finalize().as_bytes()[0];

        if actual_chk.ct_eq(&expected_chk).unwrap_u8() != 1 {
            seed.fill(0);
            return Err(CryptoError::InvalidSeedPhrase);
        }
        Ok(seed)
    }

    /// Exports this identity's exact `256-bit` master seed as a lossless 24-word recovery phrase (`1:1`).
    pub fn to_recovery_phrase_24(&self) -> String {
        Self::encode_recovery_phrase_24(&self.master_seed)
    }

    /// Restores an `IdentityKeypair` `1:1` from a 24-word (`256-bit` + `8-bit` BLAKE3 checksum) recovery phrase.
    pub fn from_recovery_phrase_24(phrase: &str) -> Result<Self, CryptoError> {
        let seed = Self::decode_recovery_phrase_24(phrase)?;
        Ok(Self::from_seed(seed))
    }

    pub const fn master_seed(&self) -> &[u8; 32] {
        &self.master_seed
    }

    pub const fn destination_id(&self) -> DestinationId {
        self.destination_id
    }

    pub fn ed25519_public_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn x25519_public_bytes(&self) -> [u8; 32] {
        *self.dh_public.as_bytes()
    }

    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.signing_key.sign(msg).to_bytes()
    }
}

pub fn compute_destination_id(ed25519_pub: &[u8; 32], x25519_pub: &[u8; 32]) -> DestinationId {
    let mut h = blake3::Hasher::new();
    h.update(b"cellfall.dest.v1");
    h.update(ed25519_pub);
    h.update(x25519_pub);
    let digest = h.finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest.as_bytes()[..16]);
    DestinationId(id)
}

/// Signed discovery `ANNOUNCE` payload (`<= 168 bytes`, `+ 4B PoW <= 172 B` single `Wire v2` LoRa payload)
/// carrying both a monotonic `announce_seq` and an 8-byte SEAD per-hop BLAKE3 hash-chain commitment
/// (`hop_anchor` signed, `hop_token` advanced one step per hop) to defeat hop-count reduction/replay (`B-08`, `P2-14`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnouncePayload {
    pub ed25519_pub: [u8; 32],
    pub x25519_pub: [u8; 32],
    pub capabilities: u8,
    pub announce_seq: u32,
    pub timestamp_s: u32,
    pub hop_anchor: [u8; 8],
    pub alias: String,
    pub signature: [u8; 64],
    pub hop_token: [u8; 8],
}

impl AnnouncePayload {
    pub const CAP_REPEATER: u8 = 1 << 0;
    pub const CAP_DTN_MAILBOX: u8 = 1 << 1;
    pub const CAP_CAPTIVE_PORTAL: u8 = 1 << 2;
    pub const CAP_GATEWAY_SMS: u8 = 1 << 3;
    pub const CAP_HIGH_BW: u8 = 1 << 4;

    pub const MAX_ALIAS_BYTES: usize = 14;
    pub const MAX_HOP_CHAIN_DEPTH: u8 = 15;

    pub fn step_hop_token(
        source: DestinationId,
        announce_seq: u32,
        token: &[u8; 8],
    ) -> [u8; 8] {
        let mut h = blake3::Hasher::new();
        h.update(b"cellfall.hopchain.step.v2");
        h.update(&source.0);
        h.update(&announce_seq.to_be_bytes());
        h.update(token);
        let d = h.finalize();
        let mut out = [0u8; 8];
        out.copy_from_slice(&d.as_bytes()[..8]);
        out
    }

    pub fn sign_new(
        id: &IdentityKeypair,
        capabilities: u8,
        announce_seq: u32,
        timestamp_s: u32,
        alias: &str,
    ) -> Self {
        let sanitized_alias = sanitize_mesh_text(alias, Self::MAX_ALIAS_BYTES);
        let clean_alias = sanitized_alias.as_str();
        let ed25519_pub = id.ed25519_public_bytes();
        let x25519_pub = id.x25519_public_bytes();
        let source = id.destination_id();

        let mut seed_h = blake3::Hasher::new();
        seed_h.update(b"cellfall.hopchain.seed.v2");
        seed_h.update(&id.master_seed);
        seed_h.update(&announce_seq.to_be_bytes());
        seed_h.update(&timestamp_s.to_be_bytes());
        let seed_d = seed_h.finalize();
        let mut hop_token = [0u8; 8];
        hop_token.copy_from_slice(&seed_d.as_bytes()[..8]);

        let mut hop_anchor = hop_token;
        for _ in 0..Self::MAX_HOP_CHAIN_DEPTH {
            hop_anchor = Self::step_hop_token(source, announce_seq, &hop_anchor);
        }

        let body = Self::signing_body(
            &ed25519_pub,
            &x25519_pub,
            capabilities,
            announce_seq,
            timestamp_s,
            &hop_anchor,
            clean_alias,
        );
        let signature = id.sign(&body);

        Self {
            ed25519_pub,
            x25519_pub,
            capabilities,
            announce_seq,
            timestamp_s,
            hop_anchor,
            alias: sanitized_alias,
            signature,
            hop_token,
        }
    }

    fn signing_body(
        ed25519_pub: &[u8; 32],
        x25519_pub: &[u8; 32],
        capabilities: u8,
        announce_seq: u32,
        timestamp_s: u32,
        hop_anchor: &[u8; 8],
        alias: &str,
    ) -> Vec<u8> {
        let ab = alias.as_bytes();
        let mut v = Vec::with_capacity(32 + 32 + 1 + 4 + 4 + 8 + 1 + ab.len() + 19);
        v.extend_from_slice(b"cellfall.announce2b");
        v.extend_from_slice(ed25519_pub);
        v.extend_from_slice(x25519_pub);
        v.push(capabilities);
        v.extend_from_slice(&announce_seq.to_be_bytes());
        v.extend_from_slice(&timestamp_s.to_be_bytes());
        v.extend_from_slice(hop_anchor);
        v.push(ab.len() as u8);
        v.extend_from_slice(ab);
        v
    }

    /// 128-bit BLAKE3 digest over the full signed tuple `(ed25519_pub, x25519_pub, capabilities, announce_seq, timestamp_s, hop_anchor, alias, signature)`
    /// allowing constrained routers to skip redundant `Ed25519` scalar multiplications when the identical already-verified
    /// `Announce` arrives over an alternate multi-hop path (verifying only the SEAD `hop_token -> hop_anchor` chain).
    pub fn verified_tuple_digest(&self) -> [u8; 16] {
        let mut h = blake3::Hasher::new();
        h.update(b"cellfall.ann.tuple.v2");
        h.update(&self.ed25519_pub);
        h.update(&self.x25519_pub);
        h.update(&[self.capabilities]);
        h.update(&self.announce_seq.to_be_bytes());
        h.update(&self.timestamp_s.to_be_bytes());
        h.update(&self.hop_anchor);
        h.update(&(self.alias.len() as u8).to_be_bytes());
        h.update(self.alias.as_bytes());
        h.update(&self.signature);
        let mut out = [0u8; 16];
        out.copy_from_slice(&h.finalize().as_bytes()[..16]);
        out
    }

    /// Verifies strictly the SEAD per-hop hash chain `hop_token -> hop_anchor` in `(15 - hop_count)` steps (`P2-14`).
    pub fn verify_sead_chain_only(
        &self,
        claimed_source: DestinationId,
        hop_count: u8,
    ) -> Result<(), CryptoError> {
        if hop_count > Self::MAX_HOP_CHAIN_DEPTH {
            return Err(CryptoError::HopChainVerificationFailed);
        }
        let remaining_steps = Self::MAX_HOP_CHAIN_DEPTH - hop_count;
        let mut cur = self.hop_token;
        for _ in 0..remaining_steps {
            cur = Self::step_hop_token(claimed_source, self.announce_seq, &cur);
        }
        if cur.ct_eq(&self.hop_anchor).unwrap_u8() != 1 {
            return Err(CryptoError::HopChainVerificationFailed);
        }
        Ok(())
    }

    /// Verifies `Ed25519` signature AND verifies that `hop_token` hashes in `(15 - hop_count)` steps to `hop_anchor` (`P2-14`).
    pub fn verify_at_hop(
        &self,
        claimed_source: DestinationId,
        hop_count: u8,
    ) -> Result<(), CryptoError> {
        if hop_count > Self::MAX_HOP_CHAIN_DEPTH {
            return Err(CryptoError::HopChainVerificationFailed);
        }
        if !validate_safe_mesh_text(&self.alias) {
            return Err(CryptoError::MalformedEnvelope);
        }
        let derived = compute_destination_id(&self.ed25519_pub, &self.x25519_pub);
        if derived != claimed_source {
            return Err(CryptoError::InvalidPublicKey);
        }
        let vk = VerifyingKey::from_bytes(&self.ed25519_pub)
            .map_err(|_| CryptoError::InvalidPublicKey)?;
        let sig = Signature::from_bytes(&self.signature);
        let body = Self::signing_body(
            &self.ed25519_pub,
            &self.x25519_pub,
            self.capabilities,
            self.announce_seq,
            self.timestamp_s,
            &self.hop_anchor,
            &self.alias,
        );
        vk.verify_strict(&body, &sig)
            .map_err(|_| CryptoError::SignatureVerificationFailed)?;

        self.verify_sead_chain_only(claimed_source, hop_count)
    }

    pub fn verify(&self, claimed_source: DestinationId) -> Result<(), CryptoError> {
        self.verify_at_hop(claimed_source, 0)
    }

    /// Advances the trailing 8-byte `hop_token` inside an encoded `Announce` `WireFrame` in-place
    /// while preserving any trailing 4-byte `HAS_POW` nonce.
    pub fn advance_wire_hop_token(
        frame: &mut crate::wire::WireFrame,
        source: DestinationId,
        announce_seq: u32,
    ) -> bool {
        let body_end = if frame.header.flags.contains(crate::wire::FrameFlags::HAS_POW) {
            if frame.payload.len() < 12 {
                return false;
            }
            frame.payload.len() - 4
        } else {
            if frame.payload.len() < 8 {
                return false;
            }
            frame.payload.len()
        };
        let mut cur = [0u8; 8];
        cur.copy_from_slice(&frame.payload[body_end - 8..body_end]);
        let next = Self::step_hop_token(source, announce_seq, &cur);
        frame.payload[body_end - 8..body_end].copy_from_slice(&next);
        true
    }

    pub fn encode(&self) -> Vec<u8> {
        let ab = self.alias.as_bytes();
        let mut out = Vec::with_capacity(82 + ab.len() + 64 + 8);
        out.extend_from_slice(&self.ed25519_pub);
        out.extend_from_slice(&self.x25519_pub);
        out.push(self.capabilities);
        out.extend_from_slice(&self.announce_seq.to_be_bytes());
        out.extend_from_slice(&self.timestamp_s.to_be_bytes());
        out.extend_from_slice(&self.hop_anchor);
        out.push(ab.len() as u8);
        out.extend_from_slice(ab);
        out.extend_from_slice(&self.signature);
        out.extend_from_slice(&self.hop_token);
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() < 82 + 64 + 8 {
            return Err(WireError::MalformedPayload);
        }
        let mut ed25519_pub = [0u8; 32];
        ed25519_pub.copy_from_slice(&buf[0..32]);
        let mut x25519_pub = [0u8; 32];
        x25519_pub.copy_from_slice(&buf[32..64]);
        let capabilities = buf[64];
        let announce_seq = u32::from_be_bytes([buf[65], buf[66], buf[67], buf[68]]);
        let timestamp_s = u32::from_be_bytes([buf[69], buf[70], buf[71], buf[72]]);
        let mut hop_anchor = [0u8; 8];
        hop_anchor.copy_from_slice(&buf[73..81]);
        let alias_len = buf[81] as usize;
        if alias_len > Self::MAX_ALIAS_BYTES || buf.len() != 82 + alias_len + 64 + 8 {
            return Err(WireError::MalformedPayload);
        }
        let alias_str = core::str::from_utf8(&buf[82..82 + alias_len])
            .map_err(|_| WireError::MalformedPayload)?;
        if !validate_safe_mesh_text(alias_str) {
            return Err(WireError::MalformedPayload);
        }
        let sig_start = 82 + alias_len;
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&buf[sig_start..sig_start + 64]);
        let mut hop_token = [0u8; 8];
        hop_token.copy_from_slice(&buf[sig_start + 64..sig_start + 72]);
        Ok(Self {
            ed25519_pub,
            x25519_pub,
            capabilities,
            announce_seq,
            timestamp_s,
            hop_anchor,
            alias: String::from(alias_str),
            signature,
            hop_token,
        })
    }
}

/// Ed25519 domain separator for the strictly 1-hop neighbor challenge (`C-1`, `N-5`, `P-03`).
pub const NEIGHBOR_CHALLENGE_DOMAIN: &[u8; 20] = b"cellfall.nbr.chal.v2";
/// Ed25519 domain separator for the strictly 1-hop neighbor response (`C-1`, `P-03`).
pub const NEIGHBOR_RESPONSE_DOMAIN: &[u8; 20] = b"cellfall.nbr.resp.v2";
/// Micro-PoW bits carried by every `NeighborChallenge` whenever the router enforces PoW (`N-5`).
/// Fixed at `8` bits so a battery MCU answers inside the challenge round-trip window.
pub const NEIGHBOR_CHALLENGE_POW_BITS: u8 = 8;

/// Self-authenticating strictly 1-hop `148-byte` neighbor proximity challenge (`C-1`, `N-5`, `P-03`).
///
/// Wire budget: `48 B` header `+ 148 B` payload `+ 4 B` Micro-PoW `= 200 B <= 220 B` LoRa MTU.
/// `challenger_id` is `frame.header.source` and `target_id` is `frame.header.destination`; both are
/// bound into the Ed25519 signing body
/// `"cellfall.nbr.chal.v2" || nonce || challenger_id || target_id || timestamp_s` (`72 B`), and
/// `compute_destination_id(ed25519_pub, x25519_pub)` must equal `challenger_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeighborChallengePayload {
    pub nonce: [u8; 16],
    pub timestamp_s: u32,
    pub ed25519_pub: [u8; 32],
    pub x25519_pub: [u8; 32],
    pub signature: [u8; 64],
}

impl NeighborChallengePayload {
    pub const LEN: usize = 16 + 4 + 32 + 32 + 64; // 148 bytes
    pub const SIGNING_BODY_LEN: usize = 20 + 16 + 16 + 16 + 4; // 72 bytes

    pub fn signing_body(
        nonce: &[u8; 16],
        challenger_id: DestinationId,
        target_id: DestinationId,
        timestamp_s: u32,
    ) -> [u8; Self::SIGNING_BODY_LEN] {
        let mut out = [0u8; Self::SIGNING_BODY_LEN];
        out[0..20].copy_from_slice(NEIGHBOR_CHALLENGE_DOMAIN);
        out[20..36].copy_from_slice(nonce);
        out[36..52].copy_from_slice(&challenger_id.0);
        out[52..68].copy_from_slice(&target_id.0);
        out[68..72].copy_from_slice(&timestamp_s.to_be_bytes());
        out
    }

    /// Signs a fresh challenge from `challenger` to `target_id`.
    pub fn sign_new(
        challenger: &IdentityKeypair,
        nonce: [u8; 16],
        target_id: DestinationId,
        timestamp_s: u32,
    ) -> Self {
        let body = Self::signing_body(&nonce, challenger.destination_id(), target_id, timestamp_s);
        Self {
            nonce,
            timestamp_s,
            ed25519_pub: challenger.ed25519_public_bytes(),
            x25519_pub: challenger.x25519_public_bytes(),
            signature: challenger.sign(&body),
        }
    }

    /// `DestinationId` derived from the embedded key pair.
    pub fn challenger_id(&self) -> DestinationId {
        compute_destination_id(&self.ed25519_pub, &self.x25519_pub)
    }

    /// Verifies key binding (`derived id == header.source`) and the Ed25519 signature over the
    /// header-carried `(challenger_id, target_id)` pair.
    pub fn verify(
        &self,
        header_source: DestinationId,
        header_destination: DestinationId,
    ) -> Result<(), CryptoError> {
        if self.challenger_id().0.ct_eq(&header_source.0).unwrap_u8() != 1 {
            return Err(CryptoError::InvalidPublicKey);
        }
        let vk = VerifyingKey::from_bytes(&self.ed25519_pub)
            .map_err(|_| CryptoError::InvalidPublicKey)?;
        let sig = Signature::from_bytes(&self.signature);
        let body =
            Self::signing_body(&self.nonce, header_source, header_destination, self.timestamp_s);
        vk.verify_strict(&body, &sig)
            .map_err(|_| CryptoError::SignatureVerificationFailed)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::LEN);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.timestamp_s.to_be_bytes());
        out.extend_from_slice(&self.ed25519_pub);
        out.extend_from_slice(&self.x25519_pub);
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() != Self::LEN {
            return Err(WireError::MalformedPayload);
        }
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&buf[0..16]);
        let timestamp_s = u32::from_be_bytes([buf[16], buf[17], buf[18], buf[19]]);
        let mut ed25519_pub = [0u8; 32];
        ed25519_pub.copy_from_slice(&buf[20..52]);
        let mut x25519_pub = [0u8; 32];
        x25519_pub.copy_from_slice(&buf[52..84]);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&buf[84..148]);
        Ok(Self {
            nonce,
            timestamp_s,
            ed25519_pub,
            x25519_pub,
            signature,
        })
    }
}

/// Strictly 1-hop `164-byte` Ed25519-signed neighbor proximity response (`48 + 164 = 212 B <= 220 B` LoRa MTU).
///
/// Signing body (`72 B`): `"cellfall.nbr.resp.v2" || nonce || challenger_id || responder_id || rx_timestamp_s`,
/// where `responder_id` is `frame.header.source` of the response (`C-1`, `P-03`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeighborResponsePayload {
    pub nonce: [u8; 16],
    pub challenger_id: DestinationId,
    pub rx_timestamp_s: u32,
    pub ed25519_pub: [u8; 32],
    pub x25519_pub: [u8; 32],
    pub signature: [u8; 64],
}

impl NeighborResponsePayload {
    pub const LEN: usize = 16 + 16 + 4 + 32 + 32 + 64; // 164 bytes
    pub const SIGNING_BODY_LEN: usize = 20 + 16 + 16 + 16 + 4; // 72 bytes

    pub fn signing_body(
        nonce: &[u8; 16],
        challenger_id: DestinationId,
        responder_id: DestinationId,
        rx_timestamp_s: u32,
    ) -> [u8; Self::SIGNING_BODY_LEN] {
        let mut out = [0u8; Self::SIGNING_BODY_LEN];
        out[0..20].copy_from_slice(NEIGHBOR_RESPONSE_DOMAIN);
        out[20..36].copy_from_slice(nonce);
        out[36..52].copy_from_slice(&challenger_id.0);
        out[52..68].copy_from_slice(&responder_id.0);
        out[68..72].copy_from_slice(&rx_timestamp_s.to_be_bytes());
        out
    }

    pub fn sign_new(
        responder: &IdentityKeypair,
        nonce: &[u8; 16],
        challenger_id: DestinationId,
        rx_timestamp_s: u32,
    ) -> Self {
        let body = Self::signing_body(
            nonce,
            challenger_id,
            responder.destination_id(),
            rx_timestamp_s,
        );
        let signature = responder.sign(&body);
        Self {
            nonce: *nonce,
            challenger_id,
            rx_timestamp_s,
            ed25519_pub: responder.ed25519_public_bytes(),
            x25519_pub: responder.x25519_public_bytes(),
            signature,
        }
    }

    /// `expected_responder` is the response `frame.header.source`; it must equal the id derived from
    /// the embedded keys and is bound into the signing body.
    pub fn verify(
        &self,
        expected_responder: DestinationId,
        expected_nonce: &[u8; 16],
        local_challenger: DestinationId,
    ) -> Result<(), CryptoError> {
        if self.nonce.ct_eq(expected_nonce).unwrap_u8() != 1
            || self.challenger_id.0.ct_eq(&local_challenger.0).unwrap_u8() != 1
        {
            return Err(CryptoError::SignatureVerificationFailed);
        }
        let derived = compute_destination_id(&self.ed25519_pub, &self.x25519_pub);
        if derived.0.ct_eq(&expected_responder.0).unwrap_u8() != 1 {
            return Err(CryptoError::InvalidPublicKey);
        }
        let vk = VerifyingKey::from_bytes(&self.ed25519_pub)
            .map_err(|_| CryptoError::InvalidPublicKey)?;
        let sig = Signature::from_bytes(&self.signature);
        let body = Self::signing_body(
            &self.nonce,
            self.challenger_id,
            expected_responder,
            self.rx_timestamp_s,
        );
        vk.verify_strict(&body, &sig)
            .map_err(|_| CryptoError::SignatureVerificationFailed)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::LEN);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.challenger_id.0);
        out.extend_from_slice(&self.rx_timestamp_s.to_be_bytes());
        out.extend_from_slice(&self.ed25519_pub);
        out.extend_from_slice(&self.x25519_pub);
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() != Self::LEN {
            return Err(WireError::MalformedPayload);
        }
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&buf[0..16]);
        let mut cid = [0u8; 16];
        cid.copy_from_slice(&buf[16..32]);
        let rx_timestamp_s = u32::from_be_bytes([buf[32], buf[33], buf[34], buf[35]]);
        let mut ed25519_pub = [0u8; 32];
        ed25519_pub.copy_from_slice(&buf[36..68]);
        let mut x25519_pub = [0u8; 32];
        x25519_pub.copy_from_slice(&buf[68..100]);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&buf[100..164]);
        Ok(Self {
            nonce,
            challenger_id: DestinationId(cid),
            rx_timestamp_s,
            ed25519_pub,
            x25519_pub,
            signature,
        })
    }
}

/// WebSocket portal-client registration domain separator (`H-8`).
pub const WS_REGISTRATION_DOMAIN: &[u8; 18] = b"cellfall.ws.reg.v1";
/// Length of the gateway-issued registration challenge nonce (`H-8`).
pub const WS_REGISTRATION_NONCE_LEN: usize = 16;

/// `"cellfall.ws.reg.v1" || nonce_16b || dest_16b` (`50 B`) signed by a portal/phone client to prove it holds
/// the Ed25519 key behind the `DestinationId` it registers on the gateway WebSocket (`H-8`).
pub fn ws_registration_signing_body(
    nonce: &[u8; WS_REGISTRATION_NONCE_LEN],
    dest: &DestinationId,
) -> [u8; 50] {
    let mut out = [0u8; 50];
    out[0..18].copy_from_slice(WS_REGISTRATION_DOMAIN);
    out[18..34].copy_from_slice(nonce);
    out[34..50].copy_from_slice(&dest.0);
    out
}

impl IdentityKeypair {
    /// Signs the gateway WebSocket registration challenge for this identity's `DestinationId` (`H-8`).
    pub fn sign_ws_registration(&self, nonce: &[u8; WS_REGISTRATION_NONCE_LEN]) -> [u8; 64] {
        self.sign(&ws_registration_signing_body(nonce, &self.destination_id()))
    }
}

/// Verifies a WebSocket registration proof: `compute_destination_id(ed, x) == dest` and a strict Ed25519
/// signature over `ws_registration_signing_body(nonce, dest)` (`H-8`).
pub fn verify_ws_registration(
    dest: &DestinationId,
    ed25519_pub: &[u8; 32],
    x25519_pub: &[u8; 32],
    nonce: &[u8; WS_REGISTRATION_NONCE_LEN],
    signature: &[u8; 64],
) -> Result<(), CryptoError> {
    let derived = compute_destination_id(ed25519_pub, x25519_pub);
    if derived.0.ct_eq(&dest.0).unwrap_u8() != 1 {
        return Err(CryptoError::InvalidPublicKey);
    }
    let vk = VerifyingKey::from_bytes(ed25519_pub).map_err(|_| CryptoError::InvalidPublicKey)?;
    let sig = Signature::from_bytes(signature);
    vk.verify_strict(&ws_registration_signing_body(nonce, dest), &sig)
        .map_err(|_| CryptoError::SignatureVerificationFailed)
}

/// Hedged Dual-X25519 Authenticated End-to-End Encryption (`ephemeral-static || static-static`).
///
/// Overhead is `48 bytes` (`32B ephem_pub + 16B Poly1305 tag`).
/// - **Nonce-Misuse Hedging (`A-01`)**: Mixes `caller_entropy`, `sender.master_seed`, `recipient_pub`, `aad`,
///   and `BLAKE3(plaintext)` into the ephemeral X25519 secret scalar so even catastrophic caller RNG repetition
///   never reuses a `(ChaCha20 key, Poly1305 key, nonce)` tuple or leaks `ephem_secret`.
/// - **Explicit Sender & AAD Binding (`A-06`)**: Binds `(ephem_pub, sender_pub, recipient_pub, dh_es, dh_ss, aad)`
///   into the BLAKE3 XOF key schedule.
pub const AEAD_OVERHEAD: usize = 32 + 16;
pub const SIGNED_AEAD_OVERHEAD: usize = AEAD_OVERHEAD + 4 + 64;

pub fn seal_message(
    sender: &IdentityKeypair,
    recipient_x25519_pub: &[u8; 32],
    caller_entropy: [u8; 32],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let sender_pub = sender.x25519_public_bytes();
    // Constant-time reflection guard (`P2-L8`, `§4 #7`).
    if sender_pub.ct_eq(recipient_x25519_pub).unwrap_u8() == 1 {
        return Err(CryptoError::InvalidPublicKey);
    }
    let recipient_pk = X25519PublicKey::from(*recipient_x25519_pub);

    // Synthetic hedged ephemeral scalar prevents two-time-pad / Poly1305 reuse under faulty caller entropy (A-01).
    let mut hedge = blake3::Hasher::new();
    hedge.update(b"cellfall.hedged.ephem.v2");
    hedge.update(&caller_entropy);
    hedge.update(&sender.master_seed);
    hedge.update(&sender_pub);
    hedge.update(recipient_x25519_pub);
    hedge.update(aad);
    hedge.update(blake3::hash(plaintext).as_bytes());
    let hedged_scalar = *hedge.finalize().as_bytes();

    let ephem_secret = StaticSecret::from(hedged_scalar);
    let ephem_public = X25519PublicKey::from(&ephem_secret);

    let dh_es = ephem_secret.diffie_hellman(&recipient_pk);
    let dh_ss = sender.dh_secret.diffie_hellman(&recipient_pk);

    // Constant-time rejection of low-order / non-contributory X25519 points (`P2-L8`, `§4 #7`).
    let contrib = (dh_es.was_contributory() as u8) & (dh_ss.was_contributory() as u8);
    if contrib == 0 {
        return Err(CryptoError::InvalidPublicKey);
    }

    let (key_bytes, nonce_bytes) = derive_aead_key_nonce(
        ephem_public.as_bytes(),
        &sender_pub,
        recipient_x25519_pub,
        dh_es.as_bytes(),
        dh_ss.as_bytes(),
        aad,
    );

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key_bytes));
    let mut buffer = plaintext.to_vec();
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(&nonce_bytes), aad, &mut buffer)
        .map_err(|_| CryptoError::MalformedEnvelope)?;

    let mut out = Vec::with_capacity(AEAD_OVERHEAD + buffer.len());
    out.extend_from_slice(ephem_public.as_bytes());
    out.extend_from_slice(&buffer);
    out.extend_from_slice(tag.as_slice());
    Ok(out)
}

pub fn open_message(
    recipient: &IdentityKeypair,
    sender_x25519_pub: &[u8; 32],
    aad: &[u8],
    envelope: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if envelope.len() < AEAD_OVERHEAD {
        return Err(CryptoError::MalformedEnvelope);
    }
    let recipient_pub = recipient.x25519_public_bytes();
    if sender_x25519_pub.ct_eq(&recipient_pub).unwrap_u8() == 1 {
        return Err(CryptoError::InvalidPublicKey);
    }
    let mut ephem_bytes = [0u8; 32];
    ephem_bytes.copy_from_slice(&envelope[..32]);
    let ephem_pk = X25519PublicKey::from(ephem_bytes);
    let sender_pk = X25519PublicKey::from(*sender_x25519_pub);

    let dh_es = recipient.dh_secret.diffie_hellman(&ephem_pk);
    let dh_ss = recipient.dh_secret.diffie_hellman(&sender_pk);
    let contrib = (dh_es.was_contributory() as u8) & (dh_ss.was_contributory() as u8);
    if contrib == 0 {
        return Err(CryptoError::InvalidPublicKey);
    }

    let (key_bytes, nonce_bytes) = derive_aead_key_nonce(
        &ephem_bytes,
        sender_x25519_pub,
        &recipient_pub,
        dh_es.as_bytes(),
        dh_ss.as_bytes(),
        aad,
    );

    let ct_len = envelope.len() - AEAD_OVERHEAD;
    let mut buffer = envelope[32..32 + ct_len].to_vec();
    let tag = Tag::from_slice(&envelope[32 + ct_len..]);

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key_bytes));
    cipher
        .decrypt_in_place_detached(Nonce::from_slice(&nonce_bytes), aad, &mut buffer, tag)
        .map_err(|_| CryptoError::AeadDecryptionFailed)?;
    Ok(buffer)
}

/// KCI-resistant authenticated E2EE wrapper (`A-06`, `P2-42`) embedding `(timestamp_s: u32, ed25519_sig: [u8; 64])`
/// *inside* the encrypted AEAD payload so passive RF observers see zero cleartext signatures while
/// compromise of `recipient`'s static X25519 key cannot forge messages from `sender`.
pub fn seal_signed_message(
    sender: &IdentityKeypair,
    recipient_x25519_pub: &[u8; 32],
    caller_entropy: [u8; 32],
    aad: &[u8],
    timestamp_s: u32,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let sender_ed = sender.ed25519_public_bytes();
    let ts_bytes = timestamp_s.to_be_bytes();
    let mut transcript = Vec::with_capacity(22 + aad.len() + 68 + plaintext.len());
    transcript.extend_from_slice(b"cellfall.kci.inner.v2:");
    transcript.extend_from_slice(&(aad.len() as u16).to_be_bytes());
    transcript.extend_from_slice(aad);
    transcript.extend_from_slice(&sender_ed);
    transcript.extend_from_slice(recipient_x25519_pub);
    transcript.extend_from_slice(&ts_bytes);
    transcript.extend_from_slice(plaintext);
    let sig = sender.sign(&transcript);

    let mut inner = Vec::with_capacity(68 + plaintext.len());
    inner.extend_from_slice(&ts_bytes);
    inner.extend_from_slice(&sig);
    inner.extend_from_slice(plaintext);
    seal_message(sender, recipient_x25519_pub, caller_entropy, aad, &inner)
}

pub fn open_signed_message(
    recipient: &IdentityKeypair,
    sender_ed25519_pub: &[u8; 32],
    sender_x25519_pub: &[u8; 32],
    aad: &[u8],
    now_unix_s: Option<u32>,
    signed_envelope: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if signed_envelope.len() < SIGNED_AEAD_OVERHEAD {
        return Err(CryptoError::MalformedEnvelope);
    }
    let inner = open_message(recipient, sender_x25519_pub, aad, signed_envelope)?;
    if inner.len() < 68 {
        return Err(CryptoError::MalformedEnvelope);
    }
    let ts_s = u32::from_be_bytes([inner[0], inner[1], inner[2], inner[3]]);
    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(&inner[4..68]);
    let plaintext = &inner[68..];

    let vk = VerifyingKey::from_bytes(sender_ed25519_pub)
        .map_err(|_| CryptoError::InvalidPublicKey)?;
    let recip_pub = recipient.x25519_public_bytes();
    let mut transcript = Vec::with_capacity(22 + aad.len() + 68 + plaintext.len());
    transcript.extend_from_slice(b"cellfall.kci.inner.v2:");
    transcript.extend_from_slice(&(aad.len() as u16).to_be_bytes());
    transcript.extend_from_slice(aad);
    transcript.extend_from_slice(sender_ed25519_pub);
    transcript.extend_from_slice(&recip_pub);
    transcript.extend_from_slice(&inner[0..4]);
    transcript.extend_from_slice(plaintext);
    vk.verify_strict(&transcript, &Signature::from_bytes(&sig_bytes))
        .map_err(|_| CryptoError::SignatureVerificationFailed)?;

    if let Some(now) = now_unix_s {
        if now >= 1_700_000_000 && (ts_s < 1_700_000_000 || now.abs_diff(ts_s) > 86_400) {
            return Err(CryptoError::ReplayOrStaleMessage);
        }
    }
    Ok(plaintext.to_vec())
}

fn derive_aead_key_nonce(
    ephem_pub: &[u8; 32],
    sender_pub: &[u8; 32],
    recipient_pub: &[u8; 32],
    dh_es: &[u8; 32],
    dh_ss: &[u8; 32],
    aad: &[u8],
) -> ([u8; 32], [u8; 12]) {
    let mut h = blake3::Hasher::new();
    h.update(b"cellfall.aead.dual-x25519.v2");
    h.update(ephem_pub);
    h.update(sender_pub);
    h.update(recipient_pub);
    h.update(dh_es);
    h.update(dh_ss);
    h.update(&(aad.len() as u32).to_be_bytes());
    h.update(aad);
    let mut xof = h.finalize_xof();
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    xof.fill(&mut key);
    xof.fill(&mut nonce);
    (key, nonce)
}

/// Normalizes human phone strings (`"(503) 555-0199"` -> `b"+15035550199"`).
pub fn normalize_e164_phone(raw_phone: &str) -> Option<Vec<u8>> {
    let mut digits = Vec::with_capacity(16);
    let has_plus = raw_phone.trim_start().starts_with('+');
    for ch in raw_phone.chars() {
        if ch.is_ascii_digit() {
            digits.push(ch as u8);
        }
    }
    if digits.len() == 10 && !has_plus {
        let mut na = Vec::with_capacity(12);
        na.push(b'+');
        na.push(b'1');
        na.extend_from_slice(&digits);
        Some(na)
    } else if digits.len() >= 10 && digits.len() <= 15 {
        let mut intl = Vec::with_capacity(digits.len() + 1);
        intl.push(b'+');
        intl.extend_from_slice(&digits);
        Some(intl)
    } else {
        None
    }
}

/// Computes a salted `64 KiB x 32-pass` (`67,584` BLAKE3 hash invocations) data-dependent Balloon-style
/// memory-hard 16-byte pseudonymous commitment to an E.164 phone number (`A-04`, `P2-39`, `NEW-DOC-1`).
pub fn compute_salted_phone_commit(phone_salt: &[u8; 16], raw_phone: &str) -> Option<[u8; 16]> {
    let norm = normalize_e164_phone(raw_phone)?;
    let full = balloon_kdf_params(2048, 32, b"cellfall.e164.commit.v2", phone_salt, &norm);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    Some(out)
}

/// `164-byte` pre-outage signed certificate proving ownership of an E.164 phone number 100% offline,
/// using a random per-certificate 16-byte salt + `64 KiB x 32-pass` memory-hard commitment
/// (`compute_salted_phone_commit`, `A-04`, `A-07`, `P-14`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhoneAttestationCert {
    pub phone_salt: [u8; 16],
    pub phone_commit: [u8; 16],
    pub ed25519_pub: [u8; 32],
    pub x25519_pub: [u8; 32],
    pub issued_day: u16,
    pub expires_day: u16,
    pub issuer_sig: [u8; 64],
}

impl PhoneAttestationCert {
    pub const ENCODED_LEN: usize = 16 + 16 + 32 + 32 + 2 + 2 + 64; // 164 bytes (<= 172B v2 LoRa MTU!)

    pub fn issue_with_salt(
        issuer_root: &IdentityKeypair,
        phone_salt: [u8; 16],
        raw_phone: &str,
        subject_ed25519_pub: [u8; 32],
        subject_x25519_pub: [u8; 32],
        issued_day: u16,
        expires_day: u16,
    ) -> Option<Self> {
        if expires_day < issued_day {
            return None;
        }
        let phone_commit = compute_salted_phone_commit(&phone_salt, raw_phone)?;
        let body = Self::signing_body(
            &phone_salt,
            &phone_commit,
            &subject_ed25519_pub,
            &subject_x25519_pub,
            issued_day,
            expires_day,
        );
        let issuer_sig = issuer_root.sign(&body);
        Some(Self {
            phone_salt,
            phone_commit,
            ed25519_pub: subject_ed25519_pub,
            x25519_pub: subject_x25519_pub,
            issued_day,
            expires_day,
            issuer_sig,
        })
    }

    fn signing_body(
        phone_salt: &[u8; 16],
        phone_commit: &[u8; 16],
        ed25519_pub: &[u8; 32],
        x25519_pub: &[u8; 32],
        issued_day: u16,
        expires_day: u16,
    ) -> [u8; 120] {
        let mut b = [0u8; 120];
        b[0..20].copy_from_slice(b"cellfall.phonecert.2");
        b[20..36].copy_from_slice(phone_salt);
        b[36..52].copy_from_slice(phone_commit);
        b[52..84].copy_from_slice(ed25519_pub);
        b[84..116].copy_from_slice(x25519_pub);
        b[116..118].copy_from_slice(&issued_day.to_be_bytes());
        b[118..120].copy_from_slice(&expires_day.to_be_bytes());
        b
    }

    pub fn verify_offline(
        &self,
        trust_root_ed25519_pub: &[u8; 32],
        expected_phone: Option<&str>,
        current_day: u16,
    ) -> Result<DestinationId, CryptoError> {
        // Enforce both not-before (`issued_day`) and not-after (`expires_day`) bounds (A-07).
        if current_day < self.issued_day || current_day > self.expires_day {
            return Err(CryptoError::CertificateExpired);
        }
        if let Some(phone_str) = expected_phone {
            let target_commit = compute_salted_phone_commit(&self.phone_salt, phone_str)
                .ok_or(CryptoError::PhoneMismatch)?;
            if self.phone_commit.ct_eq(&target_commit).unwrap_u8() != 1 {
                return Err(CryptoError::PhoneMismatch);
            }
        }
        let root_vk = VerifyingKey::from_bytes(trust_root_ed25519_pub)
            .map_err(|_| CryptoError::InvalidPublicKey)?;
        let sig = Signature::from_bytes(&self.issuer_sig);
        let body = Self::signing_body(
            &self.phone_salt,
            &self.phone_commit,
            &self.ed25519_pub,
            &self.x25519_pub,
            self.issued_day,
            self.expires_day,
        );
        root_vk
            .verify_strict(&body, &sig)
            .map_err(|_| CryptoError::SignatureVerificationFailed)?;
        Ok(compute_destination_id(&self.ed25519_pub, &self.x25519_pub))
    }

    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[0..16].copy_from_slice(&self.phone_salt);
        out[16..32].copy_from_slice(&self.phone_commit);
        out[32..64].copy_from_slice(&self.ed25519_pub);
        out[64..96].copy_from_slice(&self.x25519_pub);
        out[96..98].copy_from_slice(&self.issued_day.to_be_bytes());
        out[98..100].copy_from_slice(&self.expires_day.to_be_bytes());
        out[100..164].copy_from_slice(&self.issuer_sig);
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() != Self::ENCODED_LEN {
            return Err(WireError::MalformedPayload);
        }
        let mut phone_salt = [0u8; 16];
        phone_salt.copy_from_slice(&buf[0..16]);
        let mut phone_commit = [0u8; 16];
        phone_commit.copy_from_slice(&buf[16..32]);
        let mut ed25519_pub = [0u8; 32];
        ed25519_pub.copy_from_slice(&buf[32..64]);
        let mut x25519_pub = [0u8; 32];
        x25519_pub.copy_from_slice(&buf[64..96]);
        let issued_day = u16::from_be_bytes([buf[96], buf[97]]);
        let expires_day = u16::from_be_bytes([buf[98], buf[99]]);
        let mut issuer_sig = [0u8; 64];
        issuer_sig.copy_from_slice(&buf[100..164]);
        Ok(Self {
            phone_salt,
            phone_commit,
            ed25519_pub,
            x25519_pub,
            issued_day,
            expires_day,
            issuer_sig,
        })
    }
}

/// Domain-separated, time-bounded signed official hazard bulletin (`A-09`, `B-10`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedBulletin {
    pub issued_unix_s: u32,
    pub expires_unix_s: u32,
    pub text: String,
    pub signature: [u8; 64],
}

impl SignedBulletin {
    pub const MAX_TEXT_BYTES: usize = 96; // 8 + 1 + 96 + 64 = 169B <= 172B v2 LoRa payload!

    pub fn sign_new(
        authority: &IdentityKeypair,
        issued_unix_s: u32,
        ttl_s: u32,
        raw_text: &str,
    ) -> Self {
        let mut len = raw_text.len().min(Self::MAX_TEXT_BYTES);
        while len > 0 && !raw_text.is_char_boundary(len) {
            len -= 1;
        }
        let clean = &raw_text[..len];
        let expires_unix_s = issued_unix_s.saturating_add(ttl_s);
        let body = Self::signing_body(issued_unix_s, expires_unix_s, clean);
        let signature = authority.sign(&body);
        Self {
            issued_unix_s,
            expires_unix_s,
            text: String::from(clean),
            signature,
        }
    }

    fn signing_body(issued_unix_s: u32, expires_unix_s: u32, text: &str) -> Vec<u8> {
        let tb = text.as_bytes();
        let mut v = Vec::with_capacity(20 + 8 + 1 + tb.len());
        v.extend_from_slice(b"cellfall.bulletin.v2");
        v.extend_from_slice(&issued_unix_s.to_be_bytes());
        v.extend_from_slice(&expires_unix_s.to_be_bytes());
        v.push(tb.len() as u8);
        v.extend_from_slice(tb);
        v
    }

    pub fn verify(
        &self,
        pinned_authority_ed25519: &[u8; 32],
        now_unix_s: u32,
    ) -> Result<(), CryptoError> {
        if now_unix_s < self.issued_unix_s || now_unix_s > self.expires_unix_s {
            return Err(CryptoError::CertificateExpired);
        }
        let vk = VerifyingKey::from_bytes(pinned_authority_ed25519)
            .map_err(|_| CryptoError::InvalidPublicKey)?;
        let body = Self::signing_body(self.issued_unix_s, self.expires_unix_s, &self.text);
        vk.verify_strict(&body, &Signature::from_bytes(&self.signature))
            .map_err(|_| CryptoError::SignatureVerificationFailed)
    }

    /// Verifies the `Ed25519` signature strictly (`verify_strict`, `NEW-CORE-3`) against a pinned authority
    /// key before evaluating timestamp validity (`NEW-GW-5`).
    pub fn verify_from_trusted(&self, pinned_authority_ed25519: &[u8; 32]) -> bool {
        let Ok(vk) = VerifyingKey::from_bytes(pinned_authority_ed25519) else {
            return false;
        };
        let body = Self::signing_body(self.issued_unix_s, self.expires_unix_s, &self.text);
        vk.verify_strict(&body, &Signature::from_bytes(&self.signature))
            .is_ok()
    }

    pub fn encode(&self) -> Vec<u8> {
        let tb = self.text.as_bytes();
        let mut out = Vec::with_capacity(9 + tb.len() + 64);
        out.extend_from_slice(&self.issued_unix_s.to_be_bytes());
        out.extend_from_slice(&self.expires_unix_s.to_be_bytes());
        out.push(tb.len() as u8);
        out.extend_from_slice(tb);
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() < 9 + 64 {
            return Err(WireError::MalformedPayload);
        }
        let issued_unix_s = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let expires_unix_s = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let text_len = buf[8] as usize;
        if text_len > Self::MAX_TEXT_BYTES || buf.len() != 9 + text_len + 64 {
            return Err(WireError::MalformedPayload);
        }
        let text = core::str::from_utf8(&buf[9..9 + text_len])
            .map_err(|_| WireError::MalformedPayload)?;
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&buf[9 + text_len..]);
        Ok(Self {
            issued_unix_s,
            expires_unix_s,
            text: String::from(text),
            signature,
        })
    }
}

/// Solves a leading-zero-bit `BLAKE3` micro-Proof-of-Work puzzle to gate unverified packets (`A-05`).
pub fn solve_micro_pow(context: &[u8], difficulty_bits: u8) -> u32 {
    if difficulty_bits == 0 {
        return 0;
    }
    let req = difficulty_bits as u32;
    let mut base = blake3::Hasher::new();
    base.update(b"cellfall.pow.v2");
    base.update(context);
    let mut nonce = 0u32;
    loop {
        let mut h = base.clone();
        h.update(&nonce.to_be_bytes());
        let digest = h.finalize();
        let bytes = digest.as_bytes();
        let word = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if word.leading_zeros() >= req {
            return nonce;
        }
        nonce = nonce.wrapping_add(1);
    }
}

pub fn verify_micro_pow(context: &[u8], nonce: u32, difficulty_bits: u8) -> bool {
    if difficulty_bits == 0 {
        return true;
    }
    let mut h = blake3::Hasher::new();
    h.update(b"cellfall.pow.v2");
    h.update(context);
    h.update(&nonce.to_be_bytes());
    let digest = h.finalize();
    let bytes = digest.as_bytes();
    let word = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    word.leading_zeros() >= difficulty_bits as u32
}

/// 256 distinct, easy-to-read emergency wordlist entries (`1 byte -> 1 word`).
pub const EMERGENCY_WORDLIST: [&str; 256] = [
    "acorn", "agate", "alder", "alpha", "amber", "anchor", "anvil", "apex",
    "apple", "april", "arbor", "arch", "argon", "arrow", "aspen", "atlas",
    "atom", "aurora", "autumn", "axiom", "azure", "badge", "baker", "balsa",
    "basalt", "basin", "beacon", "beech", "berry", "birch", "bison", "blade",
    "blaze", "bluff", "bolt", "boron", "bough", "bravo", "breeze", "brick",
    "bridge", "brook", "brush", "cabin", "cable", "cairn", "camel", "canal",
    "canyon", "carbon", "cargo", "cedar", "chalk", "charm", "chart", "chess",
    "chime", "cider", "cinder", "civic", "claim", "cliff", "cloak", "clock",
    "cloud", "clover", "coast", "cobalt", "comet", "copper", "coral", "cove",
    "crane", "crater", "creek", "crest", "crown", "crystal", "cypress", "daisy",
    "delta", "depot", "dune", "eagle", "earth", "ebony", "echo", "eddy",
    "elder", "ember", "enamel", "epoch", "equinox", "estuary", "ether", "falcon",
    "fathom", "fern", "ferry", "fiber", "field", "finch", "fjord", "flame",
    "flint", "flora", "flute", "focus", "forge", "fossil", "fount", "frost",
    "fable", "gable", "galaxy", "garnet", "gate", "gauge", "geyser", "glacier",
    "glade", "glass", "gleam", "glen", "globe", "granite", "grove", "guard",
    "harbor", "haven", "hawk", "hazel", "heath", "helix", "helm", "heron",
    "hill", "hollow", "horizon", "horn", "husky", "hydra", "ibis", "icicle",
    "igloo", "indigo", "inlet", "ionic", "iris", "iron", "island", "ivory",
    "jade", "jasper", "jetty", "juniper", "kayak", "keel", "kelp", "kestrel",
    "kiln", "knot", "lagoon", "lake", "lantern", "larch", "laser", "latch",
    "laurel", "lava", "ledge", "lemon", "lens", "lichen", "lilac", "linden",
    "linen", "lithium", "lodge", "lotus", "lunar", "lynx", "magnet", "maple",
    "marble", "marsh", "mason", "meadow", "mesa", "meteor", "mica", "mint",
    "mirror", "mist", "moat", "monarch", "moss", "mound", "myrtle", "nebula",
    "nectar", "nickel", "nimbus", "noble", "north", "nova", "nutmeg", "oasis",
    "oaken", "obsidian", "ocean", "ochre", "olive", "omega", "onyx", "opal",
    "orbit", "orchid", "oriole", "osprey", "otter", "oxide", "paddle", "palm",
    "panda", "paper", "parish", "park", "pebble", "pecan", "pelican", "petal",
    "pewter", "phoenix", "pier", "pilot", "pine", "pixel", "plain", "planet",
    "plaza", "plume", "pocket", "polar", "pond", "poplar", "portal", "prairie",
    "prism", "pulse", "pumice", "pylon", "quartz", "quiver", "radar", "radius",
];

#[cfg(test)]
mod tests {
    use super::*;

    fn kp(seed: u8) -> IdentityKeypair {
        IdentityKeypair::from_seed([seed; 32])
    }

    const TS: u32 = 1_765_000_000;

    #[test]
    fn neighbor_challenge_is_148_bytes_and_round_trips() {
        let challenger = kp(1);
        let target = kp(2);
        let chal =
            NeighborChallengePayload::sign_new(&challenger, [7u8; 16], target.destination_id(), TS);
        let enc = chal.encode();
        assert_eq!(NeighborChallengePayload::LEN, 148);
        assert_eq!(enc.len(), NeighborChallengePayload::LEN);
        let dec = NeighborChallengePayload::decode(&enc).expect("148 B challenge decodes");
        assert_eq!(dec, chal);
        assert_eq!(dec.challenger_id(), challenger.destination_id());
        assert!(NeighborChallengePayload::decode(&enc[..147]).is_err());
        let mut long = enc.clone();
        long.push(0);
        assert!(NeighborChallengePayload::decode(&long).is_err());
        // 48 B header + 148 B body + 4 B Micro-PoW = 200 B <= 220 B LoRa MTU.
        assert_eq!(
            crate::wire::HEADER_LEN + NeighborChallengePayload::LEN + 4,
            200
        );
        assert_eq!(NEIGHBOR_CHALLENGE_POW_BITS, 8);
    }

    #[test]
    fn neighbor_challenge_signing_body_layout_is_72_bytes() {
        let a = DestinationId([0xA1; 16]);
        let b = DestinationId([0xB2; 16]);
        let nonce = [0x33u8; 16];
        let body = NeighborChallengePayload::signing_body(&nonce, a, b, 0x0102_0304);
        assert_eq!(body.len(), NeighborChallengePayload::SIGNING_BODY_LEN);
        assert_eq!(body.len(), 72);
        assert_eq!(&body[0..20], NEIGHBOR_CHALLENGE_DOMAIN);
        assert_eq!(&body[20..36], &nonce);
        assert_eq!(&body[36..52], &a.0);
        assert_eq!(&body[52..68], &b.0);
        assert_eq!(&body[68..72], &0x0102_0304u32.to_be_bytes());
    }

    #[test]
    fn neighbor_challenge_verify_accepts_genuine_and_rejects_tamper_and_rebinding() {
        let challenger = kp(1);
        let target = kp(2);
        let other = kp(3);
        let src = challenger.destination_id();
        let dst = target.destination_id();
        let chal = NeighborChallengePayload::sign_new(&challenger, [9u8; 16], dst, TS);
        assert_eq!(chal.verify(src, dst), Ok(()));

        // Header destination differs from the signed target_id.
        assert_eq!(
            chal.verify(src, other.destination_id()),
            Err(CryptoError::SignatureVerificationFailed)
        );
        // Header source differs from the id derived from the embedded keys.
        assert_eq!(
            chal.verify(other.destination_id(), dst),
            Err(CryptoError::InvalidPublicKey)
        );

        let mut t = chal.clone();
        t.nonce[0] ^= 1;
        assert_eq!(
            t.verify(src, dst),
            Err(CryptoError::SignatureVerificationFailed)
        );

        let mut t = chal.clone();
        t.timestamp_s ^= 1;
        assert_eq!(
            t.verify(src, dst),
            Err(CryptoError::SignatureVerificationFailed)
        );

        let mut t = chal.clone();
        t.signature[10] ^= 1;
        assert_eq!(
            t.verify(src, dst),
            Err(CryptoError::SignatureVerificationFailed)
        );

        // Embedded keys replaced by another identity: binding holds for that identity, signature does not.
        let mut t = chal.clone();
        t.ed25519_pub = other.ed25519_public_bytes();
        t.x25519_pub = other.x25519_public_bytes();
        assert_eq!(
            t.verify(other.destination_id(), dst),
            Err(CryptoError::SignatureVerificationFailed)
        );

        // Only one of the two embedded keys replaced: derived id no longer matches the header source.
        let mut t = chal.clone();
        t.x25519_pub = other.x25519_public_bytes();
        assert_eq!(t.verify(src, dst), Err(CryptoError::InvalidPublicKey));
    }

    #[test]
    fn neighbor_challenge_and_response_signatures_are_domain_separated() {
        let id = kp(4);
        let me = id.destination_id();
        let nonce = [0x44u8; 16];
        // Bodies differ only in the 20 B domain prefix when the id/timestamp positions coincide.
        let c_body = NeighborChallengePayload::signing_body(&nonce, me, me, TS);
        let r_body = NeighborResponsePayload::signing_body(&nonce, me, me, TS);
        assert_eq!(&c_body[20..], &r_body[20..]);
        assert_ne!(&c_body[..20], &r_body[..20]);

        let chal = NeighborChallengePayload::sign_new(&id, nonce, me, TS);
        let forged = NeighborResponsePayload {
            nonce,
            challenger_id: me,
            rx_timestamp_s: TS,
            ed25519_pub: id.ed25519_public_bytes(),
            x25519_pub: id.x25519_public_bytes(),
            signature: chal.signature,
        };
        assert_eq!(
            forged.verify(me, &nonce, me),
            Err(CryptoError::SignatureVerificationFailed)
        );
    }

    #[test]
    fn neighbor_response_is_164_bytes_round_trips_and_binds_responder() {
        let challenger = kp(5);
        let responder = kp(6);
        let other = kp(7);
        let cid = challenger.destination_id();
        let rid = responder.destination_id();
        let nonce = [0x5Au8; 16];
        let resp = NeighborResponsePayload::sign_new(&responder, &nonce, cid, TS);

        let enc = resp.encode();
        assert_eq!(NeighborResponsePayload::LEN, 164);
        assert_eq!(enc.len(), NeighborResponsePayload::LEN);
        let dec = NeighborResponsePayload::decode(&enc).expect("164 B response decodes");
        assert_eq!(dec, resp);
        assert!(NeighborResponsePayload::decode(&enc[..163]).is_err());
        // 48 B header + 164 B body = 212 B <= 220 B LoRa MTU.
        assert_eq!(crate::wire::HEADER_LEN + NeighborResponsePayload::LEN, 212);
        assert_eq!(dec.verify(rid, &nonce, cid), Ok(()));

        let body = NeighborResponsePayload::signing_body(&nonce, cid, rid, TS);
        assert_eq!(body.len(), NeighborResponsePayload::SIGNING_BODY_LEN);
        assert_eq!(body.len(), 72);
        assert_eq!(&body[0..20], NEIGHBOR_RESPONSE_DOMAIN);
        assert_eq!(&body[20..36], &nonce);
        assert_eq!(&body[36..52], &cid.0);
        assert_eq!(&body[52..68], &rid.0);
        assert_eq!(&body[68..72], &TS.to_be_bytes());

        // Claimed under another header source: key binding fails.
        assert_eq!(
            resp.verify(other.destination_id(), &nonce, cid),
            Err(CryptoError::InvalidPublicKey)
        );
        // Re-labelled with another identity's keys: binding holds, responder_id in the body does not.
        let mut t = resp.clone();
        t.ed25519_pub = other.ed25519_public_bytes();
        t.x25519_pub = other.x25519_public_bytes();
        assert_eq!(
            t.verify(other.destination_id(), &nonce, cid),
            Err(CryptoError::SignatureVerificationFailed)
        );
        // Wrong nonce, wrong local challenger, tampered rx timestamp, tampered signature.
        assert_eq!(
            resp.verify(rid, &[0u8; 16], cid),
            Err(CryptoError::SignatureVerificationFailed)
        );
        assert_eq!(
            resp.verify(rid, &nonce, other.destination_id()),
            Err(CryptoError::SignatureVerificationFailed)
        );
        let mut t = resp.clone();
        t.rx_timestamp_s = t.rx_timestamp_s.wrapping_add(1);
        assert_eq!(
            t.verify(rid, &nonce, cid),
            Err(CryptoError::SignatureVerificationFailed)
        );
        let mut t = resp.clone();
        t.signature[40] ^= 1;
        assert_eq!(
            t.verify(rid, &nonce, cid),
            Err(CryptoError::SignatureVerificationFailed)
        );
    }

    #[test]
    fn ws_registration_verifies_and_rejects_wrong_nonce_dest_keys_or_signature() {
        let id = kp(8);
        let other = kp(9);
        let nonce = [0x11u8; WS_REGISTRATION_NONCE_LEN];
        let dest = id.destination_id();
        let ed = id.ed25519_public_bytes();
        let x = id.x25519_public_bytes();
        let sig = id.sign_ws_registration(&nonce);
        assert_eq!(verify_ws_registration(&dest, &ed, &x, &nonce, &sig), Ok(()));

        let body = ws_registration_signing_body(&nonce, &dest);
        assert_eq!(body.len(), 50);
        assert_eq!(&body[0..18], WS_REGISTRATION_DOMAIN);
        assert_eq!(&body[18..34], &nonce);
        assert_eq!(&body[34..50], &dest.0);

        let wrong_nonce = [0x12u8; WS_REGISTRATION_NONCE_LEN];
        assert_eq!(
            verify_ws_registration(&dest, &ed, &x, &wrong_nonce, &sig),
            Err(CryptoError::SignatureVerificationFailed)
        );
        assert_eq!(
            verify_ws_registration(&other.destination_id(), &ed, &x, &nonce, &sig),
            Err(CryptoError::InvalidPublicKey)
        );
        assert_eq!(
            verify_ws_registration(&dest, &ed, &other.x25519_public_bytes(), &nonce, &sig),
            Err(CryptoError::InvalidPublicKey)
        );
        assert_eq!(
            verify_ws_registration(
                &other.destination_id(),
                &other.ed25519_public_bytes(),
                &other.x25519_public_bytes(),
                &nonce,
                &sig
            ),
            Err(CryptoError::SignatureVerificationFailed)
        );
        let mut bad = sig;
        bad[5] ^= 1;
        assert_eq!(
            verify_ws_registration(&dest, &ed, &x, &nonce, &bad),
            Err(CryptoError::SignatureVerificationFailed)
        );
    }
}
