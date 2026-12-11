use alloc::string::String;
use alloc::vec::Vec;
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, Tag};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

use crate::wire::{DestinationId, WireError};

/// Fixed 32-byte domain key used to key-hash normalized E.164 phone numbers inside offline certs.
pub const PHONE_ATTESTATION_DOMAIN_KEY: &[u8; 32] = b"cellfall.e164.attestation.v1.key";

/// Default 16-bit BLAKE3 micro-Proof-of-Work required on unverified `P2Public` frames.
pub const DEFAULT_PUBLIC_POW_BITS: u8 = 16;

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
    AeadDecryptionFailed,
    CertificateExpired,
    PhoneMismatch,
    InvalidSeedPhrase,
    MalformedEnvelope,
    InsufficientProofOfWork,
}

/// Node cryptographic identity (`Ed25519` signing + `X25519` Diffie-Hellman) derived from a 32B seed.
#[derive(Clone)]
pub struct IdentityKeypair {
    master_seed: [u8; 32],
    signing_key: SigningKey,
    dh_secret: StaticSecret,
    dh_public: X25519PublicKey,
    destination_id: DestinationId,
}

impl IdentityKeypair {
    pub fn from_seed(master_seed: [u8; 32]) -> Self {
        let sign_seed = blake3::derive_key("cellfall.identity.ed25519.v1", &master_seed);
        let dh_seed = blake3::derive_key("cellfall.identity.x25519.v1", &master_seed);

        let signing_key = SigningKey::from_bytes(&sign_seed);
        let verifying_key = signing_key.verifying_key();
        let dh_secret = StaticSecret::from(dh_seed);
        let dh_public = X25519PublicKey::from(&dh_secret);
        let destination_id =
            compute_destination_id(&verifying_key.to_bytes(), dh_public.as_bytes());

        Self {
            master_seed,
            signing_key,
            dh_secret,
            dh_public,
            destination_id,
        }
    }

    /// Key-stretches a 6-word Captive-Portal quick emergency phrase (65,536 BLAKE3 rounds)
    /// so iOS Captive Network Assistant users can hand off keys to full Safari without cloud servers.
    pub fn from_quick_phrase(phrase: &str) -> Result<Self, CryptoError> {
        let mut indices = [0u8; 6];
        let mut count = 0usize;
        for token in phrase.split(|c: char| c.is_whitespace() || c == '-') {
            let trimmed = token.trim();
            if trimmed.is_empty() {
                continue;
            }
            if count >= 6 {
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
        if count != 6 {
            return Err(CryptoError::InvalidSeedPhrase);
        }

        let mut state = blake3::derive_key("cellfall.quickphrase.v1.init", &indices);
        for round in 0u32..65_536 {
            let mut h = blake3::Hasher::new();
            h.update(&state);
            h.update(&indices);
            h.update(&round.to_le_bytes());
            state = *h.finalize().as_bytes();
        }
        Ok(Self::from_seed(state))
    }

    /// Deterministic 6-word quick recovery phrase derived from the first 6 bytes of a seed.
    pub fn encode_quick_phrase(entropy_6b: &[u8; 6]) -> String {
        let mut s = String::with_capacity(42);
        for (i, &b) in entropy_6b.iter().enumerate() {
            if i > 0 {
                s.push('-');
            }
            s.push_str(EMERGENCY_WORDLIST[b as usize]);
        }
        s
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

/// Signed discovery `ANNOUNCE` payload (`<= 159 bytes`, fits in a single 176B LoRa frame).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnouncePayload {
    pub ed25519_pub: [u8; 32],
    pub x25519_pub: [u8; 32],
    pub capabilities: u8,
    pub timestamp_s: u32,
    pub alias: String,
    pub signature: [u8; 64],
}

impl AnnouncePayload {
    pub const CAP_REPEATER: u8 = 1 << 0;
    pub const CAP_DTN_MAILBOX: u8 = 1 << 1;
    pub const CAP_CAPTIVE_PORTAL: u8 = 1 << 2;
    pub const CAP_GATEWAY_SMS: u8 = 1 << 3;
    pub const CAP_HIGH_BW: u8 = 1 << 4;

    pub fn sign_new(
        id: &IdentityKeypair,
        capabilities: u8,
        timestamp_s: u32,
        alias: &str,
    ) -> Self {
        let alias_bytes = alias.as_bytes();
        let trimmed_len = alias_bytes.len().min(24);
        let clean_alias = core::str::from_utf8(&alias_bytes[..trimmed_len])
            .unwrap_or("node");
        let ed25519_pub = id.ed25519_public_bytes();
        let x25519_pub = id.x25519_public_bytes();

        let body = Self::signing_body(&ed25519_pub, &x25519_pub, capabilities, timestamp_s, clean_alias);
        let signature = id.sign(&body);

        Self {
            ed25519_pub,
            x25519_pub,
            capabilities,
            timestamp_s,
            alias: String::from(clean_alias),
            signature,
        }
    }

    fn signing_body(
        ed25519_pub: &[u8; 32],
        x25519_pub: &[u8; 32],
        capabilities: u8,
        timestamp_s: u32,
        alias: &str,
    ) -> Vec<u8> {
        let ab = alias.as_bytes();
        let mut v = Vec::with_capacity(32 + 32 + 1 + 4 + 1 + ab.len() + 18);
        v.extend_from_slice(b"cellfall.announce1");
        v.extend_from_slice(ed25519_pub);
        v.extend_from_slice(x25519_pub);
        v.push(capabilities);
        v.extend_from_slice(&timestamp_s.to_be_bytes());
        v.push(ab.len() as u8);
        v.extend_from_slice(ab);
        v
    }

    pub fn verify(&self, claimed_source: DestinationId) -> Result<(), CryptoError> {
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
            self.timestamp_s,
            &self.alias,
        );
        vk.verify(&body, &sig)
            .map_err(|_| CryptoError::SignatureVerificationFailed)
    }

    pub fn encode(&self) -> Vec<u8> {
        let ab = self.alias.as_bytes();
        let mut out = Vec::with_capacity(70 + ab.len() + 64);
        out.extend_from_slice(&self.ed25519_pub);
        out.extend_from_slice(&self.x25519_pub);
        out.push(self.capabilities);
        out.extend_from_slice(&self.timestamp_s.to_be_bytes());
        out.push(ab.len() as u8);
        out.extend_from_slice(ab);
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() < 32 + 32 + 1 + 4 + 1 + 64 {
            return Err(WireError::MalformedPayload);
        }
        let mut ed25519_pub = [0u8; 32];
        ed25519_pub.copy_from_slice(&buf[0..32]);
        let mut x25519_pub = [0u8; 32];
        x25519_pub.copy_from_slice(&buf[32..64]);
        let capabilities = buf[64];
        let timestamp_s = u32::from_be_bytes([buf[65], buf[66], buf[67], buf[68]]);
        let alias_len = buf[69] as usize;
        if alias_len > 24 || buf.len() != 70 + alias_len + 64 {
            return Err(WireError::MalformedPayload);
        }
        let alias_str = core::str::from_utf8(&buf[70..70 + alias_len])
            .map_err(|_| WireError::MalformedPayload)?;
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&buf[70 + alias_len..]);
        Ok(Self {
            ed25519_pub,
            x25519_pub,
            capabilities,
            timestamp_s,
            alias: String::from(alias_str),
            signature,
        })
    }
}

/// Dual-X25519 Authenticated End-to-End Encryption (`ephemeral-static || static-static`).
/// Overhead is just `48 bytes` (`32B ephem_pub + 16B Poly1305 tag`), leaving `128 bytes` of
/// plaintext per unfragmented 220-byte LoRa frame while providing sender authentication and
/// per-packet ephemeral forward uniqueness without prior interactive round-trips!
pub const AEAD_OVERHEAD: usize = 32 + 16;

pub fn seal_message(
    sender: &IdentityKeypair,
    recipient_x25519_pub: &[u8; 32],
    ephemeral_random: [u8; 32],
    aad: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    let recipient_pk = X25519PublicKey::from(*recipient_x25519_pub);
    let ephem_secret = StaticSecret::from(ephemeral_random);
    let ephem_public = X25519PublicKey::from(&ephem_secret);

    let dh_es = ephem_secret.diffie_hellman(&recipient_pk);
    let dh_ss = sender.dh_secret.diffie_hellman(&recipient_pk);

    let (key_bytes, nonce_bytes) = derive_aead_key_nonce(
        ephem_public.as_bytes(),
        recipient_x25519_pub,
        dh_es.as_bytes(),
        dh_ss.as_bytes(),
    );

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key_bytes));
    let mut buffer = plaintext.to_vec();
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(&nonce_bytes), aad, &mut buffer)
        .expect("ChaCha20Poly1305 encryption invariant");

    let mut out = Vec::with_capacity(AEAD_OVERHEAD + buffer.len());
    out.extend_from_slice(ephem_public.as_bytes());
    out.extend_from_slice(&buffer);
    out.extend_from_slice(tag.as_slice());
    out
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
    let mut ephem_bytes = [0u8; 32];
    ephem_bytes.copy_from_slice(&envelope[..32]);
    let ephem_pk = X25519PublicKey::from(ephem_bytes);
    let sender_pk = X25519PublicKey::from(*sender_x25519_pub);

    let dh_es = recipient.dh_secret.diffie_hellman(&ephem_pk);
    let dh_ss = recipient.dh_secret.diffie_hellman(&sender_pk);

    let (key_bytes, nonce_bytes) = derive_aead_key_nonce(
        &ephem_bytes,
        &recipient.x25519_public_bytes(),
        dh_es.as_bytes(),
        dh_ss.as_bytes(),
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

fn derive_aead_key_nonce(
    ephem_pub: &[u8; 32],
    recipient_pub: &[u8; 32],
    dh_es: &[u8; 32],
    dh_ss: &[u8; 32],
) -> ([u8; 32], [u8; 12]) {
    let mut h = blake3::Hasher::new();
    h.update(b"cellfall.aead.dual-x25519.v1");
    h.update(ephem_pub);
    h.update(recipient_pub);
    h.update(dh_es);
    h.update(dh_ss);
    let mut xof = h.finalize_xof();
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    xof.fill(&mut key);
    xof.fill(&mut nonce);
    (key, nonce)
}

/// Normalizes human phone strings (`"(503) 555-0199"` -> `"+15035550199"`) and returns 16B keyed hash.
pub fn normalize_and_hash_phone(raw_phone: &str) -> Option<[u8; 16]> {
    let mut digits = Vec::with_capacity(16);
    let has_plus = raw_phone.trim_start().starts_with('+');
    for ch in raw_phone.chars() {
        if ch.is_ascii_digit() {
            digits.push(ch as u8);
        }
    }
    if digits.len() == 10 && !has_plus {
        // Default North America +1 when 10-digit national number is entered.
        let mut na = Vec::with_capacity(12);
        na.push(b'+');
        na.push(b'1');
        na.extend_from_slice(&digits);
        digits = na;
    } else if digits.len() >= 10 && digits.len() <= 15 {
        let mut intl = Vec::with_capacity(digits.len() + 1);
        intl.push(b'+');
        intl.extend_from_slice(&digits);
        digits = intl;
    } else {
        return None;
    }

    let digest = blake3::keyed_hash(PHONE_ATTESTATION_DOMAIN_KEY, &digits);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest.as_bytes()[..16]);
    Some(out)
}

/// 148-byte pre-outage signed certificate proving ownership of an E.164 phone number 100% offline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhoneAttestationCert {
    pub phone_hash: [u8; 16],
    pub ed25519_pub: [u8; 32],
    pub x25519_pub: [u8; 32],
    pub issued_day: u16,
    pub expires_day: u16,
    pub issuer_sig: [u8; 64],
}

impl PhoneAttestationCert {
    pub const ENCODED_LEN: usize = 16 + 32 + 32 + 2 + 2 + 64; // 148 bytes (fits 176B LoRa MTU!)

    pub fn issue(
        issuer_root: &IdentityKeypair,
        raw_phone: &str,
        subject_ed25519_pub: [u8; 32],
        subject_x25519_pub: [u8; 32],
        issued_day: u16,
        expires_day: u16,
    ) -> Option<Self> {
        let phone_hash = normalize_and_hash_phone(raw_phone)?;
        let body = Self::signing_body(
            &phone_hash,
            &subject_ed25519_pub,
            &subject_x25519_pub,
            issued_day,
            expires_day,
        );
        let issuer_sig = issuer_root.sign(&body);
        Some(Self {
            phone_hash,
            ed25519_pub: subject_ed25519_pub,
            x25519_pub: subject_x25519_pub,
            issued_day,
            expires_day,
            issuer_sig,
        })
    }

    fn signing_body(
        phone_hash: &[u8; 16],
        ed25519_pub: &[u8; 32],
        x25519_pub: &[u8; 32],
        issued_day: u16,
        expires_day: u16,
    ) -> [u8; 104] {
        let mut b = [0u8; 104];
        b[0..20].copy_from_slice(b"cellfall.phonecert.1");
        b[20..36].copy_from_slice(phone_hash);
        b[36..68].copy_from_slice(ed25519_pub);
        b[68..100].copy_from_slice(x25519_pub);
        b[100..102].copy_from_slice(&issued_day.to_be_bytes());
        b[102..104].copy_from_slice(&expires_day.to_be_bytes());
        b
    }

    pub fn verify_offline(
        &self,
        trust_root_ed25519_pub: &[u8; 32],
        expected_phone: Option<&str>,
        current_day: u16,
    ) -> Result<DestinationId, CryptoError> {
        if current_day > self.expires_day {
            return Err(CryptoError::CertificateExpired);
        }
        if let Some(phone_str) = expected_phone {
            let target_hash =
                normalize_and_hash_phone(phone_str).ok_or(CryptoError::PhoneMismatch)?;
            if self.phone_hash.ct_eq(&target_hash).unwrap_u8() != 1 {
                return Err(CryptoError::PhoneMismatch);
            }
        }
        let root_vk = VerifyingKey::from_bytes(trust_root_ed25519_pub)
            .map_err(|_| CryptoError::InvalidPublicKey)?;
        let sig = Signature::from_bytes(&self.issuer_sig);
        let body = Self::signing_body(
            &self.phone_hash,
            &self.ed25519_pub,
            &self.x25519_pub,
            self.issued_day,
            self.expires_day,
        );
        root_vk
            .verify(&body, &sig)
            .map_err(|_| CryptoError::SignatureVerificationFailed)?;
        Ok(compute_destination_id(&self.ed25519_pub, &self.x25519_pub))
    }

    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[0..16].copy_from_slice(&self.phone_hash);
        out[16..48].copy_from_slice(&self.ed25519_pub);
        out[48..80].copy_from_slice(&self.x25519_pub);
        out[80..82].copy_from_slice(&self.issued_day.to_be_bytes());
        out[82..84].copy_from_slice(&self.expires_day.to_be_bytes());
        out[84..148].copy_from_slice(&self.issuer_sig);
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() != Self::ENCODED_LEN {
            return Err(WireError::MalformedPayload);
        }
        let mut phone_hash = [0u8; 16];
        phone_hash.copy_from_slice(&buf[0..16]);
        let mut ed25519_pub = [0u8; 32];
        ed25519_pub.copy_from_slice(&buf[16..48]);
        let mut x25519_pub = [0u8; 32];
        x25519_pub.copy_from_slice(&buf[48..80]);
        let issued_day = u16::from_be_bytes([buf[80], buf[81]]);
        let expires_day = u16::from_be_bytes([buf[82], buf[83]]);
        let mut issuer_sig = [0u8; 64];
        issuer_sig.copy_from_slice(&buf[84..148]);
        Ok(Self {
            phone_hash,
            ed25519_pub,
            x25519_pub,
            issued_day,
            expires_day,
            issuer_sig,
        })
    }
}

/// Solves a leading-zero-bit `BLAKE3` micro-Proof-of-Work puzzle to gate unverified `P2Public` packets.
pub fn solve_micro_pow(context: &[u8], difficulty_bits: u8) -> u32 {
    if difficulty_bits == 0 {
        return 0;
    }
    let mut nonce = 0u32;
    loop {
        if verify_micro_pow(context, nonce, difficulty_bits) {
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
    h.update(b"cellfall.pow.v1");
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
