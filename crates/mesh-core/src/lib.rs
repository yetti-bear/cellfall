#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod airtime;
pub mod crypto;
pub mod dtn;
pub mod router;
pub mod wire;
pub mod wordlist2048;

/// Single-source-of-truth user-facing trademark brand constants.
/// Switch `™` to `®` here ONLY after the USPTO issues a federal Certificate of Registration.
pub const BRAND_NAME: &str = "CellFall™";
pub const BRAND_UPPER: &str = "CELLFALL™";

/// Strict 7-bit GSM-7 ASCII trademark notice for outbound carrier SMS templates.
/// (`U+2122` `™` forces UCS-2 UTF-16 SMS encoding and halves emergency SMS capacity from 160 to 70 chars!)
pub const BRAND_SMS_ASCII: &str = "CellFall(TM)";

/// Canonical BLE GATT Mesh Service & Characteristic UUIDs (`LocalPersonal` transport).
pub const BLE_MESH_SERVICE_UUID: &str = "cf110001-9150-4e58-8e2e-ce11fa110001";
pub const BLE_FRAME_WRITE_CHAR_UUID: &str = "cf110002-9150-4e58-8e2e-ce11fa110001";
pub const BLE_FRAME_NOTIFY_CHAR_UUID: &str = "cf110003-9150-4e58-8e2e-ce11fa110001";
pub const BLE_NODE_INFO_CHAR_UUID: &str = "cf110004-9150-4e58-8e2e-ce11fa110001";

/// Canonical local Wi-Fi Direct / SoftAP / 802.11ah HaLow UDP & TCP mesh port (`915.0` MHz mnemonic).
pub const WIFI_P2P_MESH_PORT: u16 = 19150;

/// Default IPv4 host of a Pocket & Home Relay (`Heltec V3` `"Emergency-Text-Network"` AP).
pub const RELAY_CAPTIVE_HOST: &str = "192.168.4.1";

/// Single Captive-Portal `Content-Security-Policy` value served by both `mesh-gateway` and the
/// `node-esp32s3-portal` Heltec HTTP handler (`L-01`, `P2-12`).
pub const CAPTIVE_PORTAL_CSP_VALUE: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";


/// Transport link tier determining MTU, fragmentation ceiling, and QoS admission rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportClass {
    /// 915 MHz SX1262 LoRa (220B frame MTU, max 4 fragments = 704B app payload, strict airtime caps).
    SubGhzNarrow,
    /// Smartphone BLE GATT / L2CAP personal mesh (512B frame MTU, pedestrian DTN store-and-forward).
    LocalPersonal,
    /// Local Wi-Fi P2P, Captive-Portal AP, or 802.11ah Wi-Fi HaLow (1400B MTU, voice/photo/map sync).
    HighBandwidthMesh,
    /// Starlink / WAN QUIC or WebSocket wormhole linking isolated disaster mesh islands.
    BackhaulWormhole,
}

impl TransportClass {
    /// Maximum single wire frame size in bytes (including 48-byte `FrameHeader`).
    pub const fn mtu(self) -> usize {
        match self {
            Self::SubGhzNarrow => wire::LORA_MAX_FRAME_LEN,
            Self::LocalPersonal => 512,
            Self::HighBandwidthMesh => wire::HIGH_BW_MAX_FRAME_LEN,
            Self::BackhaulWormhole => wire::HIGH_BW_MAX_FRAME_LEN,
        }
    }

    /// Base routing cost penalty per hop (lower = preferred when multiple paths exist).
    pub const fn base_hop_cost(self) -> u32 {
        match self {
            Self::HighBandwidthMesh => 25,
            Self::LocalPersonal => 60,
            Self::SubGhzNarrow => 100,
            Self::BackhaulWormhole => 1200,
        }
    }

    /// Whether bulk `P3Bulk` attachments larger than 4 LoRa fragments may traverse this link.
    pub const fn allows_unrestricted_bulk(self) -> bool {
        matches!(self, Self::LocalPersonal | Self::HighBandwidthMesh)
    }
}
