//! Hardware Board Support Package (BSP) for **Heltec WiFi LoRa 32 (V3 / V3.2)**
//! (`ESP32-S3FN8` 8 MB Flash + `Semtech SX1262` 915 MHz LoRa + `SSD1306` 128x64 I2C OLED).
//!
//! Provides:
//! 1. Exact schematic GPIO pin mappings (`pins`), 18650 battery ADC divider math, and active-LOW `GPIO0` hold tracking.
//! 2. `#![no_std]` `Ssd1306Oled` I2C display driver + 5x7 ASCII framebuffer rasterizer for `OledScreenLines`.
//! 3. Zero-allocation `#![no_std]` Captive-Portal DNS wildcard responder (`192.168.4.1`) & HTTP/1.1 gzipped asset router.
//! 4. Integrated `HeltecV3BoardNode` wiring `Sx1262Radio`, `Esp32PortalController`, and `Ssd1306Oled`.

use alloc::vec::Vec;
use embedded_hal::digital::OutputPin;
use embedded_hal::i2c::I2c;
use embedded_hal_async::digital::Wait;
use embedded_hal_async::spi::SpiDevice;
use hal_sx1262::{RadioError, RfRegion, Sx1262Radio};
use mesh_core::airtime::LoRaModulation;
use mesh_core::wire::LORA_MAX_FRAME_LEN;

use crate::{Esp32PortalController, OledScreenLines, CAPTIVE_PORTAL_IPV4};

/// Verified Heltec WiFi LoRa 32 (V3 / V3.2) ESP32-S3FN8 GPIO pin assignments.
pub mod pins {
    // Semtech SX1262 SPI2 Interface
    pub const LORA_NSS_GPIO: u8 = 8;
    pub const LORA_SCK_GPIO: u8 = 9;
    pub const LORA_MOSI_GPIO: u8 = 10;
    pub const LORA_MISO_GPIO: u8 = 11;
    pub const LORA_RST_GPIO: u8 = 12;
    pub const LORA_BUSY_GPIO: u8 = 13;
    pub const LORA_DIO1_GPIO: u8 = 14;

    // Built-in 0.96" 128x64 SSD1306 OLED (powered by active-LOW Vext MOSFET on GPIO36)
    pub const VEXT_CTRL_GPIO: u8 = 36; // Drive LOW to enable OLED 3.3V power rail
    pub const OLED_SDA_GPIO: u8 = 17;
    pub const OLED_SCL_GPIO: u8 = 18;
    pub const OLED_RST_GPIO: u8 = 21;
    pub const OLED_I2C_ADDR: u8 = 0x3C;

    // Tactile USER / PRG Button, Status LED, & 18650 Li-Ion Battery Divider
    pub const USER_PRG_BTN_GPIO: u8 = 0; // Active-LOW physical button (<2s wake Wi-Fi | >=2s send P0 "I'M OKAY")
    pub const WHITE_LED_GPIO: u8 = 35;
    pub const ADC_CTRL_GPIO: u8 = 37; // Drive HIGH on V3.2 (LOW on V3.0/3.1) to sample VBAT divider
    pub const VBAT_ADC_GPIO: u8 = 1; // 390k / 100k resistor divider (4.90x ratio)
}

/// Converts raw `GPIO1` ADC millivolts across Heltec V3's `390 kΩ / 100 kΩ` (`4.90x`) divider to cell `mV`.
pub const fn adc_mv_to_vbat_mv(adc_pin_mv: u16) -> u16 {
    ((adc_pin_mv as u32 * 490) / 100) as u16
}

/// Maps 18650 Li-Ion cell voltage (`3200 mV .. 4180 mV`) to `0..=100%` state of charge.
pub const fn vbat_mv_to_percent(vbat_mv: u16) -> u8 {
    if vbat_mv <= 3200 {
        0
    } else if vbat_mv >= 4180 {
        100
    } else {
        (((vbat_mv - 3200) as u32 * 100) / (4180 - 3200)) as u8
    }
}

/// Tracks active-LOW `GPIO0` (`USER`) button press duration with 35 ms debounce.
#[derive(Debug, Default, Clone, Copy)]
pub struct ButtonHoldTracker {
    pressed_since_ms: Option<u64>,
}

impl ButtonHoldTracker {
    pub const DEBOUNCE_MS: u64 = 35;

    pub const fn new() -> Self {
        Self {
            pressed_since_ms: None,
        }
    }

    /// Call periodically (e.g., every 20 ms) with `gpio0_is_low`.
    /// Returns `Some(held_ms)` upon button release if held longer than `DEBOUNCE_MS`.
    pub fn sample(&mut self, gpio0_is_low: bool, now_ms: u64) -> Option<u64> {
        match (self.pressed_since_ms, gpio0_is_low) {
            (None, true) => {
                self.pressed_since_ms = Some(now_ms);
                None
            }
            (Some(start_ms), false) => {
                self.pressed_since_ms = None;
                let held = now_ms.saturating_sub(start_ms);
                if held >= Self::DEBOUNCE_MS {
                    Some(held)
                } else {
                    None
                }
            }
            _ => None,
        }
    }
}

/// `#![no_std]` SSD1306 128x64 I2C OLED controller for Heltec V3 (`GPIO17` SDA, `GPIO18` SCL, `GPIO21` RST, `GPIO36` Vext).
pub struct Ssd1306Oled<I2C, RST, VEXT> {
    pub i2c: I2C,
    pub rst: RST,
    pub vext_active_low: VEXT,
    pub framebuffer: [u8; 1024], // 128 columns x 8 pages (64 rows)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OledError<I2cE, PinE> {
    I2c(I2cE),
    Pin(PinE),
}

impl<I2C, RST, VEXT, I2cE, PinE> Ssd1306Oled<I2C, RST, VEXT>
where
    I2C: I2c<Error = I2cE>,
    RST: OutputPin<Error = PinE>,
    VEXT: OutputPin<Error = PinE>,
{
    pub const fn new(i2c: I2C, rst: RST, vext_active_low: VEXT) -> Self {
        Self {
            i2c,
            rst,
            vext_active_low,
            framebuffer: [0u8; 1024],
        }
    }

    /// Powers on active-LOW `Vext` (`GPIO36`), resets `SSD1306` (`GPIO21`), enables charge pump (`0x14`),
    /// and configures horizontal page addressing (`128x64`).
    pub fn init(&mut self) -> Result<(), OledError<I2cE, PinE>> {
        self.vext_active_low.set_low().map_err(OledError::Pin)?;
        self.rst.set_low().map_err(OledError::Pin)?;
        self.rst.set_high().map_err(OledError::Pin)?;

        const INIT_CMDS: &[u8] = &[
            0x00, // Control byte: Co=0, D/C#=0 (command stream)
            0xAE, // Display OFF
            0xD5, 0x80, // Clock divide ratio / osc freq
            0xA8, 0x3F, // Multiplex ratio = 63 (64MUX)
            0xD3, 0x00, // Display offset = 0
            0x40, // Start line = 0
            0x8D, 0x14, // Enable internal DC-DC charge pump
            0x20, 0x00, // Memory addressing mode: Horizontal
            0xA1, // Segment remap (col 127 -> SEG0)
            0xC8, // COM output scan direction remapped
            0xDA, 0x12, // COM pins hardware config for 128x64
            0x81, 0xCF, // High sunlight contrast
            0xD9, 0xF1, // Pre-charge period
            0xDB, 0x40, // VCOMH deselect level
            0xA4, // Resume to RAM content display
            0xA6, // Normal (non-inverted) display
            0xAF, // Display ON
        ];
        self.i2c
            .write(pins::OLED_I2C_ADDR, INIT_CMDS)
            .map_err(OledError::I2c)
    }

    /// Powers down the OLED + `Vext` rail during battery deep-standby (~0 uA display draw).
    pub fn power_off(&mut self) -> Result<(), OledError<I2cE, PinE>> {
        let _ = self.i2c.write(pins::OLED_I2C_ADDR, &[0x00, 0xAE]);
        self.vext_active_low.set_high().map_err(OledError::Pin)
    }

    /// Rasterizes 4 plain-English status lines (`OledScreenLines`) into the 128x64 framebuffer and flushes over I2C.
    pub fn draw_lines(&mut self, lines: &OledScreenLines) -> Result<(), OledError<I2cE, PinE>> {
        self.framebuffer.fill(0);
        Self::draw_text_row(&mut self.framebuffer, 0, &lines.line1);
        Self::draw_text_row(&mut self.framebuffer, 2, &lines.line2);
        Self::draw_text_row(&mut self.framebuffer, 4, &lines.line3);
        Self::draw_text_row(&mut self.framebuffer, 6, &lines.line4);
        self.flush()
    }

    fn draw_text_row(fb: &mut [u8; 1024], page: usize, text: &str) {
        if page >= 8 {
            return;
        }
        let page_offset = page * 128;
        let mut x = 0usize;
        for ch in text.bytes().take(21) {
            if x + 6 > 128 {
                break;
            }
            let glyph = glyph_5x7(ch);
            fb[page_offset + x..page_offset + x + 5].copy_from_slice(&glyph);
            fb[page_offset + x + 5] = 0x00;
            x += 6;
        }
    }

    pub fn flush(&mut self) -> Result<(), OledError<I2cE, PinE>> {
        const WINDOW_CMDS: &[u8] = &[
            0x00, 0x21, 0x00, 0x7F, // Column range 0..127
            0x22, 0x00, 0x07, // Page range 0..7
        ];
        self.i2c
            .write(pins::OLED_I2C_ADDR, WINDOW_CMDS)
            .map_err(OledError::I2c)?;

        // Transmit 1,024-byte GDDRAM in 16 x 64-byte I2C data chunks (0x40 data control prefix).
        for chunk in self.framebuffer.chunks_exact(64) {
            let mut pkt = [0u8; 65];
            pkt[0] = 0x40;
            pkt[1..].copy_from_slice(chunk);
            self.i2c
                .write(pins::OLED_I2C_ADDR, &pkt)
                .map_err(OledError::I2c)?;
        }
        Ok(())
    }
}

/// Compact 5x7 uppercase/symbol bitmap glyphs for zero-dependency `#![no_std]` OLED status rendering.
const fn glyph_5x7(ch: u8) -> [u8; 5] {
    let c = if ch >= b'a' && ch <= b'z' { ch - 32 } else { ch };
    match c {
        b'A' => [0x7E, 0x11, 0x11, 0x11, 0x7E],
        b'B' => [0x7F, 0x49, 0x49, 0x49, 0x36],
        b'C' => [0x3E, 0x41, 0x41, 0x41, 0x22],
        b'D' => [0x7F, 0x41, 0x41, 0x22, 0x1C],
        b'E' => [0x7F, 0x49, 0x49, 0x49, 0x41],
        b'F' => [0x7F, 0x09, 0x09, 0x09, 0x01],
        b'G' => [0x3E, 0x41, 0x49, 0x49, 0x7A],
        b'H' => [0x7F, 0x08, 0x08, 0x08, 0x7F],
        b'I' => [0x00, 0x41, 0x7F, 0x41, 0x00],
        b'J' => [0x20, 0x40, 0x41, 0x3F, 0x01],
        b'K' => [0x7F, 0x08, 0x14, 0x22, 0x41],
        b'L' => [0x7F, 0x40, 0x40, 0x40, 0x40],
        b'M' => [0x7F, 0x02, 0x0C, 0x02, 0x7F],
        b'N' => [0x7F, 0x04, 0x08, 0x10, 0x7F],
        b'O' | b'0' => [0x3E, 0x41, 0x41, 0x41, 0x3E],
        b'P' => [0x7F, 0x09, 0x09, 0x09, 0x06],
        b'Q' => [0x3E, 0x41, 0x51, 0x21, 0x5E],
        b'R' => [0x7F, 0x09, 0x19, 0x29, 0x46],
        b'S' | b'5' => [0x46, 0x49, 0x49, 0x49, 0x31],
        b'T' => [0x01, 0x01, 0x7F, 0x01, 0x01],
        b'U' => [0x3F, 0x40, 0x40, 0x40, 0x3F],
        b'V' => [0x1F, 0x20, 0x40, 0x20, 0x1F],
        b'W' => [0x3F, 0x40, 0x38, 0x40, 0x3F],
        b'X' => [0x63, 0x14, 0x08, 0x14, 0x63],
        b'Y' => [0x07, 0x08, 0x70, 0x08, 0x07],
        b'Z' => [0x61, 0x51, 0x49, 0x45, 0x43],
        b'1' => [0x00, 0x42, 0x7F, 0x40, 0x00],
        b'2' => [0x42, 0x61, 0x51, 0x49, 0x46],
        b'3' => [0x21, 0x41, 0x45, 0x4B, 0x31],
        b'4' => [0x18, 0x14, 0x12, 0x7F, 0x10],
        b'6' => [0x3C, 0x4A, 0x49, 0x49, 0x30],
        b'7' => [0x01, 0x71, 0x09, 0x05, 0x03],
        b'8' => [0x36, 0x49, 0x49, 0x49, 0x36],
        b'9' => [0x06, 0x49, 0x49, 0x29, 0x1E],
        b':' => [0x00, 0x36, 0x36, 0x00, 0x00],
        b'!' => [0x00, 0x00, 0x5F, 0x00, 0x00],
        b'%' => [0x23, 0x13, 0x08, 0x64, 0x62],
        b'\'' => [0x00, 0x05, 0x03, 0x00, 0x00],
        b'-' => [0x08, 0x08, 0x08, 0x08, 0x08],
        b'.' => [0x00, 0x60, 0x60, 0x00, 0x00],
        b' ' => [0x00, 0x00, 0x00, 0x00, 0x00],
        _ => [0x7F, 0x41, 0x41, 0x41, 0x7F],
    }
}

/// Pre-compressed gzipped Captive-Portal bundle served directly out of `ESP32-S3` Flash ROM (`< 200 KB`).
#[derive(Debug, Clone, Copy)]
pub struct PortalAssetBundle<'a> {
    pub index_html_gz: &'a [u8],
    pub styles_css_gz: &'a [u8],
    pub app_js_gz: &'a [u8],
    pub mesh_wasm_gz: &'a [u8],
}

impl<'a> PortalAssetBundle<'a> {
    pub const fn total_flash_bytes(&self) -> usize {
        self.index_html_gz.len()
            + self.styles_css_gz.len()
            + self.app_js_gz.len()
            + self.mesh_wasm_gz.len()
    }
}

#[cfg(feature = "embed-portal-dist")]
pub const EMBEDDED_PORTAL_DIST: PortalAssetBundle<'static> = PortalAssetBundle {
    index_html_gz: include_bytes!("../../../web-portal/dist/index.html.gz"),
    styles_css_gz: include_bytes!("../../../web-portal/dist/styles.css.gz"),
    app_js_gz: include_bytes!("../../../web-portal/dist/app.js.gz"),
    mesh_wasm_gz: include_bytes!("../../../web-portal/dist/mesh_wasm.wasm.gz"),
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptiveHttpResponse<'a> {
    GzippedAsset {
        content_type: &'static str,
        body_gz: &'a [u8],
    },
    CaptiveRedirect302 {
        location: &'static str,
    },
    NotFound404,
}

/// Zero-allocation HTTP/1.1 captive-portal router handling Apple CNA, Android, and Windows OS captive probes
/// as well as pre-compressed gzipped WASM/HTML/CSS/JS asset delivery.
pub fn route_captive_http_request<'a>(
    raw_request: &[u8],
    assets: &'a PortalAssetBundle<'a>,
) -> CaptiveHttpResponse<'a> {
    // Parse request path between first ' ' and second ' ' (e.g., "GET /mesh_wasm.wasm HTTP/1.1\r\n...")
    let Some(first_sp) = raw_request.iter().position(|&b| b == b' ') else {
        return CaptiveHttpResponse::CaptiveRedirect302 {
            location: "http://192.168.4.1/",
        };
    };
    let rest = &raw_request[first_sp + 1..];
    let end_sp = rest.iter().position(|&b| b == b' ').unwrap_or(rest.len());
    let full_path = &rest[..end_sp];
    let path = match full_path.iter().position(|&b| b == b'?') {
        Some(q) => &full_path[..q],
        None => full_path,
    };

    match path {
        b"/" | b"/index.html" => CaptiveHttpResponse::GzippedAsset {
            content_type: "text/html; charset=utf-8",
            body_gz: assets.index_html_gz,
        },
        b"/styles.css" => CaptiveHttpResponse::GzippedAsset {
            content_type: "text/css; charset=utf-8",
            body_gz: assets.styles_css_gz,
        },
        b"/app.js" => CaptiveHttpResponse::GzippedAsset {
            content_type: "application/javascript; charset=utf-8",
            body_gz: assets.app_js_gz,
        },
        b"/mesh_wasm.wasm" => CaptiveHttpResponse::GzippedAsset {
            content_type: "application/wasm",
            body_gz: assets.mesh_wasm_gz,
        },
        // iOS/macOS CNA, Android ConnectivityCheck, and Windows NCSI captive-portal trigger probes:
        b"/hotspot-detect.html"
        | b"/library/test/success.html"
        | b"/generate_204"
        | b"/gen_204"
        | b"/connecttest.txt"
        | b"/ncsi.txt"
        | b"/redirect" => CaptiveHttpResponse::CaptiveRedirect302 {
            location: "http://192.168.4.1/",
        },
        _ => CaptiveHttpResponse::NotFound404,
    }
}

/// Encodes a wildcard DNS UDP Type-A response pointing every queried domain to `192.168.4.1`
/// so iOS/Android automatically launch the CellFall™ Captive Portal upon joining `Emergency-Text-Network`.
pub fn encode_captive_dns_wildcard_reply(query: &[u8], out_buf: &mut [u8; 512]) -> Option<usize> {
    if query.len() < 17 || query.len() + 16 > out_buf.len() {
        return None;
    }
    let qdcount = u16::from_be_bytes([query[4], query[5]]);
    if qdcount == 0 {
        return None;
    }

    // Copy original DNS transaction ID + question section verbatim
    out_buf[..query.len()].copy_from_slice(query);
    // Flags: QR=1 (Response), AA=1 (Authoritative), RD=1, RA=0, RCODE=0 (NoError) -> 0x8500
    out_buf[2] = 0x85;
    out_buf[3] = 0x00;
    // QDCOUNT = 1, ANCOUNT = 1, NSCOUNT = 0, ARCOUNT = 0
    out_buf[4..12].copy_from_slice(&[0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);

    // Append 16-byte compressed DNS Answer RR: Name Ptr 0xC00C, Type A (1), Class IN (1), TTL 30s, RDLENGTH 4, 192.168.4.1
    let ans_offset = query.len();
    let answer_rr: [u8; 16] = [
        0xC0,
        0x0C,
        0x00,
        0x01,
        0x00,
        0x01,
        0x00,
        0x00,
        0x00,
        0x1E,
        0x00,
        0x04,
        CAPTIVE_PORTAL_IPV4[0],
        CAPTIVE_PORTAL_IPV4[1],
        CAPTIVE_PORTAL_IPV4[2],
        CAPTIVE_PORTAL_IPV4[3],
    ];
    out_buf[ans_offset..ans_offset + 16].copy_from_slice(&answer_rr);
    Some(ans_offset + 16)
}

/// Complete integrated Heltec WiFi LoRa 32 V3 hardware runner combining `Sx1262Radio`,
/// `Esp32PortalController`, `Ssd1306Oled`, and `ButtonHoldTracker`.
pub struct HeltecV3BoardNode<SPI, NRST, BUSY, DIO1, I2C, OLEDRST, VEXT> {
    pub radio: Sx1262Radio<SPI, NRST, BUSY, DIO1>,
    pub controller: Esp32PortalController,
    pub oled: Ssd1306Oled<I2C, OLEDRST, VEXT>,
    pub button: ButtonHoldTracker,
}

impl<SPI, NRST, BUSY, DIO1, I2C, OLEDRST, VEXT, SpiE, PinE, I2cE>
    HeltecV3BoardNode<SPI, NRST, BUSY, DIO1, I2C, OLEDRST, VEXT>
where
    SPI: SpiDevice<Error = SpiE>,
    NRST: OutputPin<Error = PinE>,
    BUSY: Wait<Error = PinE>,
    DIO1: Wait<Error = PinE>,
    I2C: I2c<Error = I2cE>,
    OLEDRST: OutputPin<Error = PinE>,
    VEXT: OutputPin<Error = PinE>,
{
    pub fn new(
        efuse_seed: [u8; 32],
        owner_label: &str,
        region: RfRegion,
        spi: SPI,
        nrst: NRST,
        busy: BUSY,
        dio1: DIO1,
        i2c: I2C,
        oled_rst: OLEDRST,
        vext_active_low: VEXT,
    ) -> Self {
        let radio = Sx1262Radio::new(
            spi,
            nrst,
            busy,
            dio1,
            region,
            LoRaModulation::DTS_SF9_500K,
        );
        let controller = Esp32PortalController::new(efuse_seed, owner_label, region);
        let oled = Ssd1306Oled::new(i2c, oled_rst, vext_active_low);
        Self {
            radio,
            controller,
            oled,
            button: ButtonHoldTracker::new(),
        }
    }

    /// Initializes SX1262 915 MHz transceiver, powers on SSD1306 OLED via active-LOW `GPIO36`, and renders initial status.
    pub async fn boot(
        &mut self,
        default_slot: u8,
        vbus_mv: u16,
        adc_pin_mv: u16,
        now_ms: u64,
    ) -> Result<(), RadioError<SpiE, PinE>> {
        self.radio.init(default_slot).await?;
        self.controller.update_power_policy(vbus_mv, false, 0, now_ms);
        let batt_pct = vbat_mv_to_percent(adc_mv_to_vbat_mv(adc_pin_mv));
        let lines = self.controller.render_oled_lines(batt_pct, now_ms);
        let _ = self.oled.init();
        let _ = self.oled.draw_lines(&lines);
        Ok(())
    }

    /// Samples active-LOW `GPIO0` (`USER` button); if released after `< 2s` wakes Wi-Fi AP for 15 min,
    /// and if held `>= 2s` transmits `P0Sos` `"I AM OKAY"` directly over SX1262 LoRa and updates OLED!
    pub async fn poll_button_and_power(
        &mut self,
        gpio0_is_low: bool,
        vbus_mv: u16,
        adc_pin_mv: u16,
        connected_wifi_clients: u8,
        lat_e6: i32,
        lon_e6: i32,
        now_ms: u64,
    ) -> Result<usize, RadioError<SpiE, PinE>> {
        let batt_pct = vbat_mv_to_percent(adc_mv_to_vbat_mv(adc_pin_mv));
        let mut sent_frames = 0usize;

        if let Some(held_ms) = self.button.sample(gpio0_is_low, now_ms) {
            let frames = self.controller.handle_physical_button(
                held_ms,
                vbus_mv,
                batt_pct,
                lat_e6,
                lon_e6,
                now_ms,
            );
            for f in frames {
                if let Ok(wire) = f.encode() {
                    self.radio.transmit_frame(&wire).await?;
                    sent_frames += 1;
                }
            }
            let lines = self.controller.render_oled_lines(batt_pct, now_ms);
            let _ = self.oled.draw_lines(&lines);
        } else {
            self.controller
                .update_power_policy(vbus_mv, false, connected_wifi_clients, now_ms);
        }

        Ok(sent_frames)
    }

    /// Runs one duty-cycled SX1262 receive & directed-routing forward cycle, returning frames addressed to local Wi-Fi/BLE clients.
    pub async fn step_lora_rx(&mut self, now_ms: u64) -> Result<Vec<Vec<u8>>, RadioError<SpiE, PinE>> {
        let mut rx_buf = [0u8; LORA_MAX_FRAME_LEN];
        let meta = self.radio.receive_duty_cycle(&mut rx_buf).await?;
        let mut local_client_frames = Vec::new();

        if let Ok(frame) = mesh_core::wire::WireFrame::decode(&rx_buf[..meta.len]) {
            let actions = self.controller.router.handle_incoming(
                crate::IFACE_LORA_SUBGHZ,
                None,
                meta.snr_db,
                frame,
                now_ms / 1000,
            );
            for act in actions {
                if let mesh_core::router::RouterAction::Transmit {
                    interface_id,
                    frame: out_f,
                    ..
                } = act
                {
                    if let Ok(raw) = out_f.encode() {
                        if interface_id == crate::IFACE_LORA_SUBGHZ {
                            let _ = self.radio.transmit_frame(&raw).await;
                        } else {
                            local_client_frames.push(raw);
                        }
                    }
                }
            }
        }
        Ok(local_client_frames)
    }
}
