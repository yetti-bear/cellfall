//! Hardware Board Support Package (BSP) for **Heltec WiFi LoRa 32 (V3 / V3.2)**
//! (`ESP32-S3FN8` 8 MB Flash + `Semtech SX1262` 915 MHz LoRa + `SSD1306` 128x64 I2C OLED).

use alloc::vec::Vec;
use embedded_hal::delay::DelayNs;
use embedded_hal::digital::OutputPin;
use embedded_hal::i2c::I2c;
use embedded_hal_async::digital::Wait;
use embedded_hal_async::spi::SpiDevice;
use hal_sx1262::{RadioError, RfRegion, Sx1262Radio};
use mesh_core::airtime::LoRaModulation;
use mesh_core::router::RouterAction;
use mesh_core::wire::{Millis, QoSClass, WireFrame, LORA_MAX_FRAME_LEN};

use crate::{
    Esp32PortalController, OledScreenLines, CAPTIVE_PORTAL_IPV4, IFACE_LORA_SUBGHZ,
    PORTAL_ANNOUNCE_INTERVAL_MS,
};

/// Verified Heltec WiFi LoRa 32 (V3 / V3.2) ESP32-S3FN8 GPIO pin assignments.
pub mod pins {
    pub const LORA_NSS_GPIO: u8 = 8;
    pub const LORA_SCK_GPIO: u8 = 9;
    pub const LORA_MOSI_GPIO: u8 = 10;
    pub const LORA_MISO_GPIO: u8 = 11;
    pub const LORA_RST_GPIO: u8 = 12;
    pub const LORA_BUSY_GPIO: u8 = 13;
    pub const LORA_DIO1_GPIO: u8 = 14;

    pub const VEXT_CTRL_GPIO: u8 = 36;
    pub const OLED_SDA_GPIO: u8 = 17;
    pub const OLED_SCL_GPIO: u8 = 18;
    pub const OLED_RST_GPIO: u8 = 21;
    pub const OLED_I2C_ADDR: u8 = 0x3C;

    pub const USER_PRG_BTN_GPIO: u8 = 0;
    pub const WHITE_LED_GPIO: u8 = 35;
    pub const ADC_CTRL_GPIO: u8 = 37;
    pub const VBAT_ADC_GPIO: u8 = 1;
}

pub const fn adc_mv_to_vbat_mv(adc_pin_mv: u16) -> u16 {
    ((adc_pin_mv as u32 * 490) / 100) as u16
}

pub const fn vbat_mv_to_percent(vbat_mv: u16) -> u8 {
    if vbat_mv <= 3200 {
        0
    } else if vbat_mv >= 4180 {
        100
    } else {
        (((vbat_mv - 3200) as u32 * 100) / (4180 - 3200)) as u8
    }
}

/// Auto-detects the active `ADC_Ctrl` (`GPIO37`) divider polarity across both **Heltec V3 (`V3.0/V3.1`,
/// active-LOW)** and **Heltec V3.2 (active-HIGH)** (`M-plus`):
/// - Returns `Some(pin_mv)` from whichever polarity reads a plausible `2.45 V..5.14 V` (`500..=1050 mV` across `4.90x` divider) cell.
/// - Returns `None` when USB-powered without a connected Li-Ion cell so firmware never signs/transmits a fake `82%` battery level!
pub const fn select_heltec_vbat_adc_mv(mv_ctrl_low: u16, mv_ctrl_high: u16) -> Option<u16> {
    let low_valid = mv_ctrl_low >= 500 && mv_ctrl_low <= 1050;
    let high_valid = mv_ctrl_high >= 500 && mv_ctrl_high <= 1050;
    match (low_valid, high_valid) {
        (true, false) => Some(mv_ctrl_low),
        (false, true) => Some(mv_ctrl_high),
        (true, true) => {
            if mv_ctrl_low >= mv_ctrl_high {
                Some(mv_ctrl_low)
            } else {
                Some(mv_ctrl_high)
            }
        }
        (false, false) => None,
    }
}

/// Castagnoli `CRC-32C` (`0x1EDC6F41`, reflected `0x82F63B78`) for SPI flash identity record integrity (`C-6`).
pub const fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    let mut i = 0;
    while i < bytes.len() {
        crc ^= bytes[i] as u32;
        let mut bit = 0;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
            bit += 1;
        }
        i += 1;
    }
    !crc
}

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

pub struct Ssd1306Oled<I2C, RST, VEXT> {
    pub i2c: I2C,
    pub rst: RST,
    pub vext_active_low: VEXT,
    pub framebuffer: [u8; 1024],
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

    /// Powers `Vext` (`GPIO36` active-LOW) and pulses `OLED_RST` (`GPIO21`) with datasheet-required
    /// `10 ms` rail stabilization and reset recovery delays before I2C command init (`P2-L6`).
    pub fn init_with_delay<D: DelayNs>(
        &mut self,
        delay: &mut D,
    ) -> Result<(), OledError<I2cE, PinE>> {
        self.vext_active_low.set_low().map_err(OledError::Pin)?;
        delay.delay_ms(10);
        self.rst.set_low().map_err(OledError::Pin)?;
        delay.delay_ms(10);
        self.rst.set_high().map_err(OledError::Pin)?;
        delay.delay_ms(10);

        const INIT_CMDS: &[u8] = &[
            0x00, 0xAE, 0xD5, 0x80, 0xA8, 0x3F, 0xD3, 0x00, 0x40, 0x8D, 0x14, 0x20, 0x00, 0xA1,
            0xC8, 0xDA, 0x12, 0x81, 0xCF, 0xD9, 0xF1, 0xDB, 0x40, 0xA4, 0xA6, 0xAF,
        ];
        self.i2c
            .write(pins::OLED_I2C_ADDR, INIT_CMDS)
            .map_err(OledError::I2c)
    }

    pub fn power_off(&mut self) -> Result<(), OledError<I2cE, PinE>> {
        let _ = self.i2c.write(pins::OLED_I2C_ADDR, &[0x00, 0xAE]);
        self.vext_active_low.set_high().map_err(OledError::Pin)
    }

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
        const WINDOW_CMDS: &[u8] = &[0x00, 0x21, 0x00, 0x7F, 0x22, 0x00, 0x07];
        self.i2c
            .write(pins::OLED_I2C_ADDR, WINDOW_CMDS)
            .map_err(OledError::I2c)?;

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

pub const fn glyph_5x7(ch: u8) -> [u8; 5] {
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
        b'O' => [0x3E, 0x41, 0x41, 0x41, 0x3E],
        b'0' => [0x3E, 0x51, 0x49, 0x45, 0x3E],
        b'P' => [0x7F, 0x09, 0x09, 0x09, 0x06],
        b'Q' => [0x3E, 0x41, 0x51, 0x21, 0x5E],
        b'R' => [0x7F, 0x09, 0x19, 0x29, 0x46],
        b'S' => [0x46, 0x49, 0x49, 0x49, 0x31],
        b'5' => [0x27, 0x45, 0x45, 0x45, 0x39],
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
        b'?' => [0x02, 0x01, 0x51, 0x09, 0x06],
        b'%' => [0x23, 0x13, 0x08, 0x64, 0x62],
        b'\'' => [0x00, 0x05, 0x03, 0x00, 0x00],
        b'/' => [0x20, 0x10, 0x08, 0x04, 0x02],
        b'(' => [0x00, 0x1C, 0x22, 0x41, 0x00],
        b')' => [0x00, 0x41, 0x22, 0x1C, 0x00],
        b'+' => [0x08, 0x08, 0x3E, 0x08, 0x08],
        b'_' => [0x40, 0x40, 0x40, 0x40, 0x40],
        b'-' => [0x08, 0x08, 0x08, 0x08, 0x08],
        b'.' => [0x00, 0x60, 0x60, 0x00, 0x00],
        b' ' => [0x00, 0x00, 0x00, 0x00, 0x00],
        _ => [0x7F, 0x41, 0x41, 0x41, 0x7F],
    }
}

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

pub fn route_captive_http_request<'a>(
    raw_request: &[u8],
    assets: &'a PortalAssetBundle<'a>,
) -> CaptiveHttpResponse<'a> {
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

/// Strict Captive-Portal `Content-Security-Policy` header shared with `mesh-gateway` (`L-01`, `P2-12`).
pub const CAPTIVE_PORTAL_CSP_VALUE: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self' ws: wss:; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'";

/// Serializes a `CaptiveHttpResponse` into a complete HTTP/1.1 wire response carrying mandatory
/// `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store` headers (`L-01`, `P2-12`).
pub fn format_captive_http_response(resp: CaptiveHttpResponse<'_>) -> Vec<u8> {
    match resp {
        CaptiveHttpResponse::GzippedAsset {
            content_type,
            body_gz,
        } => {
            let hdr = alloc::format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nContent-Security-Policy: {CAPTIVE_PORTAL_CSP_VALUE}\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
                body_gz.len()
            );
            let mut out = Vec::with_capacity(hdr.len() + body_gz.len());
            out.extend_from_slice(hdr.as_bytes());
            out.extend_from_slice(body_gz);
            out
        }
        CaptiveHttpResponse::CaptiveRedirect302 { location } => alloc::format!(
            "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nContent-Security-Policy: {CAPTIVE_PORTAL_CSP_VALUE}\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
        )
        .into_bytes(),
        CaptiveHttpResponse::NotFound404 => alloc::format!(
            "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 9\r\nContent-Security-Policy: {CAPTIVE_PORTAL_CSP_VALUE}\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\nNot Found"
        )
        .into_bytes(),
    }
}

/// RFC 1035 & EDNS0-compliant captive DNS responder (`D-10`):
/// - Parses the first `QNAME` label-by-label (`<= 255` bytes, rejecting malformed/pointer labels) + `QTYPE` + `QCLASS`,
///   stripping any trailing `EDNS0` `OPT` Additional RRs so the Answer RR is NEVER appended after Additional!
/// - Returns a 16-byte `Type A` (`192.168.4.1`) answer for `A` (`1`) / `ANY` (`255`) `IN` queries, and a clean
///   `NOERROR` `NODATA` (`ANCOUNT = 0`) reply for `AAAA` (`28`) / other record types so dual-stack iOS/Android resolvers succeed.
pub fn encode_captive_dns_wildcard_reply(query: &[u8], out_buf: &mut [u8; 512]) -> Option<usize> {
    if query.len() < 17 {
        return None;
    }
    // Must be a standard DNS query (QR == 0, OPCODE == 0)
    if (query[2] & 0xF8) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([query[4], query[5]]);
    if qdcount == 0 {
        return None;
    }

    // Walk first Question's QNAME starting at byte 12
    let mut pos = 12usize;
    let mut name_len = 0usize;
    loop {
        if pos >= query.len() {
            return None;
        }
        let label_len = query[pos] as usize;
        if label_len == 0 {
            pos += 1;
            break;
        }
        // Reject RFC 1035 compression pointers or oversized labels (>63) inside first QNAME
        if label_len > 63 || pos + 1 + label_len >= query.len() {
            return None;
        }
        name_len += 1 + label_len;
        if name_len > 255 {
            return None;
        }
        pos += 1 + label_len;
    }

    // Require 4 bytes for QTYPE (2B) + QCLASS (2B)
    if pos + 4 > query.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([query[pos], query[pos + 1]]);
    let qclass = u16::from_be_bytes([query[pos + 2], query[pos + 3]]);
    let question_end = pos + 4;

    if question_end + 16 > out_buf.len() {
        return None;
    }

    // Copy 12-byte Header + clean single Question section ONLY (stripping trailing EDNS0 OPT Additional records!)
    out_buf[..question_end].copy_from_slice(&query[..question_end]);
    let rd_bit = query[2] & 0x01;
    // QR=1, OPCODE=0, AA=1, TC=0, RD=preserved; RA=0, Z=0, RCODE=0 (NOERROR)
    out_buf[2] = 0x84 | rd_bit;
    out_buf[3] = 0x00;

    let is_ipv4_query = (qtype == 1 || qtype == 255) && (qclass == 1 || qclass == 255);
    if is_ipv4_query {
        // QDCOUNT=1, ANCOUNT=1, NSCOUNT=0, ARCOUNT=0
        out_buf[4..12].copy_from_slice(&[0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
        let answer_rr: [u8; 16] = [
            0xC0,
            0x0C, // Name pointer to QNAME at offset 12
            0x00,
            0x01, // TYPE = A (1)
            0x00,
            0x01, // CLASS = IN (1)
            0x00,
            0x00,
            0x00,
            0x1E, // TTL = 30s
            0x00,
            0x04, // RDLENGTH = 4
            CAPTIVE_PORTAL_IPV4[0],
            CAPTIVE_PORTAL_IPV4[1],
            CAPTIVE_PORTAL_IPV4[2],
            CAPTIVE_PORTAL_IPV4[3],
        ];
        out_buf[question_end..question_end + 16].copy_from_slice(&answer_rr);
        Some(question_end + 16)
    } else {
        // Clean NOERROR NODATA (QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0) for AAAA/HTTPS/SVCB queries
        out_buf[4..12].copy_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        Some(question_end)
    }
}

#[derive(Debug, Clone)]
struct ScheduledHeltecLoRaTx {
    due_ms: u64,
    cad_retries: u8,
    is_okay_button: bool,
    frame: WireFrame,
}

/// Complete integrated Heltec WiFi LoRa 32 V3 hardware runner combining `Sx1262Radio`,
/// `Esp32PortalController`, `Ssd1306Oled`, `ButtonHoldTracker`, and contention-scheduled LoRa TX (`P2-05`, `P2-21`).
pub struct HeltecV3BoardNode<SPI, NRST, BUSY, DIO1, I2C, OLEDRST, VEXT, DELAY> {
    pub radio: Sx1262Radio<SPI, NRST, BUSY, DIO1, DELAY>,
    pub controller: Esp32PortalController,
    pub oled: Ssd1306Oled<I2C, OLEDRST, VEXT>,
    pub button: ButtonHoldTracker,
    tx_queue: Vec<ScheduledHeltecLoRaTx>,
    next_announce_due_ms: u64,
    prng_state: u64,
    last_batt_pct: u8,
}

impl<SPI, NRST, BUSY, DIO1, I2C, OLEDRST, VEXT, DELAY, SpiE, PinE, I2cE>
    HeltecV3BoardNode<SPI, NRST, BUSY, DIO1, I2C, OLEDRST, VEXT, DELAY>
where
    SPI: SpiDevice<Error = SpiE>,
    NRST: OutputPin<Error = PinE>,
    BUSY: Wait<Error = PinE>,
    DIO1: Wait<Error = PinE>,
    I2C: I2c<Error = I2cE>,
    OLEDRST: OutputPin<Error = PinE>,
    VEXT: OutputPin<Error = PinE>,
    DELAY: DelayNs,
{
    pub const MAX_TX_QUEUE: usize = 32;

    pub fn new_with_delay(
        mut efuse_seed: [u8; 32],
        owner_label: &str,
        region: RfRegion,
        spi: SPI,
        nrst: NRST,
        busy: BUSY,
        dio1: DIO1,
        delay: DELAY,
        i2c: I2C,
        oled_rst: OLEDRST,
        vext_active_low: VEXT,
    ) -> Self {
        use zeroize::Zeroize;
        let modulation = match region {
            RfRegion::Us915 | RfRegion::Au915 => LoRaModulation::DTS_SF9_500K,
            RfRegion::Eu868 => LoRaModulation::URBAN_SF9_250K,
        };
        let radio =
            Sx1262Radio::new_with_delay(spi, nrst, busy, dio1, delay, region, modulation);
        let mut prng_key = blake3::derive_key("cellfall.esp32s3.prng.v2", &efuse_seed);
        let controller = Esp32PortalController::new(efuse_seed, owner_label, region);
        efuse_seed.zeroize();
        let oled = Ssd1306Oled::new(i2c, oled_rst, vext_active_low);
        let mut seed_u64 = u64::from_le_bytes([
            prng_key[0],
            prng_key[1],
            prng_key[2],
            prng_key[3],
            prng_key[4],
            prng_key[5],
            prng_key[6],
            prng_key[7],
        ]);
        prng_key.zeroize();
        if seed_u64 == 0 {
            seed_u64 = 0xCAFE_BABE_1234_5678;
        }
        let boot_jitter_ms = 500 + (heltec_xorshift64(&mut seed_u64) % 8_001);

        Self {
            radio,
            controller,
            oled,
            button: ButtonHoldTracker::new(),
            tx_queue: Vec::with_capacity(8),
            next_announce_due_ms: boot_jitter_ms,
            prng_state: seed_u64,
            last_batt_pct: 101, // 101 = USB / N/A until real LiPo ADC sample verifies (`M-plus`)
        }
    }

    pub async fn boot(
        &mut self,
        default_slot: u8,
        vbus_mv: u16,
        adc_pin_mv: Option<u16>,
        now_ms: u64,
    ) -> Result<(), RadioError<SpiE, PinE>> {
        self.radio.init(default_slot).await?;
        self.controller.update_power_policy(vbus_mv, false, 0, now_ms);
        let batt_pct = match adc_pin_mv {
            Some(mv) => vbat_mv_to_percent(adc_mv_to_vbat_mv(mv)),
            None => 101,
        };
        self.last_batt_pct = batt_pct;
        let lines = self.controller.render_oled_lines(batt_pct, now_ms);
        let _ = self.oled.init_with_delay(self.radio.delay_mut());
        let _ = self.oled.draw_lines(&lines);
        Ok(())
    }

    fn enqueue_lora_tx(&mut self, due_ms: u64, is_okay_button: bool, frame: WireFrame) {
        if self.tx_queue.len() >= Self::MAX_TX_QUEUE {
            if let Some((worst_idx, worst)) = self
                .tx_queue
                .iter()
                .enumerate()
                .max_by_key(|(_, item)| (item.frame.header.qos as u8, item.due_ms))
            {
                if (frame.header.qos as u8) < (worst.frame.header.qos as u8) {
                    self.tx_queue.swap_remove(worst_idx);
                } else {
                    return;
                }
            }
        }
        self.tx_queue.push(ScheduledHeltecLoRaTx {
            due_ms,
            cad_retries: 0,
            is_okay_button,
            frame,
        });
    }

    pub fn next_rx_slice_ms(&self, now_ms: u64) -> u32 {
        let mut earliest = 250u64;
        for item in &self.tx_queue {
            let rem = item.due_ms.saturating_sub(now_ms).max(15);
            if rem < earliest {
                earliest = rem;
            }
        }
        earliest as u32
    }

    pub async fn flush_due_lora_tx(&mut self, now_ms: u64) -> Result<usize, RadioError<SpiE, PinE>> {
        self.tx_queue.sort_by(|a, b| {
            (a.frame.header.qos as u8, a.due_ms).cmp(&(b.frame.header.qos as u8, b.due_ms))
        });

        let mut sent = 0usize;
        let mut okay_tx_completed = false;
        let mut remaining = Vec::with_capacity(self.tx_queue.len());
        let drained: Vec<ScheduledHeltecLoRaTx> = self.tx_queue.drain(..).collect();

        for mut item in drained {
            if item.due_ms > now_ms {
                remaining.push(item);
                continue;
            }
            if !item.is_okay_button
                && self
                    .controller
                    .router
                    .should_suppress_scheduled_rebroadcast(&item.frame, now_ms / 1000)
            {
                continue;
            }
            let Ok(raw) = item.frame.encode() else {
                continue;
            };
            match self.radio.transmit_frame(&raw).await {
                Ok(()) => {
                    sent += 1;
                    if item.is_okay_button {
                        okay_tx_completed = true;
                    }
                }
                Err(RadioError::ChannelBusyCadDetected) => {
                    let max_retries = if item.frame.header.qos == QoSClass::P0Sos {
                        5
                    } else {
                        3
                    };
                    if item.cad_retries < max_retries {
                        item.cad_retries += 1;
                        let backoff_ms = 50 + (heltec_xorshift64(&mut self.prng_state) % 351);
                        item.due_ms = now_ms.saturating_add(backoff_ms);
                        remaining.push(item);
                    }
                }
                Err(RadioError::Timeout)
                | Err(RadioError::FrameTooLarge)
                | Err(RadioError::CrcError) => {}
                Err(e) => {
                    self.tx_queue = remaining;
                    return Err(e);
                }
            }
        }
        self.tx_queue = remaining;

        if okay_tx_completed {
            self.controller.mark_okay_rf_transmitted(now_ms);
            let lines = self.controller.render_oled_lines(self.last_batt_pct, now_ms);
            let _ = self.oled.draw_lines(&lines);
        }
        Ok(sent)
    }

    pub async fn poll_button_and_power(
        &mut self,
        gpio0_is_low: bool,
        vbus_mv: u16,
        adc_pin_mv: Option<u16>,
        connected_wifi_clients: u8,
        lat_e6: i32,
        lon_e6: i32,
        now_ms: u64,
    ) -> Result<usize, RadioError<SpiE, PinE>> {
        let batt_pct = match adc_pin_mv {
            Some(mv) => vbat_mv_to_percent(adc_mv_to_vbat_mv(mv)),
            None => 0, // Unknown / USB-only (`0` in signed triage record, `101` `"USB / N/A"` on OLED!)
        };
        let oled_batt_pct = if adc_pin_mv.is_some() { batt_pct } else { 101 };
        self.last_batt_pct = oled_batt_pct;

        if let Some(held_ms) = self.button.sample(gpio0_is_low, now_ms) {
            let frames = self.controller.handle_physical_button(
                held_ms,
                vbus_mv,
                batt_pct,
                lat_e6,
                lon_e6,
                now_ms,
            );
            // Render honest QUEUED state first, then upgrade to TX DONE only after transmit_frame succeeds (`D-11`, `P2-05`)!
            let queued_lines = self.controller.render_oled_lines(oled_batt_pct, now_ms);
            let _ = self.oled.draw_lines(&queued_lines);

            for f in frames {
                self.enqueue_lora_tx(now_ms, true, f);
            }
            self.flush_due_lora_tx(now_ms).await
        } else {
            self.controller
                .update_power_policy(vbus_mv, false, connected_wifi_clients, now_ms);
            self.flush_due_lora_tx(now_ms).await
        }
    }

    fn stage_router_actions(
        &mut self,
        now_ms: u64,
        actions: Vec<RouterAction>,
        local_out: &mut Vec<Vec<u8>>,
    ) {
        for act in actions {
            if let RouterAction::Transmit {
                interface_id,
                delay_ms,
                frame: out_f,
            } = act
            {
                if interface_id == IFACE_LORA_SUBGHZ {
                    self.enqueue_lora_tx(now_ms.saturating_add(delay_ms as u64), false, out_f);
                } else if let Ok(raw) = out_f.encode() {
                    local_out.push(raw);
                }
            }
        }
    }

    /// Injects a validated `WireFrame` arriving from a local USB-Serial/UART SLIP gateway host
    /// (`mesh-gateway --lora-serial`) for immediate CAD-backed 915 MHz LoRa transmission (`P2-04`, `P2-06`).
    pub async fn bridge_host_slip_frame_to_rf(
        &mut self,
        raw_frame: &[u8],
        now_ms: u64,
    ) -> Result<bool, RadioError<SpiE, PinE>> {
        let Ok(frame) = WireFrame::decode(raw_frame) else {
            return Ok(false);
        };
        self.enqueue_lora_tx(now_ms, false, frame);
        let sent = self.flush_due_lora_tx(now_ms).await?;
        Ok(sent > 0 || !self.tx_queue.is_empty())
    }

    /// Runs periodic `poll_timers` + jittered `originate_announce` (`B-02`, `P2-L6`), due scheduled TX (`P2-21`),
    /// and one bounded SX1262 RX slice, confirming `"I'M OKAY"` on OLED ONLY when overhearing a neighbor repeat (`P2-05`).
    pub async fn step_lora_rx(&mut self, now_ms: u64) -> Result<Vec<Vec<u8>>, RadioError<SpiE, PinE>> {
        let mut local_client_frames = Vec::new();

        let timer_actions = self
            .controller
            .router
            .poll_timers(Millis::from_ms(now_ms));
        self.stage_router_actions(now_ms, timer_actions, &mut local_client_frames);

        if now_ms >= self.next_announce_due_ms {
            let jitter_ms = heltec_xorshift64(&mut self.prng_state) % 15_000;
            self.next_announce_due_ms = now_ms
                .saturating_add(PORTAL_ANNOUNCE_INTERVAL_MS)
                .saturating_add(jitter_ms);
            let ann_actions = self.controller.router.originate_announce(now_ms / 1000);
            self.stage_router_actions(now_ms, ann_actions, &mut local_client_frames);
        }
        let _ = self.controller.drain_flash_spill();
        let _ = self.flush_due_lora_tx(now_ms).await?;

        let slice_ms = self.next_rx_slice_ms(now_ms);
        let mut rx_buf = [0u8; LORA_MAX_FRAME_LEN];
        match self.radio.receive_bounded(slice_ms, &mut rx_buf).await {
            Ok(meta) => {
                // Always mirror raw valid RF frames up to any attached USB-Serial SLIP `mesh-gateway` host (`P2-04`, `P2-06`).
                if let Ok(frame) = WireFrame::decode(&rx_buf[..meta.len]) {
                    local_client_frames.push(rx_buf[..meta.len].to_vec());

                    // P2-05: Confirm `"I'M OKAY"` on OLED STRICTLY when overhearing a neighbor's repeat (`hop_count >= 1`)
                    // of our own signed `(local_id, pending_okay_packet_id)` BEFORE `handle_incoming` drops `source == local_id`!
                    if self.controller.observe_overheard_rf_frame(&frame, now_ms) {
                        let lines = self.controller.render_oled_lines(self.last_batt_pct, now_ms);
                        let _ = self.oled.draw_lines(&lines);
                    }

                    let actions = self.controller.router.handle_incoming(
                        IFACE_LORA_SUBGHZ,
                        None,
                        meta.snr_db,
                        frame,
                        Millis::from_ms(now_ms),
                    );
                    self.stage_router_actions(now_ms, actions, &mut local_client_frames);
                    let _ = self.controller.drain_flash_spill();
                    let _ = self.flush_due_lora_tx(now_ms).await?;
                }
                Ok(local_client_frames)
            }
            Err(RadioError::Timeout) | Err(RadioError::CrcError) => Ok(local_client_frames),
            Err(e) => Err(e),
        }
    }
}

#[inline]
fn heltec_xorshift64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}
