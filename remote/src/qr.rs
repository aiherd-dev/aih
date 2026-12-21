//! The join URL as something a phone camera can read.
//!
//! Three surfaces render it — the terminal on `aih serve --proxy`, the mac
//! app's toolbar popover, and the dashboard — because the useful one is
//! whichever is already in front of you when you pick up the phone.

use qrcode::render::{svg, unicode};
use qrcode::{EcLevel, QrCode};

use crate::error::{AppError, Result};

fn encode(url: &str) -> Result<QrCode> {
    // Low EC: these URLs are long (64 hex characters of secret), and every
    // level up costs modules, which costs scannability on a terminal.
    QrCode::with_error_correction_level(url, EcLevel::L)
        .map_err(|e| AppError::HttpError(format!("cannot encode QR: {e}")))
}

/// Half-block Unicode, light modules as the "dark" glyph.
///
/// Terminals are usually dark and QR readers expect dark-on-light, so the
/// palette is inverted on purpose: what prints solid is the *quiet* zone.
pub fn terminal(url: &str) -> Result<String> {
    Ok(encode(url)?
        .render::<unicode::Dense1x2>()
        .dark_color(unicode::Dense1x2::Light)
        .light_color(unicode::Dense1x2::Dark)
        .quiet_zone(true)
        .build())
}

/// Scalable, so the dashboard can size it without re-encoding.
pub fn svg(url: &str) -> Result<String> {
    Ok(encode(url)?
        .render()
        .min_dimensions(240, 240)
        .dark_color(svg::Color("#000000"))
        .light_color(svg::Color("#ffffff"))
        .quiet_zone(true)
        .build())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LONG: &str = "https://web.aiherd.dev/#s=\
        0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\
        &p=oci01.aiherd.dev";

    #[test]
    fn encodes_a_full_length_join_url() {
        // The real thing is 64 hex characters of secret plus the host; if EC
        // level or version limits ever stop fitting that, fail here.
        let out = terminal(LONG).unwrap();
        assert!(out.lines().count() > 10);
    }

    #[test]
    fn private_pairing_link_fits_a_terminal_qr() {
        let hex = "abcdef0123456789".repeat(4);
        let link = format!("aih+relay://relay.tail123abc.ts.net?s={hex}&g={hex}");
        assert!(encode(&link).unwrap().width() <= 49);
        let long_host =
            format!("aih+relay://relay-example-host.tail123abc.ts.net:8443?s={hex}&g={hex}");
        assert!(encode(&long_host).unwrap().width() <= 53);
    }

    #[test]
    fn svg_is_svg_and_scales() {
        let out = svg(LONG).unwrap();
        assert!(out.starts_with("<?xml") || out.contains("<svg"));
        assert!(out.contains("</svg>"));
    }
}
