// Copyright 2026 Open Rattle contributors
// SPDX-License-Identifier: Apache-2.0
//! Base64 (RFC 4648 section 4), read strictly: whole groups of four, padding only at the end, unused bits zero.

pub fn decode(text: &str) -> Option<Vec<u8>> {
    let digits = text.trim_end_matches('=');
    let padding = text.len() - digits.len();
    if !text.len().is_multiple_of(4) || padding > 2 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    // The bits that are read and not yet written, and how many.
    let (mut waiting, mut count) = (0u32, 0);
    for digit in digits.bytes() {
        let value = match digit {
            b'A'..=b'Z' => digit - b'A',
            b'a'..=b'z' => digit - b'a' + 26,
            b'0'..=b'9' => digit - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        waiting = waiting << 6 | u32::from(value);
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((waiting >> count) as u8);
            waiting &= (1 << count) - 1;
        }
    }
    (waiting == 0).then_some(out)
}
