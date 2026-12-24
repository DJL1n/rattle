// Copyright 2026 Open Rattle contributors
// SPDX-License-Identifier: Apache-2.0

//! Integers.

use crate::{edge, mix, next};

pub fn wide_products(seed: u64) -> u64 {
    let (mut state, mut sum) = (seed, 0);
    for _ in 0..500 {
        let (a, b) = (edge(&mut state), edge(&mut state));
        let product = a as u128 * b as u128;
        mix(&mut sum, product as u64);
        mix(&mut sum, (product >> 64) as u64);
        let signed = (a as i64 as i128).wrapping_mul(b as i64 as i128);
        mix(&mut sum, (signed >> 64) as u64);
        let total = product.wrapping_add((b as u128) << 64).wrapping_sub(a as u128);
        mix(&mut sum, (total >> 64) as u64);
    }
    sum
}

pub fn wide_quotients(seed: u64) -> u64 {
    let (mut state, mut sum) = (seed, 0);
    for _ in 0..200 {
        let number = ((edge(&mut state) as u128) << 64) | edge(&mut state) as u128;
        let by = (((edge(&mut state) as u128) << 64) | edge(&mut state) as u128) >> (next(&mut state) % 128);
        let by = if by == 0 { 7 } else { by };
        let (quotient, rest) = (number / by, number % by);
        for part in [quotient, rest] {
            mix(&mut sum, part as u64);
            mix(&mut sum, (part >> 64) as u64);
        }
    }
    sum
}

pub fn quotients(seed: u64) -> u64 {
    let (mut state, mut sum) = (seed, 0);
    for _ in 0..500 {
        let (a, b) = (edge(&mut state), edge(&mut state) | 1);
        mix(&mut sum, a / b);
        mix(&mut sum, a % b);
        mix(&mut sum, a / 10);
        mix(&mut sum, (a as i64).wrapping_div(b as i64) as u64);
        mix(&mut sum, (a as i64).wrapping_rem(b as i64) as u64);
        mix(&mut sum, (a as i64 / 7) as u64);
        mix(&mut sum, (a as i32).wrapping_div(b as i32) as u64);
        mix(&mut sum, (a as u32 % 1000) as u64);
        mix(&mut sum, (a as i8).wrapping_div(b as i8) as u64);
        mix(&mut sum, (a as u16 / (b as u16)) as u64);
    }
    sum
}

pub fn shifts(seed: u64) -> u64 {
    let (mut state, mut sum) = (seed, 0);
    for _ in 0..500 {
        let (a, by) = (edge(&mut state), next(&mut state) as u32);
        mix(&mut sum, a.wrapping_shl(by) ^ a.wrapping_shr(by));
        mix(&mut sum, (a as i64).wrapping_shr(by) as u64);
        mix(&mut sum, (a as i32).wrapping_shr(by) as u64);
        mix(&mut sum, (a as u32).wrapping_shl(by) as u64);
        mix(&mut sum, (a as i16).wrapping_shr(by) as u64);
        mix(&mut sum, (a as u8).wrapping_shl(by) as u64);
        mix(&mut sum, a.rotate_left(by % 64) ^ (a as u32).rotate_right(by % 32) as u64);
        mix(&mut sum, (a as u8).rotate_left(by % 8) as u64);
        let wide = ((a as u128) << 64 | by as u128) >> (by % 128);
        mix(&mut sum, wide as u64 ^ (wide >> 64) as u64);
    }
    sum
}

pub fn comparisons(seed: u64) -> u64 {
    let (mut state, mut sum) = (seed, 0);
    for _ in 0..500 {
        let (a, b) = (edge(&mut state), edge(&mut state));
        let mut bits = 0u64;
        for is_so in [
            a < b,
            a <= b,
            (a as i64) < b as i64,
            (a as i64) >= b as i64,
            (a as i32) < b as i32,
            a as u32 > b as u32,
            (a as i8) <= b as i8,
            a as u16 == b as u16,
            (a as u128) << 64 < (b as u128) << 63,
            a as i64 as i128 > b as i64 as i128,
        ] {
            bits = bits * 2 + is_so as u64;
        }
        mix(&mut sum, bits);
        mix(&mut sum, a.max(b) ^ (a as i64).min(b as i64) as u64);
        mix(&mut sum, a.abs_diff(b));
    }
    sum
}

pub fn saturating(seed: u64) -> u64 {
    let (mut state, mut sum) = (seed, 0);
    for _ in 0..500 {
        let (a, b) = (edge(&mut state), edge(&mut state));
        mix(&mut sum, a.saturating_add(b));
        mix(&mut sum, a.saturating_sub(b));
        mix(&mut sum, (a as i64).saturating_add(b as i64) as u64);
        mix(&mut sum, (a as i32).saturating_sub(b as i32) as u64);
        mix(&mut sum, (a as i8).saturating_mul(b as i8) as u64);
        mix(&mut sum, a.checked_mul(b).unwrap_or(3));
        mix(&mut sum, (a as u8).checked_add(b as u8).map_or(300, |it| it as u64));
        let (total, has_wrapped) = (a as i64).overflowing_add(b as i64);
        mix(&mut sum, total as u64 ^ has_wrapped as u64);
    }
    sum
}

pub fn bits(seed: u64) -> u64 {
    let (mut state, mut sum) = (seed, 0);
    for _ in 0..500 {
        let a = edge(&mut state);
        mix(&mut sum, (a.leading_zeros() + 100 * a.trailing_zeros() + 10000 * a.count_ones()) as u64);
        mix(&mut sum, ((a as u16).leading_zeros() + 100 * (a as u8).trailing_zeros()) as u64);
        mix(&mut sum, a.swap_bytes() ^ (a as u32).swap_bytes() as u64);
        mix(&mut sum, (a as u16).swap_bytes() as u64);
        mix(&mut sum, a & a.wrapping_neg() ^ !(a >> 3));
    }
    sum
}
