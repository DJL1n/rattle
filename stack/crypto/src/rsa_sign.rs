//! RSA signatures with a private key: PKCS#1 v1.5 (RFC 8017, 8.2.1), with SHA-256, SHA-384 and
//! SHA-512. For services that take nothing else, such as the `RS256` tokens of a cloud's service
//! account. There is no key generation, no decryption and no PSS signature.
//!
//! ```text
//! PrivateKey::from_components(modulus, exponent, private_exponent) -> Result<PrivateKey, Error>
//! key.sign_pkcs1_v15(Hash::Sha256, message)                        -> Result<Vec<u8>, Error>
//! ```
//!
//! # The secret is the private exponent
//!
//! [`crate::rsa`] reads public data and branches on it. Here no branch and no index depends on the
//! private exponent or on a number that it made:
//!
//! - The exponent is always read as wide as the modulus, four bits at a time from the top, and
//!   leading zeros cost as much as other bits.
//! - Each four bits cost four squarings and one product, for zero too. The factor comes out of its
//!   table by reading all sixteen entries and keeping one with a mask.
//! - The Montgomery product always does its last subtraction and keeps one of the two results with a
//!   mask. That subtraction, done only when needed, is the classic leak of this method.
//!
//! **Nothing checks this by machine**: a compiler may turn a mask into a branch, and that a
//! multiplication takes the same time for all values is a property of the processor. The message to
//! sign is not blinded with a random factor either.
//!
//! # A wrong signature never leaves
//!
//! The usual shortcut computes modulo the two primes of the key. It is about four times as fast, and
//! one mistake of the processor in it gives a signature from which anybody can compute the key (Boneh,
//! DeMillo and Lipton, 1997). This module does not use the primes. It also checks each signature with
//! the public key before it returns it, by the separate code of [`crate::rsa`], and
//! `from_components` makes one signature as a trial, so a private exponent that does not belong to the
//! modulus is refused at once.
//!
//! The key is in ordinary memory and is not wiped when it is dropped. No function panics on any input.
//!
//! Status: plain Rust, tested against signatures made by Python and by OpenSSL, not proved, no outside
//! review.

use crate::rsa::{limbs_to_be, verify_pkcs1_v15, Error, Hash, PublicKey};

/// The private key of an RSA signer.
#[derive(Clone)]
pub struct PrivateKey {
    public: PublicKey,
    /// The private exponent, in as many limbs as the modulus has, least significant first.
    d: Vec<u64>,
}

impl std::fmt::Debug for PrivateKey {
    /// Never prints the key.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PrivateKey(..)")
    }
}

impl PrivateKey {
    /// A key from the big-endian modulus, public exponent and private exponent, as `RSAPrivateKey`
    /// holds them, without the sign byte. The first two must be what
    /// [`PublicKey::from_components`] accepts. A private exponent that is longer than the modulus, or
    /// is not the one of the other two, is [`Error::InvalidKey`].
    pub fn from_components(modulus: &[u8], exponent: &[u8], private_exponent: &[u8]) -> Result<PrivateKey, Error> {
        let public = PublicKey::from_components(modulus, exponent)?;
        if private_exponent.len() > modulus.len() {
            return Err(Error::InvalidKey);
        }
        let d = fixed_limbs(private_exponent, public.n.len());
        let key = PrivateKey { public, d };
        key.sign_pkcs1_v15(Hash::Sha256, b"trial").map_err(|_| Error::InvalidKey)?;
        Ok(key)
    }

    /// The public half.
    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// The PKCS#1 v1.5 signature of `message`, as long as the modulus. The same key and message always
    /// give the same one. [`Error::VerificationFailed`] means that the computer made a mistake; nothing
    /// of the wrong signature is returned.
    pub fn sign_pkcs1_v15(&self, hash: Hash, message: &[u8]) -> Result<Vec<u8>, Error> {
        let block = encoded(hash, message, self.public.byte_len);
        let number = self.pow_d(&fixed_limbs(&block, self.public.n.len()));
        let signature = limbs_to_be(&number, self.public.byte_len);
        verify_pkcs1_v15(&self.public, hash, message, &signature)?;
        Ok(signature)
    }

    /// `base ^ d mod n` for `base < n`. See the module doc for what must not depend on `d`.
    fn pow_d(&self, base: &[u64]) -> Vec<u64> {
        let key = &self.public;
        let mut one = vec![0u64; key.n.len()];
        one[0] = 1;
        let r2 = key.r_squared();
        // base^0 to base^15 in Montgomery form.
        let x = product(key, base, &r2);
        let mut powers = vec![product(key, &one, &r2)];
        for i in 1..16 {
            powers.push(product(key, &powers[i - 1], &x));
        }
        let mut acc = powers[0].clone();
        for limb in self.d.iter().rev() {
            for shift in (0..16).rev() {
                for _ in 0..4 {
                    acc = product(key, &acc, &acc);
                }
                acc = product(key, &acc, &pick(&powers, (limb >> (4 * shift)) & 15));
            }
        }
        product(key, &acc, &one)
    }
}

/// `00 01 FF..FF 00 DigestInfo`, `len` bytes long (RFC 8017, 9.2). The smallest modulus has 256 bytes
/// and the longest `DigestInfo` 83, so there is always room.
fn encoded(hash: Hash, message: &[u8], len: usize) -> Vec<u8> {
    let info = [hash.digest_info_prefix(), &hash.digest(message)].concat();
    let mut block = vec![0xFF; len.saturating_sub(info.len() + 1)];
    block[0] = 0;
    block[1] = 1;
    block.push(0);
    block.extend_from_slice(&info);
    block
}

/// Big-endian bytes as exactly `k` limbs, least significant first. `bytes` has at most `8 k` bytes.
/// Zeros at the top stay, so that the time does not tell how many there are.
fn fixed_limbs(bytes: &[u8], k: usize) -> Vec<u64> {
    let mut limbs = vec![0u64; k];
    for (i, &b) in bytes.iter().rev().enumerate() {
        limbs[i / 8] |= u64::from(b) << (8 * (i % 8));
    }
    limbs
}

/// All ones if `bit` is 1, zero if it is 0. `black_box` asks the compiler not to look for a branch.
fn mask(bit: u64) -> u64 {
    std::hint::black_box(bit).wrapping_neg()
}

/// `table[index]`, reading every entry.
fn pick(table: &[Vec<u64>], index: u64) -> Vec<u64> {
    let mut out = vec![0u64; table[0].len()];
    for (i, entry) in table.iter().enumerate() {
        // The top bit of (difference - 1) is set only if the difference, below 2^63, is 0.
        let keep = mask(((i as u64 ^ index).wrapping_sub(1)) >> 63);
        for (o, e) in out.iter_mut().zip(entry) {
            *o |= e & keep;
        }
    }
    out
}

/// The Montgomery product `a * b / R mod n` for `a, b < n`, all with as many limbs as `n` (the CIOS
/// method of Koc, Acar and Kaliski, 1996). The result is below `n`.
fn product(key: &PublicKey, a: &[u64], b: &[u64]) -> Vec<u64> {
    let n = &key.n;
    let k = n.len();
    // The running sum stays below 2n * 2^64, so k + 2 limbs hold it.
    let mut t = vec![0u64; k + 2];
    for &bi in b {
        let mut carry = 0u128;
        for j in 0..k {
            let cur = u128::from(t[j]) + u128::from(a[j]) * u128::from(bi) + carry;
            t[j] = cur as u64;
            carry = cur >> 64;
        }
        let cur = u128::from(t[k]) + carry;
        t[k] = cur as u64;
        t[k + 1] = (cur >> 64) as u64;

        // Add the multiple of n that makes the lowest limb zero, and drop that limb.
        let m = t[0].wrapping_mul(key.n0);
        let mut carry = (u128::from(t[0]) + u128::from(m) * u128::from(n[0])) >> 64;
        for j in 1..k {
            let cur = u128::from(t[j]) + u128::from(m) * u128::from(n[j]) + carry;
            t[j - 1] = cur as u64;
            carry = cur >> 64;
        }
        let cur = u128::from(t[k]) + carry;
        t[k - 1] = cur as u64;
        t[k] = t[k + 1] + (cur >> 64) as u64;
    }
    // t < 2n. Take n away always, and keep t only if that went below zero.
    let mut out = vec![0u64; k];
    let mut borrow = 0u64;
    for j in 0..k {
        let (d1, b1) = t[j].overflowing_sub(n[j]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        out[j] = d2;
        borrow = u64::from(b1 | b2);
    }
    // t[k] is 0 or 1. With 1, the subtraction borrows from it and the result is right.
    let keep = mask(borrow & (t[k] ^ 1));
    for j in 0..k {
        out[j] = (t[j] & keep) | (out[j] & !keep);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        let s = if s.len() % 2 == 1 { format!("0{s}") } else { s.to_string() };
        (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
    }

    /// Modulus, exponent and private exponent of each made key, with its lines `pkcs1 HASH MESSAGE SIGNATURE`.
    #[allow(clippy::type_complexity)]
    fn made() -> Vec<([Vec<u8>; 3], Vec<(Hash, Vec<u8>, Vec<u8>)>)> {
        let mut private = include_str!("../testdata/rsa_private_made.txt").lines().filter(|l| !l.starts_with('#'));
        let mut keys: Vec<([Vec<u8>; 3], Vec<_>)> = Vec::new();
        for line in include_str!("../testdata/rsa_made.txt").lines() {
            let f: Vec<&str> = line.split(' ').collect();
            match f[0] {
                "key" => {
                    let (bits, d) = private.next().unwrap().split_once(' ').unwrap();
                    assert_eq!(bits, f[1]);
                    keys.push(([unhex(f[2]), unhex(f[3]), unhex(d)], Vec::new()));
                }
                "pkcs1" => {
                    let hash = match f[1] {
                        "sha256" => Hash::Sha256,
                        "sha384" => Hash::Sha384,
                        _ => Hash::Sha512,
                    };
                    keys.last_mut().unwrap().1.push((hash, unhex(f[2]), unhex(f[3])));
                }
                _ => {}
            }
        }
        assert_eq!(keys.len(), 6);
        keys
    }

    fn first() -> [Vec<u8>; 3] {
        made().swap_remove(0).0
    }

    /// Python made the same signatures, with its own arithmetic: moduli of 2048 to 4096 bits, three of them
    /// not a whole number of bytes long, and the public exponents 3, 17, 65537 and 2^32 - 1.
    #[test]
    fn signatures_are_those_that_python_makes() {
        for ([n, e, d], signatures) in made() {
            let key = PrivateKey::from_components(&n, &e, &d).unwrap();
            assert_eq!(signatures.len(), 3);
            for (hash, message, signature) in signatures {
                assert_eq!(key.sign_pkcs1_v15(hash, &message).unwrap(), signature, "{} bits, {hash:?}", key.public_key().bits());
            }
        }
    }

    #[test]
    fn a_private_exponent_must_belong_to_the_modulus() {
        let [n, e, d] = first();
        let refused = |d: &[u8]| assert_eq!(PrivateKey::from_components(&n, &e, d).err(), Some(Error::InvalidKey));
        refused(&[]);
        refused(&[0]);
        refused(&[1]);
        refused(&e);
        refused(&n);
        let mut other = d.clone();
        *other.last_mut().unwrap() ^= 2;
        refused(&other);
        // One byte longer than the modulus, and much longer: refused, not a panic.
        refused(&[&vec![0; n.len() + 1 - d.len()][..], &d].concat());
        refused(&[7; 5000]);
        // Zeros in front, up to the length of the modulus, are the same number.
        let long = [&vec![0; n.len() - d.len()][..], &d].concat();
        assert!(PrivateKey::from_components(&n, &e, &long).is_ok());
        // The public half has the rules of `rsa`.
        assert_eq!(PrivateKey::from_components(&n[1..], &e, &d).err(), Some(Error::InvalidKey));
        assert_eq!(PrivateKey::from_components(&n, &[2], &d).err(), Some(Error::InvalidKey));
    }

    #[test]
    fn a_wrong_signature_is_not_returned() {
        let [n, e, d] = first();
        let mut key = PrivateKey::from_components(&n, &e, &d).unwrap();
        // What a mistake in the computation would do.
        key.d[3] ^= 1 << 20;
        assert_eq!(key.sign_pkcs1_v15(Hash::Sha256, b"message"), Err(Error::VerificationFailed));
    }

    #[test]
    fn debug_does_not_print_the_key() {
        let [n, e, d] = first();
        assert_eq!(format!("{:?}", PrivateKey::from_components(&n, &e, &d).unwrap()), "PrivateKey(..)");
    }

    /// The masked product against the plain one of `rsa`, at the edges where the last subtraction changes:
    /// 0, 1, n - 1, and numbers whose top limb is that of n or all ones below it.
    #[test]
    fn the_product_is_that_of_the_plain_code() {
        for ([n, e, _], _) in made() {
            let key = PublicKey::from_components(&n, &e).unwrap();
            let k = key.n.len();
            let mut one = vec![0u64; k];
            one[0] = 1;
            let mut last = key.n.clone();
            last[0] -= 1;
            let mut low = vec![u64::MAX; k];
            low[k - 1] = key.n[k - 1] - 1;
            let mut numbers = vec![vec![0u64; k], one, last, low, key.r_squared()];
            for i in 0..40 {
                let next = key.mont_mul(&numbers[i + 1], &numbers[i + 4]);
                numbers.push(next);
            }
            for a in &numbers {
                for b in &numbers {
                    assert_eq!(product(&key, a, b), key.mont_mul(a, b));
                }
            }
        }
    }

    #[test]
    fn a_pick_is_the_entry_at_the_index() {
        let table: Vec<Vec<u64>> = (0..16).map(|i| vec![i, u64::MAX - i, 1 << i]).collect();
        for i in 0..16 {
            assert_eq!(pick(&table, i), table[i as usize]);
        }
    }
}
