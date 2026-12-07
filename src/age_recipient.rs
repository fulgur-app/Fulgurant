//! Validation of age recipient strings uploaded by devices as their public key.
//!
//! age encodes recipients with Bech32 (BIP 173 checksum) but without the 90-character
//! limit of BIP 173, and post-quantum hybrid recipients are about 1.9 KB long. Generic
//! Bech32 crates enforce a maximum code length that rejects them, hence this small
//! dedicated decoder.

use std::fmt;

/// Upper bound on the length of an accepted recipient string, checked before decoding.
pub const MAX_AGE_RECIPIENT_LEN: usize = 2048;

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_CHECKSUM_LEN: usize = 6;
const BECH32_GENERATORS: [u32; 5] = [
    0x3b6a_57b2,
    0x2650_8e6d,
    0x1ea1_19fa,
    0x3d42_33dd,
    0x2a14_62b3,
];

const X25519_HRP: &str = "age";
const X25519_KEY_LEN: usize = 32;
const HYBRID_HRP: &str = "age1pq";
const HYBRID_KEY_LEN: usize = 1216;

/// Supported age recipient types
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgeRecipientKind {
    /// Native X25519 recipient (`age1...`)
    X25519,
    /// Post-quantum hybrid ML-KEM-768 + X25519 recipient (`age1pq1...`)
    Hybrid,
}

/// Reason an age recipient string was rejected
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidAgeRecipient {
    TooLong,
    MalformedBech32,
    ChecksumMismatch,
    UnsupportedType,
    WrongKeyLength,
}

impl fmt::Display for InvalidAgeRecipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reason = match self {
            Self::TooLong => "recipient exceeds the maximum length",
            Self::MalformedBech32 => "recipient is not a lowercase Bech32 string",
            Self::ChecksumMismatch => "recipient Bech32 checksum does not match",
            Self::UnsupportedType => "recipient type is neither age1 nor age1pq1",
            Self::WrongKeyLength => "recipient key length does not match its type",
        };
        f.write_str(reason)
    }
}

/// Validate an age recipient string (X25519 `age1...` or post-quantum hybrid `age1pq1...`)
///
/// ### Arguments
/// - `recipient`: The recipient string as uploaded by the client
///
/// ### Returns
/// - `Ok(AgeRecipientKind)`: The recipient is a well-formed, supported age recipient
/// - `Err(InvalidAgeRecipient)`: The reason the recipient was rejected
pub fn validate_age_recipient(recipient: &str) -> Result<AgeRecipientKind, InvalidAgeRecipient> {
    if recipient.len() > MAX_AGE_RECIPIENT_LEN {
        return Err(InvalidAgeRecipient::TooLong);
    }
    let (hrp, words) = decode_bech32(recipient)?;
    let (kind, expected_len) = match hrp {
        X25519_HRP => (AgeRecipientKind::X25519, X25519_KEY_LEN),
        HYBRID_HRP => (AgeRecipientKind::Hybrid, HYBRID_KEY_LEN),
        _ => return Err(InvalidAgeRecipient::UnsupportedType),
    };
    let key = words_to_bytes(&words).ok_or(InvalidAgeRecipient::MalformedBech32)?;
    if key.len() != expected_len {
        return Err(InvalidAgeRecipient::WrongKeyLength);
    }
    Ok(kind)
}

/// Split a lowercase Bech32 string into its HRP and verified 5-bit data words
///
/// ### Arguments
/// - `input`: The Bech32 string
///
/// ### Returns
/// - `Ok((&str, Vec<u8>))`: The HRP and the data words, checksum removed
/// - `Err(InvalidAgeRecipient)`: The string is malformed or its checksum is wrong
fn decode_bech32(input: &str) -> Result<(&str, Vec<u8>), InvalidAgeRecipient> {
    let (hrp, data) = input
        .rsplit_once('1')
        .ok_or(InvalidAgeRecipient::MalformedBech32)?;
    let hrp_is_valid = !hrp.is_empty()
        && hrp
            .bytes()
            .all(|byte| (33..=126).contains(&byte) && !byte.is_ascii_uppercase());
    if !hrp_is_valid || data.len() < BECH32_CHECKSUM_LEN {
        return Err(InvalidAgeRecipient::MalformedBech32);
    }
    let words = data
        .bytes()
        .map(|byte| {
            BECH32_CHARSET
                .iter()
                .position(|&symbol| symbol == byte)
                .map(|index| index as u8)
        })
        .collect::<Option<Vec<u8>>>()
        .ok_or(InvalidAgeRecipient::MalformedBech32)?;
    let checksum_input = hrp
        .bytes()
        .map(|byte| byte >> 5)
        .chain(std::iter::once(0))
        .chain(hrp.bytes().map(|byte| byte & 0x1f))
        .chain(words.iter().copied());
    if bech32_polymod(checksum_input) != 1 {
        return Err(InvalidAgeRecipient::ChecksumMismatch);
    }
    let payload_len = words.len() - BECH32_CHECKSUM_LEN;
    Ok((hrp, words[..payload_len].to_vec()))
}

/// Compute the Bech32 checksum polynomial over a sequence of 5-bit values
///
/// ### Arguments
/// - `values`: The expanded HRP followed by the data words
///
/// ### Returns
/// - `u32`: The polymod residue (1 for a valid Bech32 checksum)
fn bech32_polymod(values: impl Iterator<Item = u8>) -> u32 {
    values.fold(1u32, |checksum, value| {
        let top = checksum >> 25;
        let shifted = ((checksum & 0x01ff_ffff) << 5) ^ u32::from(value);
        BECH32_GENERATORS
            .iter()
            .enumerate()
            .filter(|(bit, _)| (top >> bit) & 1 == 1)
            .fold(shifted, |acc, (_, generator)| acc ^ generator)
    })
}

/// Regroup 5-bit Bech32 words into bytes, rejecting non-zero or oversized padding
///
/// ### Arguments
/// - `words`: The 5-bit data words
///
/// ### Returns
/// - `Some(Vec<u8>)`: The decoded bytes
/// - `None`: The trailing padding is invalid
fn words_to_bytes(words: &[u8]) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity(words.len() * 5 / 8);
    let mut accumulator: u32 = 0;
    let mut pending_bits: u32 = 0;
    for &word in words {
        accumulator = ((accumulator << 5) | u32::from(word)) & 0xfff;
        pending_bits += 5;
        if pending_bits >= 8 {
            pending_bits -= 8;
            bytes.push((accumulator >> pending_bits) as u8);
        }
    }
    let padding_is_zero = accumulator & ((1 << pending_bits) - 1) == 0;
    (pending_bits < 5 && padding_is_zero).then_some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    const X25519_RECIPIENT: &str = "age1xr7almdxwkquzyphd7cc28hfty8flw7t9tsdxyjkl48jmgez9feqvvs4s4";
    const AGE_SPEC_RECIPIENT: &str =
        "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";
    const HYBRID_RECIPIENT: &str = include_str!("../tests/fixtures/age_pq_recipient.txt");

    /// Flip one data character of a recipient to a different Bech32 symbol
    fn corrupt(recipient: &str, index: usize) -> String {
        let mut bytes = recipient.as_bytes().to_vec();
        bytes[index] = if bytes[index] == b'q' { b'p' } else { b'q' };
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn accepts_x25519_recipients() {
        assert_eq!(
            validate_age_recipient(X25519_RECIPIENT),
            Ok(AgeRecipientKind::X25519)
        );
        assert_eq!(
            validate_age_recipient(AGE_SPEC_RECIPIENT),
            Ok(AgeRecipientKind::X25519)
        );
    }

    #[test]
    fn accepts_hybrid_post_quantum_recipient() {
        assert!(HYBRID_RECIPIENT.starts_with("age1pq1"));
        assert_eq!(
            validate_age_recipient(HYBRID_RECIPIENT),
            Ok(AgeRecipientKind::Hybrid)
        );
    }

    #[test]
    fn rejects_corrupted_checksums() {
        assert_eq!(
            validate_age_recipient(&corrupt(X25519_RECIPIENT, 10)),
            Err(InvalidAgeRecipient::ChecksumMismatch)
        );
        assert_eq!(
            validate_age_recipient(&corrupt(HYBRID_RECIPIENT, 500)),
            Err(InvalidAgeRecipient::ChecksumMismatch)
        );
    }

    #[test]
    fn rejects_malformed_strings() {
        for input in [
            "",
            "age1",
            "age1testpublickeyfortesting",
            "not-a-key",
            "age1xr7almdxwkquzyphd7cc28hfty8flw7t9tsdxyjkl48jmgez9feqvvs4sb",
        ] {
            assert!(validate_age_recipient(input).is_err(), "accepted {input:?}");
        }
        assert_eq!(
            validate_age_recipient(&X25519_RECIPIENT.to_uppercase()),
            Err(InvalidAgeRecipient::MalformedBech32)
        );
    }

    #[test]
    fn rejects_oversized_input() {
        let oversized = format!("age1{}", "q".repeat(MAX_AGE_RECIPIENT_LEN));
        assert_eq!(
            validate_age_recipient(&oversized),
            Err(InvalidAgeRecipient::TooLong)
        );
    }

    #[test]
    fn rejects_unsupported_recipient_types() {
        let identity = "AGE-SECRET-KEY-1GFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPQ4EGAEX";
        assert!(validate_age_recipient(identity).is_err());
        assert_eq!(
            validate_age_recipient("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"),
            Err(InvalidAgeRecipient::UnsupportedType)
        );
    }
}
