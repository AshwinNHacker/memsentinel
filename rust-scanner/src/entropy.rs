//! Shannon entropy over a byte slice — a standard way to spot packed
//! or encrypted content. Plain ASCII text or typical compiled code
//! sits well under 6 bits/byte; strongly compressed or encrypted data
//! (which is exactly what a packed or encrypted payload looks like)
//! sits close to the theoretical maximum of 8.

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }

    let mut counts = [0u64; 256];
    for &byte in data {
        counts[byte as usize] += 1;
    }

    let len = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// Entropy above this threshold (out of a max of 8.0 bits/byte) is
/// treated as "likely packed or encrypted" — real-world compiled x86
/// code typically lands in the 5.5-6.5 range; genuinely random or
/// well-compressed/encrypted data lands above 7.5.
pub const HIGH_ENTROPY_THRESHOLD: f64 = 7.2;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_data_has_zero_entropy() {
        assert_eq!(shannon_entropy(&[]), 0.0);
    }

    #[test]
    fn all_same_byte_has_zero_entropy() {
        let data = vec![0x41u8; 1000];
        assert_eq!(shannon_entropy(&data), 0.0);
    }

    #[test]
    fn two_evenly_split_byte_values_have_entropy_of_one() {
        let mut data = vec![0u8; 500];
        data.extend(vec![1u8; 500]);
        let entropy = shannon_entropy(&data);
        assert!((entropy - 1.0).abs() < 0.0001);
    }

    #[test]
    fn uniformly_random_looking_data_approaches_max_entropy() {
        // Deterministic pseudo-random sequence — not a real RNG, just
        // enough spread across byte values to approximate max entropy
        // without pulling in a `rand` dependency for a single test.
        let mut data = Vec::with_capacity(65536);
        let mut state: u32 = 0x2545F491;
        for _ in 0..65536 {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            data.push((state & 0xFF) as u8);
        }
        let entropy = shannon_entropy(&data);
        assert!(entropy > 7.8, "expected near-max entropy, got {entropy}");
    }

    #[test]
    fn typical_ascii_text_has_moderate_entropy() {
        let text = "the quick brown fox jumps over the lazy dog ".repeat(50);
        let entropy = shannon_entropy(text.as_bytes());
        assert!(entropy < 5.0, "expected low entropy for text, got {entropy}");
    }
}
