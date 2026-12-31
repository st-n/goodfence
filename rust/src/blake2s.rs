#![forbid(unsafe_code)]
//! RFC 7693 BLAKE2s, unkeyed. The digest length is part of the input, so a shorter digest is no cut of a longer one:
//! family names have 4 bytes and statement keys 8. The locked crates have no BLAKE2s.

const IV: [u32; 8] = [
    0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19,
];
const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

#[inline(always)]
fn mix(v: &mut [u32; 16], [a, b, c, d]: [usize; 4], x: u32, y: u32) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(12);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(8);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(7);
}

/// The digest of `N` bytes, at most 32.
pub(crate) fn blake2s<const N: usize>(input: &[u8]) -> [u8; N] {
    let mut h = IV;
    h[0] ^= 0x0101_0000 ^ N as u32;
    let mut end = 0;
    loop {
        let mut block = [0u8; 64];
        let size = (input.len() - end).min(64);
        block[..size].copy_from_slice(&input[end..end + size]);
        end += size;
        let mut v = [0; 16];
        v[..8].copy_from_slice(&h);
        v[8..].copy_from_slice(&IV);
        v[12] ^= end as u32;
        v[13] ^= ((end as u64) >> 32) as u32;
        if end == input.len() {
            v[14] = !v[14];
        }
        let words: [u32; 16] = std::array::from_fn(|i| u32::from_le_bytes(block.as_chunks::<4>().0[i]));
        for order in &SIGMA {
            // The four columns and then the four diagonals of RFC 7693 §3.3.
            // Fixed indices let the compiler keep the lanes in registers.
            let word = |k: usize| words[order[k]];
            mix(&mut v, [0, 4, 8, 12], word(0), word(1));
            mix(&mut v, [1, 5, 9, 13], word(2), word(3));
            mix(&mut v, [2, 6, 10, 14], word(4), word(5));
            mix(&mut v, [3, 7, 11, 15], word(6), word(7));
            mix(&mut v, [0, 5, 10, 15], word(8), word(9));
            mix(&mut v, [1, 6, 11, 12], word(10), word(11));
            mix(&mut v, [2, 7, 8, 13], word(12), word(13));
            mix(&mut v, [3, 4, 9, 14], word(14), word(15));
        }
        for i in 0..8 {
            h[i] ^= v[i] ^ v[i + 8];
        }
        if end == input.len() {
            return std::array::from_fn(|i| h[i / 4].to_le_bytes()[i % 4]);
        }
    }
}

#[test]
fn family_and_statement_digests_at_block_boundaries() {
    // hashlib.blake2s(bytes(range(n)), digest_size=4 or 8).hexdigest()
    let input: Vec<u8> = (0..129).collect();
    for (len, family, statement) in [
        (0, 0x36e9d246, 0xef2a8b78dd80da9c),
        (64, 0x7f39702a, 0xcca16c7e0ba1553d),
        (65, 0x08ccf82a, 0x21f7eb3a445c8e92),
        (128, 0xbe020488, 0x48f021896f099170),
        (129, 0x0380107f, 0x82c3c37215bb205a),
    ] {
        assert_eq!(u32::from_be_bytes(blake2s(&input[..len])), family);
        assert_eq!(u64::from_be_bytes(blake2s(&input[..len])), statement);
    }
}
