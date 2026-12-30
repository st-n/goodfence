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

fn mix(v: &mut [u32; 16], [a, b, c, d]: [usize; 4], x: u32, y: u32) {
    for (m, r, s) in [(x, 16, 12), (y, 8, 7)] {
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(m);
        v[d] = (v[d] ^ v[a]).rotate_right(r);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(s);
    }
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
        let words = block.as_chunks::<4>().0;
        for order in SIGMA {
            for i in 0..8 {
                let lanes = std::array::from_fn(|j| j * 4 + (i + j * (i / 4)) % 4);
                let word = |k: usize| u32::from_le_bytes(words[order[k]]);
                mix(&mut v, lanes, word(i * 2), word(i * 2 + 1));
            }
        }
        for i in 0..8 {
            h[i] ^= v[i] ^ v[i + 8];
        }
        if end == input.len() {
            return std::array::from_fn(|i| h[i / 4].to_le_bytes()[i % 4]);
        }
    }
}
