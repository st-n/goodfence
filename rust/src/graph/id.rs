//! RFC 7693 BLAKE2s with digest length four. Truncating a 32-byte digest
//! would change the parameter block and every persisted family name.
const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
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

pub fn family_id(members: &[String]) -> String {
    let mut names: Vec<_> = members.iter().map(String::as_str).collect();
    names.sort_unstable();
    names.dedup();
    let input = names.join("\n");
    let mut h = IV;
    h[0] ^= 0x01010004;
    let mut pos = 0;
    loop {
        let mut block = [0u8; 64];
        let size = (input.len() - pos).min(64);
        block[..size].copy_from_slice(&input.as_bytes()[pos..pos + size]);
        pos += size;
        let mut v = [0; 16];
        v[..8].copy_from_slice(&h);
        v[8..].copy_from_slice(&IV);
        v[12] ^= pos as u32;
        v[13] ^= ((pos as u64) >> 32) as u32;
        if pos == input.len() {
            v[14] = !v[14];
        }
        let words = block.as_chunks::<4>().0;
        for order in SIGMA {
            for i in 0..8 {
                let step = i / 4;
                let lanes = std::array::from_fn(|j| j * 4 + (i + j * step) % 4);
                let word = |k: usize| u32::from_le_bytes(words[order[k]]);
                mix(&mut v, lanes, word(i * 2), word(i * 2 + 1));
            }
        }
        for i in 0..8 {
            h[i] ^= v[i] ^ v[i + 8];
        }
        if pos == input.len() {
            return format!("cf-{:08x}", h[0].swap_bytes());
        }
    }
}
