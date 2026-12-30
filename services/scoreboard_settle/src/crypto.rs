//! SHA-256, HMAC-SHA-256 and RSASSA-PKCS1-v1_5 / SHA-256 *verification*. Everything here handles public data
//! (tokens, public keys) or server-local keyed hashes, so no secret-dependent branching is needed.

use num_bigint::BigUint;
use sha2::{Digest, Sha256};

use crate::encode::hex;

const DIGEST_INFO: [u8; 19] = [0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20];
pub const MIN_MODULUS_BYTES: usize = 256;
pub const MAX_MODULUS_BYTES: usize = 512;

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex(&sha256(data))
}

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&sha256(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let pad = |byte: u8| block.map(|b| b ^ byte);
    let mut inner = Sha256::new();
    inner.update(pad(0x36));
    inner.update(msg);
    let mut outer = Sha256::new();
    outer.update(pad(0x5c));
    outer.update(inner.finalize());
    outer.finalize().into()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaKey {
    n: BigUint,
    e: BigUint,
    len: usize,
}

impl RsaKey {
    /// Accepts only a 2048..4096-bit odd modulus and the exponent 65537.
    pub fn new(n_be: &[u8], e_be: &[u8]) -> Option<Self> {
        let n = BigUint::from_bytes_be(n_be);
        let e = BigUint::from_bytes_be(e_be);
        let len = usize::try_from(n.bits().div_ceil(8)).ok()?;
        let sized = (MIN_MODULUS_BYTES..=MAX_MODULUS_BYTES).contains(&len) && n_be.first() != Some(&0);
        (sized && n.bit(0) && e == BigUint::from(65537u32)).then_some(Self { n, e, len })
    }

    /// True only when `sig` is exactly the PKCS#1 v1.5 encoding of SHA-256(`msg`): the whole encoded block is
    /// rebuilt and compared, so no padding or DigestInfo parser (and none of its bugs) is involved.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        if sig.len() != self.len {
            return false;
        }
        let s = BigUint::from_bytes_be(sig);
        if s >= self.n {
            return false;
        }
        let m = s.modpow(&self.e, &self.n).to_bytes_be();
        let mut block = vec![0u8; self.len - m.len()];
        block.extend_from_slice(&m);
        block == self.encoded(msg)
    }

    fn encoded(&self, msg: &[u8]) -> Vec<u8> {
        let fill = self.len - 3 - DIGEST_INFO.len() - 32;
        let mut em = vec![0x00, 0x01];
        em.extend(std::iter::repeat_n(0xff, fill));
        em.push(0x00);
        em.extend_from_slice(&DIGEST_INFO);
        em.extend_from_slice(&sha256(msg));
        em
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_and_hmac_match_published_vectors() {
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        // RFC 4231 test case 2.
        assert_eq!(hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        // RFC 4231 test case 6: a key longer than the block is hashed first.
        let long = hmac_sha256(&[0xaa; 131], b"Test Using Larger Than Block-Size Key - Hash Key First");
        assert_eq!(hex(&long), "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    }

    #[test]
    fn weak_or_odd_keys_are_refused() {
        let big = vec![0xffu8; 256];
        assert!(RsaKey::new(&big, &[1, 0, 1]).is_some());
        assert!(RsaKey::new(&big, &[3]).is_none(), "exponent must be 65537");
        assert!(RsaKey::new(&vec![0xffu8; 255], &[1, 0, 1]).is_none(), "under 2048 bits");
        assert!(RsaKey::new(&vec![0xffu8; 513], &[1, 0, 1]).is_none(), "over 4096 bits");
        let mut even = vec![0xffu8; 256];
        even[255] = 0xfe;
        assert!(RsaKey::new(&even, &[1, 0, 1]).is_none(), "even modulus");
        let mut padded = vec![0u8];
        padded.extend(vec![0xffu8; 256]);
        assert!(RsaKey::new(&padded, &[1, 0, 1]).is_none(), "leading zero byte");
    }
}
