//! Paging cursors for app methods: plain, or sealed.
//!
//! A cursor is a position only. A **plain** cursor is the position of the
//! last item a page returned, which the caller has seen anyway. A **sealed**
//! cursor may hold a position the caller wasn't shown (the last one an app
//! examined before stopping at its own work bound), so it's encrypted and
//! authenticated: the caller can neither read nor forge it, and it opens only
//! for the caller and the method it was issued to.
//!
//! Sealing is encrypt-then-MAC with HMAC-SHA256 throughout: keys from the
//! app's secret by HKDF-SHA256, a keystream of HMAC blocks over a fresh
//! 16-byte nonce, and a tag over the caller, the method, the nonce and the
//! ciphertext. The app keeps one secret of at least 32 random bytes; rotating
//! it makes every sealed cursor out unopenable, which a method answers as
//! `InvalidRequest`, like any malformed cursor.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

/// The longest position a cursor carries, in bytes.
pub const MAX_POSITION: usize = 2048;
const PLAIN: char = 'p';
const SEALED: char = 's';
const NONCE: usize = 16;
const TAG: usize = 32;
const SALT: &[u8] = b"umbrae cursor v1";

fn keys(secret: &[u8]) -> ([u8; 32], [u8; 32]) {
    let hk = Hkdf::<Sha256>::new(Some(SALT), secret);
    let (mut enc, mut mac) = ([0u8; 32], [0u8; 32]);
    hk.expand(b"encrypt", &mut enc)
        .expect("32 bytes is a valid HKDF length");
    hk.expand(b"authenticate", &mut mac)
        .expect("32 bytes is a valid HKDF length");
    (enc, mac)
}

fn hmac(key: &[u8]) -> Hmac<Sha256> {
    Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes any key length")
}

/// XOR `data` with the keystream for `nonce`.
fn keystream(key: &[u8; 32], nonce: &[u8], data: &mut [u8]) {
    for (i, chunk) in data.chunks_mut(32).enumerate() {
        let mut m = hmac(key);
        m.update(nonce);
        m.update(&(i as u32).to_be_bytes());
        let block = m.finalize().into_bytes();
        chunk
            .iter_mut()
            .zip(block.iter())
            .for_each(|(b, k)| *b ^= k);
    }
}

/// The tag over everything a sealed cursor is bound to. Each variable part
/// is length-prefixed, so no two bindings run together.
fn tag(key: &[u8; 32], caller: &str, method: &str, nonce: &[u8], ct: &[u8]) -> Hmac<Sha256> {
    let mut m = hmac(key);
    for part in [caller.as_bytes(), method.as_bytes(), nonce, ct] {
        m.update(&(part.len() as u64).to_be_bytes());
        m.update(part);
    }
    m
}

/// A plain cursor for `position`: the last item a full page returned.
/// `None` for a position longer than [`MAX_POSITION`].
pub fn plain(position: &[u8]) -> Option<String> {
    (position.len() <= MAX_POSITION).then(|| format!("{PLAIN}{}", URL_SAFE_NO_PAD.encode(position)))
}

/// A sealed cursor for `position`, which only `caller` can present, and
/// only to `method`. `None` for a position longer than [`MAX_POSITION`].
pub fn seal(secret: &[u8], caller: &str, method: &str, position: &[u8]) -> Option<String> {
    if position.len() > MAX_POSITION {
        return None;
    }
    let (enc, mac) = keys(secret);
    let mut nonce = [0u8; NONCE];
    getrandom::fill(&mut nonce).expect("the system RNG is available");
    let mut ct = position.to_vec();
    keystream(&enc, &nonce, &mut ct);
    let t = tag(&mac, caller, method, &nonce, &ct)
        .finalize()
        .into_bytes();
    let mut out = Vec::with_capacity(NONCE + ct.len() + TAG);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out.extend_from_slice(&t);
    Some(format!("{SEALED}{}", URL_SAFE_NO_PAD.encode(out)))
}

/// The position in a cursor of either form, as presented by `caller` to
/// `method`. `None` when it's malformed, or sealed for another caller,
/// another method or another secret, or tampered with: the method answers
/// `InvalidRequest`.
pub fn open(secret: &[u8], caller: &str, method: &str, cursor: &str) -> Option<Vec<u8>> {
    let mut chars = cursor.chars();
    let form = chars.next()?;
    // Base64 of MAX_POSITION plus the nonce and tag, with room to spare.
    if cursor.len() > 4 * (MAX_POSITION + NONCE + TAG) / 3 + 8 {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(chars.as_str()).ok()?;
    match form {
        PLAIN => (bytes.len() <= MAX_POSITION).then_some(bytes),
        SEALED => {
            if bytes.len() < NONCE + TAG {
                return None;
            }
            let (nonce, rest) = bytes.split_at(NONCE);
            let (ct, t) = rest.split_at(rest.len() - TAG);
            let (enc, mac) = keys(secret);
            tag(&mac, caller, method, nonce, ct).verify_slice(t).ok()?;
            let mut pt = ct.to_vec();
            keystream(&enc, nonce, &mut pt);
            Some(pt)
        }
        _ => None,
    }
}

/// Whether `cursor` is sealed. A sealed cursor tells the caller only that
/// something at that point isn't shown to it.
pub fn is_sealed(cursor: &str) -> bool {
    cursor.starts_with(SEALED)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"an app secret of at least 32 bytes!!";
    const ALICE: &str = "did:plc:aliceaaaaaaaaaaaaaaaaaaa";
    const BOB: &str = "did:plc:bobbbbbbbbbbbbbbbbbbbbbb";
    const M: &str = "tools.umbrae.community.getTimeline";

    #[test]
    fn plain_cursors_are_positions() {
        let c = plain(b"position").unwrap();
        assert!(!is_sealed(&c));
        assert_eq!(
            open(SECRET, ALICE, M, &c).as_deref(),
            Some(&b"position"[..])
        );
        // Anyone may present a plain cursor: it's only a position.
        assert_eq!(
            open(b"other", BOB, "x", &c).as_deref(),
            Some(&b"position"[..])
        );
        assert!(plain(&[0; MAX_POSITION + 1]).is_none());
    }

    #[test]
    fn sealed_cursors_open_only_for_their_caller_and_method() {
        let pos = b"1733100000000|at:space://did:plc:x/tools.umbrae.space/c-abc/did:plc:x/tools.umbrae.post/3mbaaaaaaaaa2";
        let c = seal(SECRET, ALICE, M, pos).unwrap();
        assert!(is_sealed(&c));
        // It doesn't show the position.
        assert!(!c.contains("did:plc"));
        let inner = URL_SAFE_NO_PAD.decode(&c[1..]).unwrap();
        assert!(!inner.windows(8).any(|w| w == b"did:plc:"));
        assert_eq!(open(SECRET, ALICE, M, &c).as_deref(), Some(&pos[..]));
        // Two seals of one position differ.
        assert_ne!(seal(SECRET, ALICE, M, pos).unwrap(), c);
        // Another caller, method or secret: unopenable.
        assert!(open(SECRET, BOB, M, &c).is_none());
        assert!(open(SECRET, ALICE, "tools.umbrae.community.getFeedPosts", &c).is_none());
        assert!(open(b"another secret", ALICE, M, &c).is_none());
        // Tampered with anywhere: unopenable.
        let mut bytes = inner.clone();
        for i in [0, NONCE, bytes.len() - 1] {
            bytes[i] ^= 1;
            let forged = format!("s{}", URL_SAFE_NO_PAD.encode(&bytes));
            assert!(open(SECRET, ALICE, M, &forged).is_none(), "byte {i}");
            bytes[i] ^= 1;
        }
        // A caller can't turn a sealed cursor plain.
        let as_plain = format!("p{}", &c[1..]);
        assert_ne!(open(SECRET, ALICE, M, &as_plain).as_deref(), Some(&pos[..]));
        // An empty position seals and opens too.
        let e = seal(SECRET, ALICE, M, b"").unwrap();
        assert_eq!(open(SECRET, ALICE, M, &e), Some(Vec::new()));
        // Longer than a keystream block.
        let long = vec![7u8; 100];
        let l = seal(SECRET, ALICE, M, &long).unwrap();
        assert_eq!(open(SECRET, ALICE, M, &l), Some(long));
    }

    #[test]
    fn malformed_cursors_dont_open() {
        for c in ["", "x", "s", "sAAAA", "p!!", "q", "zYWJj"] {
            assert!(open(SECRET, ALICE, M, c).is_none(), "{c:?}");
        }
        let huge = format!("p{}", "A".repeat(10_000));
        assert!(open(SECRET, ALICE, M, &huge).is_none());
    }
}
