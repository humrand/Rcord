//! End-to-end encryption for DMs.
//!
//! The password never leaves the client. Argon2id(password, "rcord-v1:<username>") yields 64 bytes:
//!   bytes 0..32  -> "auth key", sent to the server (which hashes it again) to log in
//!   bytes 32..64 -> X25519 identity secret, NEVER sent anywhere
//! so the server can neither learn the password nor derive the DM keys, and any device can
//! re-derive the same identity just by logging in.
//! Quantum resistance (hybrid): the same Argon2id output also seeds an ML-KEM-1024 key pair (FIPS 203). My public
//! identity is X25519 (32 bytes) || ML-KEM-1024 encapsulation key (1568 bytes). The key between two people is
//! directional: K(A->B) = HKDF(X25519(a, B) || ML-KEM-ss(A encapsulates to B), both identities, ciphertext).
//! A's encapsulation randomness is derived from A's secret and B's key, so A can recompute K(A->B) on any device
//! and B recovers it by decapsulating the ciphertext that travels inside every sealed blob (format v3). An attacker
//! must break X25519 AND ML-KEM-1024. This key protects DMs, call keys and server group keys (those are random
//! 32-byte symmetric keys that only ever travel sealed under it). Authentication is still X25519/pinned keys.
//! Legacy DM key (X25519 only), kept to read old messages (format v1/v2):
//! DM key = HKDF(X25519(my secret, friend public)).
//! Messages, images and voice-key blobs are sealed with TWO independent AEAD layers (format v2):
//! XChaCha20-Poly1305 inside AES-256-GCM, each with its own subkey derived from the DM key, so
//! breaking one cipher is not enough to read anything. Format v1 (single ChaCha20-Poly1305) is
//! still accepted when opening, so old stored messages keep working.
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use aes_gcm::Aes256Gcm;
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce, XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::{Digest, Sha256};
use ml_kem::kem::{Decapsulate, DecapsulationKey, EncapsulationKey};
use ml_kem::{Ciphertext, Encoded, EncapsulateDeterministic, EncodedSizeUser, KemCore, MlKem1024, MlKem1024Params, B32};
use std::sync::{Arc, Mutex};
use x25519_dalek::{PublicKey, StaticSecret};

pub const PREFIX: &str = "e2e1:";

type Dk = DecapsulationKey<MlKem1024Params>;
type Ek = EncapsulationKey<MlKem1024Params>;

pub const EK_LEN: usize = 1568;
pub const CT_LEN: usize = 1568;
/// Full public identity: X25519 (32) || ML-KEM-1024 encapsulation key (1568).
pub const PUB_LEN: usize = 32 + EK_LEN;

pub struct Identity {
    pub auth: Vec<u8>,
    /// X25519 part of the public identity (what pre-quantum versions published).
    pub public: [u8; 32],
    secret: StaticSecret,
    dk: Arc<Dk>,
    ek_bytes: Vec<u8>,
    /// Keyed PRF seed for the deterministic ML-KEM encapsulations (never leaves the client).
    enc_seed: [u8; 32],
}

pub fn derive(username: &str, password: &str) -> Result<Identity, String> {
    let salt = format!("rcord-v1:{}", username.trim().to_lowercase());
    let params = Params::new(64 * 1024, 3, 1, Some(64)).map_err(|e| e.to_string())?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 64];
    argon.hash_password_into(password.as_bytes(), salt.as_bytes(), &mut out).map_err(|e| e.to_string())?;
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&out[32..]);
    let secret = StaticSecret::from(seed);
    let public = PublicKey::from(&secret).to_bytes();
    // ML-KEM-1024 key pair and the encapsulation PRF seed, both from the identity secret (same password -> same keys)
    let hk = Hkdf::<Sha256>::new(Some(b"rcord-pq-identity-v1"), &seed);
    let mut dz = [0u8; 64];
    hk.expand(b"ml-kem-1024 d||z", &mut dz).map_err(|e| e.to_string())?;
    let mut enc_seed = [0u8; 32];
    hk.expand(b"encapsulation randomness prf", &mut enc_seed).map_err(|e| e.to_string())?;
    let d = B32::try_from(&dz[..32]).map_err(|_| "seed")?;
    let z = B32::try_from(&dz[32..]).map_err(|_| "seed")?;
    let (dk, ek) = MlKem1024::generate_deterministic(&d, &z);
    Ok(Identity { auth: out[..32].to_vec(), public, secret, dk: Arc::new(dk), ek_bytes: ek.as_bytes().to_vec(), enc_seed })
}

impl Identity {
    /// What the server stores and shows to friends: X25519 || ML-KEM-1024 encapsulation key.
    pub fn full_public(&self) -> Vec<u8> {
        let mut v = self.public.to_vec();
        v.extend_from_slice(&self.ek_bytes);
        v
    }

    /// Pre-quantum DM key (X25519 only). Only used to READ old messages (format v1/v2); never to write.
    pub fn legacy_dm_key(&self, peer: &[u8]) -> Option<[u8; 32]> {
        let p: [u8; 32] = peer.get(..32)?.try_into().ok()?;
        let shared = self.secret.diffie_hellman(&PublicKey::from(p));
        if !shared.was_contributory() {
            return None;
        }
        let (a, b) = if self.public < p { (self.public, p) } else { (p, self.public) };
        let mut info = a.to_vec();
        info.extend_from_slice(&b);
        let mut key = [0u8; 32];
        Hkdf::<Sha256>::new(Some(b"rcord-dm-v1"), shared.as_bytes()).expand(&info, &mut key).ok()?;
        Some(key)
    }

    /// Quantum-resistant pairwise link with a friend. `None` when the friend's public identity has no ML-KEM
    /// part (an old client): nothing is ever sent to them with weaker crypto.
    pub fn link(&self, peer_full: &[u8]) -> Option<Link> {
        if peer_full.len() != PUB_LEN {
            return None;
        }
        let px: [u8; 32] = peer_full[..32].try_into().ok()?;
        let dh = self.secret.diffie_hellman(&PublicKey::from(px));
        if !dh.was_contributory() {
            return None;
        }
        let peer_ek = Ek::from_bytes(&Encoded::<Ek>::try_from(&peer_full[32..]).ok()?);
        let me_full = self.full_public();
        // deterministic, secret-keyed encapsulation randomness: same (me, peer) -> same ciphertext on every device
        let mut m = [0u8; 32];
        let mut info = b"rcord-encaps-m-v1".to_vec();
        info.extend_from_slice(peer_full);
        Hkdf::<Sha256>::new(Some(b"rcord-encaps"), &self.enc_seed).expand(&info, &mut m).ok()?;
        let (ct, ss) = peer_ek.encapsulate_deterministic(&B32::from(m)).ok()?;
        let send_ct = ct.as_slice().to_vec();
        let send_key = pair_key(dh.as_bytes(), ss.as_slice(), &me_full, peer_full, &send_ct);
        Some(Link {
            dh: *dh.as_bytes(),
            me_full,
            peer_full: peer_full.to_vec(),
            send_key,
            send_ct,
            legacy: self.legacy_dm_key(peer_full),
            dk: self.dk.clone(),
            recv: Mutex::new(None),
        })
    }
}

fn pair_key(dh: &[u8], ss: &[u8], sender_full: &[u8], recipient_full: &[u8], ct: &[u8]) -> [u8; 32] {
    let mut ikm = dh.to_vec();
    ikm.extend_from_slice(ss);
    let mut info = Sha256::digest(sender_full).to_vec();
    info.extend_from_slice(&Sha256::digest(recipient_full));
    info.extend_from_slice(ct);
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(Some(b"rcord-dm-v2-pq"), &ikm).expand(&info, &mut key).expect("hkdf");
    key
}

/// Quantum-resistant pairwise channel between me and one friend (see the module docs).
/// Format v3: [3][ML-KEM-1024 ciphertext of the SENDER, 1568 bytes][format v2 body under the directional key].
pub struct Link {
    dh: [u8; 32],
    me_full: Vec<u8>,
    peer_full: Vec<u8>,
    send_key: [u8; 32],
    send_ct: Vec<u8>,
    legacy: Option<[u8; 32]>,
    dk: Arc<Dk>,
    /// Key for the peer's ciphertext, cached after the (comparatively slow) decapsulation.
    recv: Mutex<Option<(Vec<u8>, [u8; 32])>>,
}

impl Link {
    pub fn seal(&self, aad: &[u8], plain: &[u8]) -> Vec<u8> {
        let body = seal(&self.send_key, aad, plain);
        let mut out = Vec::with_capacity(1 + CT_LEN + body.len());
        out.push(3);
        out.extend_from_slice(&self.send_ct);
        out.extend_from_slice(&body);
        out
    }

    pub fn open(&self, aad: &[u8], data: &[u8]) -> Option<Vec<u8>> {
        match data.first()? {
            // written before the post-quantum upgrade: X25519-only key, read-only
            1 | 2 => open(&self.legacy?, aad, data),
            3 => {
                if data.len() < 1 + CT_LEN {
                    return None;
                }
                let (ct, body) = data[1..].split_at(CT_LEN);
                if ct == self.send_ct.as_slice() {
                    return open(&self.send_key, aad, body); // I wrote it (any of my devices)
                }
                let cached = self.recv.lock().ok()?.as_ref().filter(|(c, _)| c == ct).map(|(_, k)| *k);
                let key = match cached {
                    Some(k) => k,
                    None => {
                        let ctx = Ciphertext::<MlKem1024>::try_from(ct).ok()?;
                        let ss = self.dk.decapsulate(&ctx).ok()?;
                        let k = pair_key(&self.dh, ss.as_slice(), &self.peer_full, &self.me_full, ct);
                        *self.recv.lock().ok()? = Some((ct.to_vec(), k));
                        k
                    }
                };
                open(&key, aad, body)
            }
            _ => None,
        }
    }

    pub fn seal_text(&self, aad: &[u8], text: &str) -> String {
        format!("{PREFIX}{}", B64.encode(self.seal(aad, text.as_bytes())))
    }

    pub fn open_text(&self, aad: &[u8], s: &str) -> Option<String> {
        let raw = B64.decode(s.strip_prefix(PREFIX)?).ok()?;
        String::from_utf8(self.open(aad, &raw)?).ok()
    }
}

/// Two independent subkeys (one per cipher layer) from the DM key.
pub(crate) fn layer_keys(key: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let hk = Hkdf::<Sha256>::new(Some(b"rcord-seal-v2"), key);
    let mut k1 = [0u8; 32];
    let mut k2 = [0u8; 32];
    hk.expand(b"layer1-xchacha20poly1305", &mut k1).expect("hkdf");
    hk.expand(b"layer2-aes256gcm", &mut k2).expect("hkdf");
    (k1, k2)
}

/// Format v2: [2][nonce12][AES-256-GCM( nonce24 || XChaCha20-Poly1305(plain) )]
pub fn seal(key: &[u8; 32], aad: &[u8], plain: &[u8]) -> Vec<u8> {
    let (k1, k2) = layer_keys(key);
    let mut n1 = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut n1);
    let inner = XChaCha20Poly1305::new((&k1).into())
        .encrypt(XNonce::from_slice(&n1), Payload { msg: plain, aad })
        .expect("encrypt");
    let mut blob = n1.to_vec();
    blob.extend_from_slice(&inner);
    let mut n2 = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut n2);
    let outer = Aes256Gcm::new((&k2).into())
        .encrypt(aes_gcm::Nonce::from_slice(&n2), Payload { msg: &blob, aad })
        .expect("encrypt");
    let mut out = vec![2u8];
    out.extend_from_slice(&n2);
    out.extend_from_slice(&outer);
    out
}

pub fn open(key: &[u8; 32], aad: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    match data.first()? {
        1 => open_v1(key, aad, data),
        2 => {
            // 1 version + 12 nonce + 16 outer tag + 24 inner nonce + 16 inner tag
            if data.len() < 1 + 12 + 16 + 24 + 16 {
                return None;
            }
            let (k1, k2) = layer_keys(key);
            let blob = Aes256Gcm::new((&k2).into())
                .decrypt(aes_gcm::Nonce::from_slice(&data[1..13]), Payload { msg: &data[13..], aad })
                .ok()?;
            if blob.len() < 24 + 16 {
                return None;
            }
            XChaCha20Poly1305::new((&k1).into())
                .decrypt(XNonce::from_slice(&blob[..24]), Payload { msg: &blob[24..], aad })
                .ok()
        }
        _ => None,
    }
}

/// Legacy format v1 (single ChaCha20-Poly1305), only for reading old messages.
fn open_v1(key: &[u8; 32], aad: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 1 + 12 + 16 {
        return None;
    }
    let c = ChaCha20Poly1305::new(key.into());
    c.decrypt(Nonce::from_slice(&data[1..13]), Payload { msg: &data[13..], aad }).ok()
}

pub fn seal_text(key: &[u8; 32], aad: &[u8], text: &str) -> String {
    format!("{PREFIX}{}", B64.encode(seal(key, aad, text.as_bytes())))
}

pub fn open_text(key: &[u8; 32], aad: &[u8], s: &str) -> Option<String> {
    let raw = B64.decode(s.strip_prefix(PREFIX)?).ok()?;
    String::from_utf8(open(key, aad, &raw)?).ok()
}

/// Binds a ciphertext to its channel and author so the server cannot move or re-attribute it.
pub fn aad(channel: i64, author: i64, kind: &str) -> Vec<u8> {
    let mut v = kind.as_bytes().to_vec();
    v.extend_from_slice(&channel.to_le_bytes());
    v.extend_from_slice(&author.to_le_bytes());
    v
}

/// Both friends see the same number; compare it out of band to rule out a swapped key.
pub fn safety_number(a: &[u8], b: &[u8]) -> String {
    let (x, y) = if a < b { (a, b) } else { (b, a) };
    let mut h = Sha256::new();
    h.update(x);
    h.update(y);
    let d = h.finalize();
    d[..15].chunks(3).map(|c| format!("{:06x}", u32::from_be_bytes([0, c[0], c[1], c[2]]))).collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn double_layer_roundtrip_and_tamper() {
        let key = [7u8; 32];
        let aad = aad(3, 4, "msg");
        let ct = seal(&key, &aad, b"hola");
        assert_eq!(ct[0], 2);
        assert_eq!(open(&key, &aad, &ct).as_deref(), Some(&b"hola"[..]));
        assert!(open(&[8u8; 32], &aad, &ct).is_none(), "wrong key");
        assert!(open(&key, &super::aad(3, 5, "msg"), &ct).is_none(), "wrong aad");
        for i in 0..ct.len() {
            let mut bad = ct.clone();
            bad[i] ^= 1;
            assert!(open(&key, &aad, &bad).is_none(), "tamper at byte {i}");
        }
        assert!(open(&key, &aad, &ct[..20]).is_none());
        assert_ne!(seal(&key, &aad, b"hola"), seal(&key, &aad, b"hola"), "random nonces");
    }

    fn pair() -> (Identity, Identity) {
        (derive("alice", "pw-alice").unwrap(), derive("bob", "pw-bob").unwrap())
    }

    #[test]
    fn identity_is_deterministic_and_carries_ml_kem() {
        let (a, _) = pair();
        let a2 = derive("alice", "pw-alice").unwrap();
        assert_eq!(a.full_public(), a2.full_public(), "same password -> same keys on any device");
        assert_eq!(a.full_public().len(), PUB_LEN);
        assert_eq!(&a.full_public()[..32], &a.public[..]);
        assert_ne!(a.full_public(), derive("alice", "other-pw").unwrap().full_public());
    }

    #[test]
    fn link_is_quantum_resistant_both_ways_and_across_devices() {
        let (a, b) = pair();
        let (la, lb) = (a.link(&b.full_public()).unwrap(), b.link(&a.full_public()).unwrap());
        let aad = aad(5, 1, "msg");
        let from_a = la.seal_text(&aad, "hola bob");
        let from_b = lb.seal_text(&aad, "hola alice");
        assert_eq!(lb.open_text(&aad, &from_a).as_deref(), Some("hola bob"));
        assert_eq!(la.open_text(&aad, &from_b).as_deref(), Some("hola alice"));
        // the author can read his own message (history), also from a second device that re-derives the identity
        assert_eq!(la.open_text(&aad, &from_a).as_deref(), Some("hola bob"));
        let a_phone = derive("alice", "pw-alice").unwrap().link(&b.full_public()).unwrap();
        assert_eq!(a_phone.open_text(&aad, &from_a).as_deref(), Some("hola bob"));
        // each direction has its own key, and the v3 blob really carries the 1568-byte ML-KEM ciphertext
        let raw = la.seal(&aad, b"x");
        assert_eq!(raw[0], 3);
        assert!(raw.len() > 1 + CT_LEN);
        assert_ne!(la.send_key, lb.send_key);
        // tampering anywhere (ciphertext, nonce, body) is detected
        for i in (0..raw.len()).step_by(37) {
            let mut bad = raw.clone();
            bad[i] ^= 1;
            assert!(lb.open(&aad, &bad).is_none(), "tamper at byte {i}");
        }
        assert!(lb.open(&super::aad(5, 2, "msg"), &raw).is_none(), "author bound");
    }

    #[test]
    fn eavesdropper_and_x25519_only_knowledge_are_not_enough() {
        let (a, b) = pair();
        let eve = derive("eve", "pw-eve").unwrap();
        let (la, lb) = (a.link(&b.full_public()).unwrap(), b.link(&a.full_public()).unwrap());
        let blob = la.seal(b"k", b"secret");
        assert_eq!(lb.open(b"k", &blob).as_deref(), Some(&b"secret"[..]));
        assert!(eve.link(&a.full_public()).unwrap().open(b"k", &blob).is_none(), "third party");
        // somebody who can do X25519 with Bob (a quantum attacker who knows b's secret scalar) but has no ML-KEM key:
        // rebuild a link with Bob's X25519 secret and an unrelated ML-KEM key -> must fail
        let mut fake_b = derive("mallory", "pw-m").unwrap();
        fake_b.secret = StaticSecret::from(b.secret.to_bytes());
        let lf = fake_b.link(&a.full_public()).unwrap();
        assert!(lf.open(b"k", &blob).is_none(), "X25519 alone does not open v3 blobs");
    }

    #[test]
    fn peers_without_ml_kem_get_no_link_but_old_messages_still_open() {
        let (a, b) = pair();
        assert!(a.link(&b.public).is_none(), "a 32-byte (pre-quantum) key never gets a link: no downgrade");
        assert!(a.link(&[0u8; PUB_LEN]).is_none(), "all-zero X25519 key is rejected");
        // an old v2 message written with the legacy key is readable through the new link
        let old = seal(&a.legacy_dm_key(&b.public).unwrap(), b"aad", b"viejo v2");
        let lb = b.link(&a.full_public()).unwrap();
        assert_eq!(lb.open(b"aad", &old).as_deref(), Some(&b"viejo v2"[..]));
        // while a v3 blob is not readable with the legacy key
        let v3 = a.link(&b.full_public()).unwrap().seal(b"aad", b"nuevo");
        assert!(open(&b.legacy_dm_key(&a.public).unwrap(), b"aad", &v3).is_none());
    }

    #[test]
    fn old_v1_messages_still_open() {
        let key = [9u8; 32];
        let aad = aad(1, 2, "msg");
        let nonce = [5u8; 12];
        let ct = ChaCha20Poly1305::new((&key).into())
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: b"viejo", aad: &aad })
            .unwrap();
        let mut v1 = vec![1u8];
        v1.extend_from_slice(&nonce);
        v1.extend_from_slice(&ct);
        assert_eq!(open(&key, &aad, &v1).as_deref(), Some(&b"viejo"[..]));
    }
}
