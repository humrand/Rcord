//! Post-quantum hybrid key exchange for every rcord tunnel (Tor, bore, LAN).
//!
//! Same idea as Mullvad's quantum-resistant tunnels: before the Noise handshake the two sides run an
//! ephemeral ML-KEM-1024 (FIPS 203, level 5) key exchange and feed its secret into Noise as a pre-shared
//! key (`Noise_XXpsk0`). The session keys therefore depend on BOTH X25519 and ML-KEM-1024: an attacker
//! has to break both, so a quantum computer that breaks X25519 later still cannot read recorded traffic
//! ("harvest now, decrypt later"), and if ML-KEM ever turned out to be flawed the X25519 part still holds.
//!
//! Wire format (WebSocket binary messages, before the Noise messages):
//!   client -> server : [MAGIC][VERSION][ML-KEM-1024 encapsulation key, 1568 bytes]
//!   server -> client : [MAGIC][VERSION][ML-KEM-1024 ciphertext, 1568 bytes]
//! PSK = HKDF-SHA256(salt = LABEL, ikm = shared secret, info = LABEL || ek || ct)  (binds the transcript).
//!
//! There is deliberately NO fallback to a non-PQ handshake (an attacker could force it).
//! Authentication is still the pinned X25519 server key, as in WireGuard+PSK: the PQ part protects the
//! confidentiality of recorded traffic. Tor's own circuit crypto underneath is not post-quantum, which is
//! exactly why this layer sits on top of it.
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey};
use ml_kem::{Ciphertext, Encoded, EncodedSizeUser, KemCore, MlKem1024, MlKem1024Params};
use sha2::Sha256;

const MAGIC: u8 = 0x50; // 'P'
const VERSION: u8 = 1;
const LABEL: &[u8] = b"rcord-pq-v1 ML-KEM-1024+X25519";

type Dk = DecapsulationKey<MlKem1024Params>;
type Ek = EncapsulationKey<MlKem1024Params>;

/// Client side state between sending the key and receiving the ciphertext.
pub struct Pending {
    dk: Dk,
    ek_bytes: Vec<u8>,
}

fn derive(ss: &[u8], ek: &[u8], ct: &[u8]) -> [u8; 32] {
    let mut info = LABEL.to_vec();
    info.extend_from_slice(ek);
    info.extend_from_slice(ct);
    let mut psk = [0u8; 32];
    Hkdf::<Sha256>::new(Some(LABEL), ss).expand(&info, &mut psk).expect("32 bytes is a valid HKDF length");
    psk
}

/// Client, step 1: fresh ephemeral ML-KEM key pair; returns the message to send.
pub fn client_start() -> (Vec<u8>, Pending) {
    let (dk, ek) = MlKem1024::generate(&mut rand::thread_rng());
    let ek_bytes = ek.as_bytes().to_vec();
    let mut msg = vec![MAGIC, VERSION];
    msg.extend_from_slice(&ek_bytes);
    (msg, Pending { dk, ek_bytes })
}

/// Server: encapsulates to the client's key. Returns (reply to send, PSK for Noise).
pub fn server_respond(msg: &[u8]) -> Option<(Vec<u8>, [u8; 32])> {
    if msg.len() < 2 || msg[0] != MAGIC || msg[1] != VERSION {
        return None;
    }
    let enc = Encoded::<Ek>::try_from(&msg[2..]).ok()?;
    let ek = Ek::from_bytes(&enc);
    let (ct, ss) = ek.encapsulate(&mut rand::thread_rng()).ok()?;
    let ct_bytes = ct.as_slice();
    let psk = derive(ss.as_slice(), &msg[2..], ct_bytes);
    let mut reply = vec![MAGIC, VERSION];
    reply.extend_from_slice(ct_bytes);
    Some((reply, psk))
}

/// Client, step 2: decapsulates the server's reply into the same PSK.
pub fn client_finish(p: Pending, reply: &[u8]) -> Option<[u8; 32]> {
    if reply.len() < 2 || reply[0] != MAGIC || reply[1] != VERSION {
        return None;
    }
    let ct = Ciphertext::<MlKem1024>::try_from(&reply[2..]).ok()?;
    let ss = p.dk.decapsulate(&ct).ok()?;
    Some(derive(ss.as_slice(), &p.ek_bytes, &reply[2..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_sides_derive_the_same_psk() {
        let (hello, pending) = client_start();
        assert_eq!(hello.len(), 2 + 1568);
        let (reply, server_psk) = server_respond(&hello).unwrap();
        assert_eq!(reply.len(), 2 + 1568);
        assert_eq!(client_finish(pending, &reply).unwrap(), server_psk);
    }

    #[test]
    fn every_session_gets_a_fresh_psk() {
        let (h1, _) = client_start();
        let (h2, _) = client_start();
        assert_ne!(server_respond(&h1).unwrap().1, server_respond(&h2).unwrap().1);
    }

    #[test]
    fn tampered_or_foreign_messages_do_not_give_a_matching_psk() {
        let (hello, pending) = client_start();
        let (mut reply, server_psk) = server_respond(&hello).unwrap();
        reply[100] ^= 1; // ML-KEM implicit rejection: a different (useless) secret, never the real one
        assert_ne!(client_finish(pending, &reply), Some(server_psk));
        assert!(server_respond(&[]).is_none());
        assert!(server_respond(&[0x50, 9, 1, 2, 3]).is_none()); // wrong version / garbage
        assert!(server_respond(&vec![0u8; 1570]).is_none()); // wrong magic
        let (_, p) = client_start();
        assert!(client_finish(p, &[0x50, 1, 0, 0]).is_none()); // truncated ciphertext
    }
}
