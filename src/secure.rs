//! Noise XXpsk0 transport (X25519 + ChaCha20-Poly1305 + BLAKE2s) on top of WebSocket binary frames.
//! The PSK comes from the ML-KEM-1024 exchange in `pq.rs`, so the session is quantum-resistant (hybrid).
//!
//! Metadata protection (what Tor/bore relays and anybody on the path can see):
//! * every record has the SAME size (`RECORD` bytes of plaintext), so message lengths, images and call frames
//!   cannot be told apart by size;
//! * a record leaves at every tick, real or dummy (random bytes once encrypted), and the tick rate only follows
//!   coarse levels (see `Pacer`), so single messages, typing pauses and speech/silence in a call are not visible
//!   as isolated events; the receiver silently drops the dummies.
use rand::Rng;
use snow::{Builder, TransportState};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

pub const PATTERN: &str = "Noise_XXpsk0_25519_ChaChaPoly_BLAKE2s";
/// Plaintext size of every record: [flag u8][len u16 BE][data][zero padding]. Ciphertext = RECORD + 16.
pub const RECORD: usize = 512;
const DATA: usize = RECORD - 3;
const FLAG_LAST: u8 = 0;
const FLAG_MORE: u8 = 1;
const FLAG_DUMMY: u8 = 2;
const MAX_PLAIN: usize = 16 * 1024 * 1024;

pub fn builder<'a>() -> Builder<'a> {
    Builder::new(PATTERN.parse().unwrap())
}

/// Builder with the post-quantum PSK (from `pq`) already installed at position 0.
pub fn builder_psk<'a>(psk: &'a [u8; 32]) -> Builder<'a> {
    builder().psk(0, psk)
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn fingerprint(pubkey: &[u8]) -> String {
    let h = hex(&pubkey[..16.min(pubkey.len())]);
    h.as_bytes().chunks(8).map(|c| String::from_utf8_lossy(c).to_string()).collect::<Vec<_>>().join("-")
}

pub struct Secure {
    ts: TransportState,
    partial: Vec<u8>,
    /// Plaintext records waiting for their turn (sealed only when they leave, so nonces stay in order).
    out: VecDeque<Vec<u8>>,
}

fn record(flag: u8, data: &[u8]) -> Vec<u8> {
    let mut body = vec![0u8; RECORD];
    body[0] = flag;
    body[1..3].copy_from_slice(&(data.len() as u16).to_be_bytes());
    body[3..3 + data.len()].copy_from_slice(data);
    body
}

impl Secure {
    pub fn new(ts: TransportState) -> Self {
        Secure { ts, partial: vec![], out: VecDeque::new() }
    }

    /// Splits a message into fixed-size records and queues them.
    pub fn enqueue(&mut self, plain: &[u8]) {
        if plain.is_empty() {
            self.out.push_back(record(FLAG_LAST, &[]));
            return;
        }
        let n = plain.len().div_ceil(DATA);
        for (i, c) in plain.chunks(DATA).enumerate() {
            self.out.push_back(record(if i + 1 < n { FLAG_MORE } else { FLAG_LAST }, c));
        }
    }

    /// Number of real records still waiting.
    pub fn queued(&self) -> usize {
        self.out.len()
    }

    fn seal_record(&mut self, body: &[u8]) -> Result<Vec<u8>, snow::Error> {
        let mut out = vec![0u8; body.len() + 16];
        let n = self.ts.write_message(body, &mut out)?;
        out.truncate(n);
        Ok(out)
    }

    /// The next record to put on the wire: a queued real one, or a dummy when there is nothing to send.
    pub fn next_frame(&mut self) -> Result<Vec<u8>, snow::Error> {
        let body = self.out.pop_front().unwrap_or_else(|| record(FLAG_DUMMY, &[]));
        self.seal_record(&body)
    }

    /// Encrypts a message into its records right away, without pacing and without dummies (tests, tools).
    pub fn seal(&mut self, plain: &[u8]) -> Result<Vec<Vec<u8>>, snow::Error> {
        self.enqueue(plain);
        let mut frames = vec![];
        while !self.out.is_empty() {
            frames.push(self.next_frame()?);
        }
        Ok(frames)
    }

    /// Decrypts one frame. Returns the full message once the last chunk arrived; dummies give `Ok(None)`.
    pub fn open(&mut self, frame: &[u8]) -> Result<Option<Vec<u8>>, String> {
        if frame.len() > 65535 {
            return Err("frame too large".into());
        }
        let mut buf = vec![0u8; frame.len()];
        let n = self.ts.read_message(frame, &mut buf).map_err(|e| e.to_string())?;
        if n < 3 {
            return Err("short frame".into());
        }
        if buf[0] == FLAG_DUMMY {
            return Ok(None);
        }
        let len = u16::from_be_bytes([buf[1], buf[2]]) as usize;
        if 3 + len > n {
            return Err("bad frame length".into());
        }
        self.partial.extend_from_slice(&buf[3..3 + len]);
        if self.partial.len() > MAX_PLAIN {
            return Err("message too large".into());
        }
        if buf[0] == FLAG_LAST {
            Ok(Some(std::mem::take(&mut self.partial)))
        } else {
            Ok(None)
        }
    }
}

/// Decides WHEN records leave. Rates only move between a few coarse levels and stay up for a random 1-3 s after
/// the last real data (a longer, fuzzier plateau instead of an exact start/end), and a call keeps a constant stream
/// going, so silence and speech look the same. `RCORD_SHAPE=off` disables dummies and delays (cheaper, leaks more).
///   level 0 idle   : one record every 250-750 ms (~1 KB/s)
///   level 1 active : one every ~50 ms          (a normal chat message leaves in about a second)
///   level 2 call   : one every ~20 ms, constant while a call is open (~26 KB/s)
///   level 3 bulk   : one every ~5 ms           (images, history; chosen when > 48 records are queued)
pub struct Pacer {
    off: bool,
    level: u8,
    hold_until: Instant,
}

impl Pacer {
    pub fn new() -> Self {
        let off = std::env::var("RCORD_SHAPE").map(|v| v.eq_ignore_ascii_case("off")).unwrap_or(false);
        Pacer { off, level: 0, hold_until: Instant::now() }
    }

    /// Frames to send now and how long to wait before the next tick.
    pub fn pump(&mut self, sec: &mut Secure, in_call: bool) -> Result<(Vec<Vec<u8>>, Duration), snow::Error> {
        let mut rng = rand::thread_rng();
        if self.off {
            let mut frames = vec![];
            while frames.len() < 16 && sec.queued() > 0 {
                frames.push(sec.next_frame()?);
            }
            return Ok((frames, Duration::from_millis(10)));
        }
        let q = sec.queued();
        let want = if q > 48 {
            3
        } else if in_call {
            2
        } else if q > 0 {
            1
        } else {
            0
        };
        let now = Instant::now();
        if want >= self.level {
            self.level = want;
            if want > 0 {
                self.hold_until = now + Duration::from_millis(rng.gen_range(1000..3000));
            }
        } else if now >= self.hold_until {
            self.level = want;
        }
        let frame = sec.next_frame()?;
        let ms = match self.level {
            0 => rng.gen_range(250.0..750.0),
            1 => 50.0 * rng.gen_range(0.7..1.3),
            2 => 20.0 * rng.gen_range(0.7..1.3),
            _ => 5.0 * rng.gen_range(0.7..1.3),
        };
        Ok((vec![frame], Duration::from_secs_f64(ms / 1000.0)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (Secure, Secure) {
        let psk = [7u8; 32];
        let ki = builder().generate_keypair().unwrap();
        let kr = builder().generate_keypair().unwrap();
        let mut i = builder_psk(&psk).local_private_key(&ki.private).build_initiator().unwrap();
        let mut r = builder_psk(&psk).local_private_key(&kr.private).build_responder().unwrap();
        let (mut b1, mut b2) = (vec![0u8; 65535], vec![0u8; 65535]);
        let n = i.write_message(&[], &mut b1).unwrap();
        r.read_message(&b1[..n], &mut b2).unwrap();
        let n = r.write_message(&[], &mut b1).unwrap();
        i.read_message(&b1[..n], &mut b2).unwrap();
        let n = i.write_message(&[], &mut b1).unwrap();
        r.read_message(&b1[..n], &mut b2).unwrap();
        (Secure::new(i.into_transport_mode().unwrap()), Secure::new(r.into_transport_mode().unwrap()))
    }

    #[test]
    fn every_record_has_the_same_size_whatever_the_message() {
        let (mut a, _) = pair();
        for len in [1usize, 10, 400, 509, 510, 2000, 70_000] {
            for f in a.seal(&vec![9u8; len]).unwrap() {
                assert_eq!(f.len(), RECORD + 16, "message of {len} bytes");
            }
        }
        assert_eq!(a.next_frame().unwrap().len(), RECORD + 16, "a dummy looks the same");
    }

    #[test]
    fn messages_roundtrip_and_dummies_are_dropped_even_in_the_middle() {
        let (mut a, mut b) = pair();
        let big: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        a.enqueue(&big);
        a.enqueue(b"short");
        let mut got = vec![];
        let mut dummies = 0;
        let mut tick = 0;
        while a.queued() > 0 || tick < 3 {
            if tick % 3 == 1 {
                // force a dummy between real records by sealing it ahead of the queue
                let d = a.seal_record(&record(FLAG_DUMMY, &[])).unwrap();
                dummies += 1;
                assert_eq!(b.open(&d).unwrap(), None);
            }
            let f = a.next_frame().unwrap();
            if let Some(m) = b.open(&f).unwrap() {
                got.push(m);
            }
            tick += 1;
        }
        assert!(dummies > 2);
        assert_eq!(got, vec![big, b"short".to_vec()]);
    }

    #[test]
    fn pacer_levels_idle_active_call_bulk_and_step_down() {
        let (mut a, mut b) = pair();
        let mut p = Pacer { off: false, level: 0, hold_until: Instant::now() };
        // idle: dummy records, 250-750 ms apart
        let (f, d) = p.pump(&mut a, false).unwrap();
        assert_eq!(f.len(), 1);
        assert_eq!(b.open(&f[0]).unwrap(), None);
        assert!(d >= Duration::from_millis(250) && d <= Duration::from_millis(750), "{d:?}");
        // a message: ~50 ms apart (level 1)
        a.enqueue(b"hello");
        let (_, d) = p.pump(&mut a, false).unwrap();
        assert!(d >= Duration::from_millis(34) && d <= Duration::from_millis(66), "{d:?}");
        // the plateau holds after the queue is empty...
        while a.queued() > 0 {
            p.pump(&mut a, false).unwrap();
        }
        let (_, d) = p.pump(&mut a, false).unwrap();
        assert!(d < Duration::from_millis(100), "still on the plateau: {d:?}");
        // ...and steps down once the hold time is over
        p.hold_until = Instant::now();
        let (_, d) = p.pump(&mut a, false).unwrap();
        assert!(d >= Duration::from_millis(250), "back to idle: {d:?}");
        // a call keeps ~20 ms even with nothing to say
        let (_, d) = p.pump(&mut a, true).unwrap();
        assert!(d >= Duration::from_millis(14) && d <= Duration::from_millis(26), "{d:?}");
        // bulk
        a.enqueue(&vec![1u8; 50 * DATA]);
        let (_, d) = p.pump(&mut a, false).unwrap();
        assert!(d <= Duration::from_millis(7), "{d:?}");
    }

    #[test]
    fn shaping_off_sends_only_real_records_without_dummies() {
        let (mut a, _) = pair();
        let mut p = Pacer { off: true, level: 0, hold_until: Instant::now() };
        assert!(p.pump(&mut a, false).unwrap().0.is_empty());
        a.enqueue(&vec![1u8; 3000]);
        let (f, _) = p.pump(&mut a, false).unwrap();
        assert_eq!(f.len(), 6);
        assert_eq!(a.queued(), 0);
    }
}
