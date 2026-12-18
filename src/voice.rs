//! Voice calls (DM calls and voice channels).
//!
//! * Capture: the microphone is read with cpal, mixed to mono and resampled to 16 kHz.
//! * Codec: IMA ADPCM, 4 bits/sample (8 KB/s). Every packet carries the decoder state, so a lost frame
//!   never breaks the next ones. 40 ms per frame: one frame fits in a single padded Noise record.
//! * Silence is not sent (voice activity detection), which also keeps the load on Tor low.
//! * Encryption: every participant makes a random 256-bit *sender key* when they join. It is sent to
//!   each other participant sealed with the same pairwise end-to-end key the DMs use (X25519 between the
//!   two identities, ChaCha20-Poly1305). Frames are sealed with the sender key. The server and Tor relays
//!   only ever see ciphertext; the Noise session to the server and Tor's onion layers sit on top of that.
//! * Playback: a small jitter buffer per speaker, mixed and handed to rodio (see audio.rs).
use crate::{audio::Sound, e2e, proto::ClientMsg};
use aes_gcm::Aes256Gcm;
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use rand::RngCore;
use rodio::cpal::{
    self,
    traits::{DeviceTrait, HostTrait, StreamTrait},
    FromSample, Sample, SampleFormat, SizedSample,
};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex,
    },
    time::{Duration, Instant},
};

pub const RATE: u32 = 16_000;
/// 40 ms of audio.
pub const FRAME: usize = 640;
/// Playback starts once this much is buffered (absorbs Tor's jitter) ...
const PRIME: usize = 4 * FRAME;
/// ... a speaker whose audio keeps running dry gets a bigger buffer, up to this ...
const MAX_PRIME: usize = 10 * FRAME;
/// ... and never more than this builds up (keeps the delay bounded).
const MAX_BUF: usize = 16 * FRAME;
/// Set in the step-index byte of the last frame of a burst of speech.
const EOS: u8 = 0x80;
/// Speech is declared over after this many silent frames (400 ms).
const HANGOVER: u32 = 10;
const SPEAK_WINDOW: Duration = Duration::from_millis(350);

// ---------- IMA ADPCM ----------

const STEPS: [i32; 89] = [
    7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45, 50, 55, 60, 66, 73, 80, 88, 97, 107, 118, 130, 143, 157, 173, 190, 209, 230, 253, 279,
    307, 337, 371, 408, 449, 494, 544, 598, 658, 724, 796, 876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066, 2272, 2499, 2749, 3024, 3327, 3660, 4026, 4428,
    4871, 5358, 5894, 6484, 7132, 7845, 8630, 9493, 10442, 11487, 12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767,
];
const ADJ: [i32; 8] = [-1, -1, -1, -1, 2, 4, 6, 8];

#[derive(Clone, Copy, Default)]
pub struct AdpcmState {
    pred: i32,
    idx: i32,
}

fn decode_nibble(st: &mut AdpcmState, n: u8) -> i32 {
    let step = STEPS[st.idx as usize];
    let mut diff = step >> 3;
    if n & 4 != 0 {
        diff += step;
    }
    if n & 2 != 0 {
        diff += step >> 1;
    }
    if n & 1 != 0 {
        diff += step >> 2;
    }
    st.pred += if n & 8 != 0 { -diff } else { diff };
    st.pred = st.pred.clamp(-32768, 32767);
    st.idx = (st.idx + ADJ[(n & 7) as usize]).clamp(0, 88);
    st.pred
}

fn encode_nibble(st: &mut AdpcmState, sample: i32) -> u8 {
    let mut diff = sample - st.pred;
    let mut n = 0u8;
    if diff < 0 {
        n = 8;
        diff = -diff;
    }
    let mut step = STEPS[st.idx as usize];
    if diff >= step {
        n |= 4;
        diff -= step;
    }
    step >>= 1;
    if diff >= step {
        n |= 2;
        diff -= step;
    }
    step >>= 1;
    if diff >= step {
        n |= 1;
    }
    decode_nibble(st, n); // keep the encoder in lock-step with the decoder
    n
}

/// Header (predictor i16 LE, step index u8) + 2 samples per byte.
pub fn adpcm_encode(st: &mut AdpcmState, pcm: &[i16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + pcm.len() / 2 + 1);
    out.extend_from_slice(&(st.pred as i16).to_le_bytes());
    out.push(st.idx as u8);
    let mut low: Option<u8> = None;
    for &s in pcm {
        let n = encode_nibble(st, s as i32);
        match low.take() {
            None => low = Some(n),
            Some(l) => out.push(l | (n << 4)),
        }
    }
    if let Some(l) = low {
        out.push(l);
    }
    out
}

pub fn adpcm_decode(data: &[u8]) -> Option<Vec<i16>> {
    if data.len() < 3 || data.len() > 2000 {
        return None;
    }
    let mut st = AdpcmState { pred: i16::from_le_bytes([data[0], data[1]]) as i32, idx: ((data[2] & !EOS) as i32).min(88) };
    let mut out = Vec::with_capacity((data.len() - 3) * 2);
    for b in &data[3..] {
        out.push(decode_nibble(&mut st, b & 15) as i16);
        out.push(decode_nibble(&mut st, b >> 4) as i16);
    }
    Some(out)
}

// ---------- end-to-end crypto ----------

fn nonce_for(seq: u32) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[8..].copy_from_slice(&seq.to_be_bytes());
    n
}

fn frame_aad(ch: i64, from: i64) -> Vec<u8> {
    e2e::aad(ch, from, "voice")
}

/// Wire format of a frame: seq (u32 BE) || AES-256-GCM( ChaCha20-Poly1305(plain) ), both with nonce = seq,
/// aad = channel+speaker, and two independent subkeys derived from the sender key. A sender key is fresh
/// for every call, so a (key, seq) pair is never reused.
pub fn seal_frame(key: &[u8; 32], ch: i64, from: i64, seq: u32, plain: &[u8]) -> Vec<u8> {
    let (k1, k2) = e2e::layer_keys(key);
    let aad = frame_aad(ch, from);
    let nonce = nonce_for(seq);
    let inner = ChaCha20Poly1305::new((&k1).into()).encrypt(Nonce::from_slice(&nonce), Payload { msg: plain, aad: &aad }).expect("encrypt");
    let outer = Aes256Gcm::new((&k2).into()).encrypt(Nonce::from_slice(&nonce), Payload { msg: &inner, aad: &aad }).expect("encrypt");
    let mut out = seq.to_be_bytes().to_vec();
    out.extend_from_slice(&outer);
    out
}

pub fn open_frame(key: &[u8; 32], ch: i64, from: i64, data: &[u8]) -> Option<(u32, Vec<u8>)> {
    if data.len() < 4 + 16 + 16 {
        return None;
    }
    let seq = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let (k1, k2) = e2e::layer_keys(key);
    let aad = frame_aad(ch, from);
    let nonce = nonce_for(seq);
    let inner = Aes256Gcm::new((&k2).into()).decrypt(Nonce::from_slice(&nonce), Payload { msg: &data[4..], aad: &aad }).ok()?;
    let plain = ChaCha20Poly1305::new((&k1).into()).decrypt(Nonce::from_slice(&nonce), Payload { msg: &inner, aad: &aad }).ok()?;
    Some((seq, plain))
}

fn key_aad(ch: i64, from: i64, to: i64) -> Vec<u8> {
    let mut a = e2e::aad(ch, from, "vkey");
    a.extend_from_slice(&to.to_le_bytes());
    a
}

/// Seals my sender key for one participant with the quantum-resistant pairwise link (X25519 + ML-KEM-1024).
pub fn seal_key(link: &e2e::Link, ch: i64, from: i64, to: i64, sender_key: &[u8; 32]) -> Vec<u8> {
    link.seal(&key_aad(ch, from, to), sender_key)
}

pub fn open_key(link: &e2e::Link, ch: i64, from: i64, to: i64, blob: &[u8]) -> Option<[u8; 32]> {
    link.open(&key_aad(ch, from, to), blob)?.try_into().ok()
}

// ---------- the call ----------

struct Peer {
    key: Option<[u8; 32]>,
    last_seq: Option<u32>,
    buf: VecDeque<f32>,
    primed: bool,
    /// Samples to collect before playing (grows when the network is jittery).
    prime: usize,
    /// The last frame received closed a burst of speech: running dry afterwards is normal.
    eos: bool,
    last_heard: Option<Instant>,
}

impl Default for Peer {
    fn default() -> Self {
        Peer { key: None, last_seq: None, buf: VecDeque::new(), primed: false, prime: PRIME, eos: false, last_heard: None }
    }
}

pub struct Call {
    pub channel_id: i64,
    my_id: i64,
    my_key: [u8; 32],
    net: tokio::sync::mpsc::UnboundedSender<ClientMsg>,
    muted: AtomicBool,
    stop: AtomicBool,
    last_sent: Mutex<Option<Instant>>,
    input_err: Mutex<Option<String>>,
    peers: Mutex<HashMap<i64, Peer>>,
}

/// Where the network thread finds the running call (audio never goes through the UI thread).
pub type Slot = Arc<Mutex<Option<Arc<Call>>>>;

impl Call {
    /// The call object without audio devices (the tests use this one).
    pub fn new(channel_id: i64, my_id: i64, net: tokio::sync::mpsc::UnboundedSender<ClientMsg>) -> Arc<Call> {
        let mut my_key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut my_key);
        Arc::new(Call {
            channel_id,
            my_id,
            my_key,
            net,
            muted: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            last_sent: Mutex::new(None),
            input_err: Mutex::new(None),
            peers: Mutex::new(HashMap::new()),
        })
    }

    /// Starts the microphone thread and hands the speaker side to the audio thread.
    pub fn start(channel_id: i64, my_id: i64, net: tokio::sync::mpsc::UnboundedSender<ClientMsg>, audio: &mpsc::Sender<Sound>) -> Arc<Call> {
        let call = Call::new(channel_id, my_id, net);
        let c2 = call.clone();
        std::thread::spawn(move || capture(c2));
        let _ = audio.send(Sound::Playback(call.clone()));
        call
    }

    pub fn my_key(&self) -> [u8; 32] {
        self.my_key
    }

    pub fn set_muted(&self, m: bool) {
        self.muted.store(m, Ordering::Relaxed);
    }

    pub fn is_muted(&self) -> bool {
        self.muted.load(Ordering::Relaxed)
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
        self.peers.lock().unwrap().clear();
    }

    pub fn is_stopped(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    /// Why the microphone is not working (no device, permissions...), if so.
    pub fn input_error(&self) -> Option<String> {
        self.input_err.lock().unwrap().clone()
    }

    pub fn set_peer_key(&self, uid: i64, key: [u8; 32]) {
        let mut p = self.peers.lock().unwrap();
        let e = p.entry(uid).or_default();
        e.key = Some(key);
        e.last_seq = None;
    }

    pub fn has_key(&self, uid: i64) -> bool {
        self.peers.lock().unwrap().get(&uid).map(|p| p.key.is_some()).unwrap_or(false)
    }

    /// Forgets everybody who is no longer in the call (their key and their buffered audio).
    pub fn retain_peers(&self, present: &HashSet<i64>) {
        self.peers.lock().unwrap().retain(|u, _| present.contains(u));
    }

    /// Called by the network thread for every encrypted frame that arrives.
    pub fn on_frame(&self, ch: i64, from: i64, data: &[u8]) {
        if ch != self.channel_id || from == self.my_id || self.is_stopped() {
            return;
        }
        let mut peers = self.peers.lock().unwrap();
        let Some(p) = peers.get_mut(&from) else { return };
        let Some(key) = p.key else { return };
        let Some((seq, plain)) = open_frame(&key, ch, from, data) else { return };
        // TCP keeps order, so a frame that is not newer than the last one is a replay
        if p.last_seq.map(|l| seq <= l).unwrap_or(false) {
            return;
        }
        p.last_seq = Some(seq);
        let Some(pcm) = adpcm_decode(&plain) else { return };
        p.eos = plain[2] & EOS != 0;
        p.last_heard = Some(Instant::now());
        p.buf.extend(pcm.into_iter().map(|s| s as f32 / 32768.0));
        if p.buf.len() > MAX_BUF {
            let extra = p.buf.len() - MAX_BUF;
            p.buf.drain(..extra);
        }
    }

    /// Fills `out` with the mix of everybody currently speaking (silence if nobody).
    pub fn pull(&self, out: &mut [f32]) {
        out.fill(0.0);
        let mut peers = self.peers.lock().unwrap();
        for p in peers.values_mut() {
            if !p.primed {
                if p.buf.len() >= p.prime {
                    p.primed = true;
                } else {
                    continue;
                }
            }
            for o in out.iter_mut() {
                match p.buf.pop_front() {
                    Some(s) => *o += s,
                    None => {
                        p.primed = false; // ran dry: wait for the buffer to fill again
                        if !p.eos {
                            // ...and it was not the end of a sentence but a network stall: buffer more next time
                            p.prime = (p.prime + FRAME).min(MAX_PRIME);
                        }
                        break;
                    }
                }
            }
        }
        for o in out.iter_mut() {
            *o = o.clamp(-1.0, 1.0);
        }
    }

    /// Who is talking right now (me included, unless muted).
    pub fn speaking(&self) -> Vec<i64> {
        let mut v: Vec<i64> = self
            .peers
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, p)| p.last_heard.map(|t| t.elapsed() < SPEAK_WINDOW).unwrap_or(false))
            .map(|(u, _)| *u)
            .collect();
        if !self.is_muted() && self.last_sent.lock().unwrap().map(|t| t.elapsed() < SPEAK_WINDOW).unwrap_or(false) {
            v.push(self.my_id);
        }
        v
    }
}

// ---------- playback source (consumed by rodio) ----------

pub struct CallSource {
    call: Arc<Call>,
    buf: Vec<f32>,
    pos: usize,
}

impl CallSource {
    pub fn new(call: Arc<Call>) -> Self {
        CallSource { call, buf: vec![0.0; 160], pos: 160 }
    }
}

impl Iterator for CallSource {
    type Item = f32;
    fn next(&mut self) -> Option<f32> {
        if self.call.is_stopped() {
            return None;
        }
        if self.pos >= self.buf.len() {
            self.call.pull(&mut self.buf);
            self.pos = 0;
        }
        let v = self.buf[self.pos];
        self.pos += 1;
        Some(v)
    }
}

impl rodio::Source for CallSource {
    fn current_frame_len(&self) -> Option<usize> {
        None
    }
    fn channels(&self) -> u16 {
        1
    }
    fn sample_rate(&self) -> u32 {
        RATE
    }
    fn total_duration(&self) -> Option<Duration> {
        None
    }
}

// ---------- microphone ----------

/// Averages the input down to 16 kHz.
struct Resampler {
    rate: u32,
    phase: u32,
    acc: f32,
    n: u32,
    last: f32,
}

impl Resampler {
    fn new(rate: u32) -> Self {
        Resampler { rate: rate.max(1), phase: 0, acc: 0.0, n: 0, last: 0.0 }
    }
    fn push(&mut self, s: f32, out: &mut Vec<f32>) {
        self.acc += s;
        self.n += 1;
        self.phase += RATE;
        while self.phase >= self.rate {
            self.phase -= self.rate;
            let v = if self.n > 0 { self.acc / self.n as f32 } else { self.last };
            self.last = v;
            out.push(v);
            self.acc = 0.0;
            self.n = 0;
        }
    }
}

fn build_input<T>(dev: &cpal::Device, cfg: &cpal::StreamConfig, tx: mpsc::Sender<Vec<f32>>) -> Result<cpal::Stream, String>
where
    T: SizedSample + Send + 'static,
    f32: FromSample<T>,
{
    let channels = cfg.channels.max(1) as usize;
    let mut rs = Resampler::new(cfg.sample_rate.0);
    dev.build_input_stream(
        cfg,
        move |data: &[T], _| {
            let mut out = Vec::with_capacity(data.len() / channels / 2 + 2);
            for frame in data.chunks(channels) {
                let mut m = 0.0f32;
                for s in frame {
                    m += f32::from_sample(*s);
                }
                rs.push(m / channels as f32, &mut out);
            }
            if !out.is_empty() {
                let _ = tx.send(out);
            }
        },
        |e| eprintln!("microphone error: {e}"),
        None,
    )
    .map_err(|e| format!("microphone: {e}"))
}

fn open_input(tx: mpsc::Sender<Vec<f32>>) -> Result<cpal::Stream, String> {
    let host = cpal::default_host();
    let dev = host.default_input_device().ok_or("no microphone found")?;
    let supported = dev.default_input_config().map_err(|e| format!("microphone: {e}"))?;
    let fmt = supported.sample_format();
    let cfg: cpal::StreamConfig = supported.into();
    let stream = match fmt {
        SampleFormat::F32 => build_input::<f32>(&dev, &cfg, tx),
        SampleFormat::I16 => build_input::<i16>(&dev, &cfg, tx),
        SampleFormat::U16 => build_input::<u16>(&dev, &cfg, tx),
        SampleFormat::I32 => build_input::<i32>(&dev, &cfg, tx),
        other => Err(format!("unsupported microphone format {other:?}")),
    }?;
    stream.play().map_err(|e| format!("microphone: {e}"))?;
    Ok(stream)
}

/// Sending side state of one call.
pub struct Tx {
    seq: u32,
    enc: AdpcmState,
    hang: u32,
    prev: Option<Vec<i16>>,
}

impl Tx {
    pub fn new() -> Tx {
        Tx { seq: 0, enc: AdpcmState::default(), hang: 0, prev: None }
    }
}

fn rms(f: &[f32]) -> f32 {
    (f.iter().map(|x| x * x).sum::<f32>() / f.len().max(1) as f32).sqrt()
}

fn to_pcm(f: &[f32]) -> Vec<i16> {
    f.iter().map(|x| (x.clamp(-1.0, 1.0) * 32767.0) as i16).collect()
}

/// Encodes, encrypts and queues one frame for the server.
pub fn send_pcm(call: &Call, t: &mut Tx, pcm: &[i16], last_of_burst: bool) {
    let mut plain = adpcm_encode(&mut t.enc, pcm);
    if last_of_burst {
        plain[2] |= EOS;
    }
    let data = seal_frame(&call.my_key, call.channel_id, call.my_id, t.seq, &plain);
    t.seq = t.seq.wrapping_add(1);
    let _ = call.net.send(ClientMsg::VoiceData { channel_id: call.channel_id, data });
    *call.last_sent.lock().unwrap() = Some(Instant::now());
}

fn capture(call: Arc<Call>) {
    let (tx, rx) = mpsc::channel::<Vec<f32>>();
    let _stream = match open_input(tx) {
        Ok(s) => s,
        Err(e) => {
            *call.input_err.lock().unwrap() = Some(e); // you can still listen
            return;
        }
    };
    let threshold: f32 = std::env::var("RCORD_VAD").ok().and_then(|v| v.parse().ok()).unwrap_or(0.012);
    let mut acc: Vec<f32> = vec![];
    let mut t = Tx::new();
    while !call.is_stopped() {
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(chunk) => acc.extend(chunk),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
        while acc.len() >= FRAME {
            let frame: Vec<f32> = acc.drain(..FRAME).collect();
            if call.is_muted() {
                t.hang = 0;
                t.prev = None;
                continue;
            }
            let pcm = to_pcm(&frame);
            let loud = rms(&frame) > threshold;
            if loud {
                if t.hang == 0 {
                    // speech starts: restart the codec on the (not yet clipped) previous frame
                    let first = t.prev.take().unwrap_or_else(|| pcm.clone());
                    t.enc = AdpcmState { pred: first[0] as i32, idx: t.enc.idx };
                    send_pcm(&call, &mut t, &first, false);
                }
                t.hang = HANGOVER;
                send_pcm(&call, &mut t, &pcm, false);
            } else if t.hang > 0 {
                t.hang -= 1;
                let last = t.hang == 0;
                send_pcm(&call, &mut t, &pcm, last);
                if t.hang == 0 {
                    t.prev = None;
                }
            } else {
                t.prev = Some(pcm);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sine(n: usize, hz: f32, amp: f32) -> Vec<i16> {
        (0..n).map(|i| ((2.0 * std::f32::consts::PI * hz * i as f32 / RATE as f32).sin() * amp * 32767.0) as i16).collect()
    }

    #[test]
    fn adpcm_roundtrip_is_close() {
        let pcm = sine(FRAME * 3, 440.0, 0.4);
        let mut st = AdpcmState::default();
        let mut got = vec![];
        let mut sent = 0usize;
        for chunk in pcm.chunks(FRAME) {
            let enc = adpcm_encode(&mut st, chunk);
            assert_eq!(enc.len(), 3 + FRAME / 2);
            sent += enc.len();
            got.extend(adpcm_decode(&enc).unwrap());
        }
        assert_eq!(got.len(), pcm.len());
        let sig: f64 = pcm.iter().map(|&x| (x as f64).powi(2)).sum();
        let err: f64 = pcm.iter().zip(&got).map(|(&a, &b)| ((a - b) as f64).powi(2)).sum();
        let snr = 10.0 * (sig / err.max(1.0)).log10();
        assert!(snr > 20.0, "SNR only {snr:.1} dB");
        assert!(sent < pcm.len(), "must compress 16-bit audio");
    }

    #[test]
    fn a_lost_frame_does_not_break_the_next() {
        let pcm = sine(FRAME * 3, 300.0, 0.4);
        let mut st = AdpcmState::default();
        let frames: Vec<Vec<u8>> = pcm.chunks(FRAME).map(|c| adpcm_encode(&mut st, c)).collect();
        // frame 1 never arrives; frame 2 still decodes to something close to the original
        let got = adpcm_decode(&frames[2]).unwrap();
        let want = &pcm[2 * FRAME..];
        let err: f64 = want.iter().zip(&got).skip(200).map(|(&a, &b)| ((a - b) as f64).abs()).sum::<f64>() / (FRAME - 200) as f64;
        assert!(err < 2500.0, "mean error {err}");
    }

    #[test]
    fn frames_are_encrypted_and_bound_to_channel_and_speaker() {
        let key = [7u8; 32];
        let plain = adpcm_encode(&mut AdpcmState::default(), &sine(FRAME, 440.0, 0.5));
        let wire = seal_frame(&key, 5, 9, 42, &plain);
        assert_ne!(&wire[4..4 + 16], &plain[..16], "ciphertext must not contain the audio");
        assert_eq!(open_frame(&key, 5, 9, &wire), Some((42, plain.clone())));
        assert!(open_frame(&key, 6, 9, &wire).is_none(), "channel is bound in");
        assert!(open_frame(&key, 5, 8, &wire).is_none(), "speaker is bound in");
        assert!(open_frame(&[8u8; 32], 5, 9, &wire).is_none(), "wrong key");
        let mut bad = wire.clone();
        bad[10] ^= 1;
        assert!(open_frame(&key, 5, 9, &bad).is_none(), "tampering is detected");
        assert!(wire.len() < 400, "one frame must fit one padded 512-byte record, got {}", wire.len());
    }

    #[test]
    fn sender_key_exchange_uses_the_pairwise_key() {
        let a = e2e::derive("alice", "pw-alice").unwrap();
        let b = e2e::derive("bob", "pw-bob").unwrap();
        let eve = e2e::derive("eve", "pw-eve").unwrap();
        let (pa, pb) = (a.full_public(), b.full_public());
        let (ka, kb, ke) = (a.link(&pb).unwrap(), b.link(&pa).unwrap(), eve.link(&pa).unwrap());
        let sender_key = [3u8; 32];
        let blob = seal_key(&ka, 11, 1, 2, &sender_key);
        assert_eq!(open_key(&kb, 11, 1, 2, &blob), Some(sender_key));
        assert!(open_key(&ke, 11, 1, 2, &blob).is_none(), "an eavesdropper cannot open it");
        assert!(open_key(&kb, 11, 1, 3, &blob).is_none(), "bound to the recipient");
        assert!(open_key(&kb, 12, 1, 2, &blob).is_none(), "bound to the channel");
    }

    #[test]
    fn receiving_path_decrypts_orders_and_mixes() {
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let me = Call::new(3, 1, tx.clone());
        let them = Call::new(3, 2, tx);
        me.set_peer_key(2, them.my_key());
        let mut enc = AdpcmState::default();
        let pcm = sine(FRAME, 440.0, 0.5);
        let mk = |seq: u32, enc: &mut AdpcmState| seal_frame(&them.my_key, 3, 2, seq, &adpcm_encode(enc, &pcm));
        // not primed yet: nothing audible
        for seq in 0..3 {
            me.on_frame(3, 2, &mk(seq, &mut enc));
        }
        let mut out = vec![0.0f32; 160];
        me.pull(&mut out);
        assert!(out.iter().all(|x| *x == 0.0), "waits for the jitter buffer to fill");
        me.on_frame(3, 2, &mk(3, &mut enc));
        assert!(me.speaking().contains(&2));
        me.pull(&mut out);
        assert!(out.iter().any(|x| x.abs() > 0.05), "audio comes out once primed");
        // replay of an old frame is ignored, frames for another channel too, and unknown speakers
        let before = me.peers.lock().unwrap()[&2].buf.len();
        me.on_frame(3, 2, &mk(1, &mut enc));
        me.on_frame(4, 2, &mk(9, &mut enc));
        me.on_frame(3, 7, &mk(9, &mut enc));
        assert_eq!(me.peers.lock().unwrap()[&2].buf.len(), before);
        // a frame with the wrong key is dropped
        me.on_frame(3, 2, &seal_frame(&[0u8; 32], 3, 2, 50, &adpcm_encode(&mut enc, &pcm)));
        assert_eq!(me.peers.lock().unwrap()[&2].buf.len(), before);
        // somebody who left is forgotten
        me.retain_peers(&HashSet::new());
        assert!(!me.has_key(2));
    }

    #[test]
    fn jitter_buffer_grows_after_a_stall_but_not_after_a_sentence() {
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let me = Call::new(3, 1, tx);
        me.set_peer_key(2, [5u8; 32]);
        let mut enc = AdpcmState::default();
        let pcm = sine(FRAME, 440.0, 0.5);
        let mut seq = 0u32;
        let mut feed = |n: usize, last: bool| {
            for i in 0..n {
                let mut plain = adpcm_encode(&mut enc, &pcm);
                if last && i + 1 == n {
                    plain[2] |= EOS;
                }
                me.on_frame(3, 2, &seal_frame(&[5u8; 32], 3, 2, seq, &plain));
                seq += 1;
            }
        };
        let mut out = vec![0.0f32; FRAME * 8];
        // a sentence that ends properly: draining is normal, the buffer target stays
        feed(5, true);
        me.pull(&mut out);
        assert_eq!(me.peers.lock().unwrap()[&2].prime, PRIME);
        // frames stop without the end-of-burst mark: that is a stall, the target grows
        feed(5, false);
        me.pull(&mut out);
        assert_eq!(me.peers.lock().unwrap()[&2].prime, PRIME + FRAME);
    }

    #[test]
    fn a_call_without_sound_devices_does_not_panic() {
        // CI machines and containers have no microphone or speakers: the call must simply be silent
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let audio = crate::audio::spawn();
        let call = Call::start(1, 1, tx, &audio);
        std::thread::sleep(Duration::from_millis(400));
        let _ = call.input_error();
        call.set_muted(true);
        call.stop();
        std::thread::sleep(Duration::from_millis(100));
    }

    #[test]
    fn resampler_averages_down_to_16k() {
        for (rate, n_in, want) in [(48_000u32, 4800usize, 1600usize), (44_100, 4410, 1600), (16_000, 1600, 1600)] {
            let mut rs = Resampler::new(rate);
            let mut out = vec![];
            for i in 0..n_in {
                rs.push((i % 7) as f32 / 7.0, &mut out);
            }
            assert!((out.len() as i64 - want as i64).abs() <= 1, "{rate}: {} vs {want}", out.len());
        }
    }
}
