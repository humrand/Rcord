//! Every sound is synthesized in code (nothing is loaded from disk): the notification ping, the ringtone
//! the person being called hears, a *different* ringback tone for the person calling, and the speaker
//! side of a call (see voice.rs).
use crate::voice::{Call, CallSource};
use rodio::Source;
use std::{
    f32::consts::PI,
    sync::{
        mpsc::{channel, Sender},
        Arc,
    },
    time::{Duration, Instant},
};

pub enum Sound {
    /// Short double note: mention / DM.
    Ping,
    /// Somebody is calling you: bright four-note chime, repeated until stopped.
    RingIncoming,
    /// You are calling and nobody answered yet: low continuous "tuuu... tuuu..." (425 Hz), repeated.
    RingOutgoing,
    StopRing,
    /// Play the audio of this call (until it is stopped).
    Playback(Arc<Call>),
}

const SR: u32 = 44100;

fn ping() -> Vec<f32> {
    let sr = SR as f32;
    let total = (0.45 * sr) as usize;
    let note = |t: f32, f: f32| -> f32 {
        if t < 0.0 {
            return 0.0;
        }
        let env = if t < 0.006 { t / 0.006 } else { (-(t - 0.006) * 11.0).exp() };
        ((2.0 * PI * f * t).sin() + 0.25 * (4.0 * PI * f * t).sin()) * env
    };
    (0..total)
        .map(|i| {
            let t = i as f32 / sr;
            0.22 * (note(t, 784.0) + note(t - 0.085, 1174.7))
        })
        .collect()
}

/// Incoming call: C5-E5-G5-C6 bell arpeggio twice, then a pause. One cycle = 2.6 s.
fn ring_incoming() -> Vec<f32> {
    let sr = SR as f32;
    let total = (2.6 * sr) as usize;
    let mut out = vec![0.0f32; total];
    let notes = [523.25f32, 659.25, 783.99, 1046.5];
    for phrase in 0..2 {
        for (k, f) in notes.iter().enumerate() {
            let start = 0.75 * phrase as f32 + 0.12 * k as f32;
            let s0 = (start * sr) as usize;
            for i in 0..(0.5 * sr) as usize {
                if s0 + i >= total {
                    break;
                }
                let t = i as f32 / sr;
                let env = if t < 0.004 { t / 0.004 } else { (-t * 7.0).exp() };
                let v = (2.0 * PI * f * t).sin() + 0.35 * (4.0 * PI * f * t).sin() + 0.1 * (6.0 * PI * f * t).sin();
                out[s0 + i] += 0.16 * v * env;
            }
        }
    }
    for x in out.iter_mut() {
        *x = x.clamp(-1.0, 1.0);
    }
    out
}

/// Outgoing call (ringback): 425 Hz, 1.5 s on / 3 s off, the classic European "calling" tone.
fn ring_outgoing() -> Vec<f32> {
    let sr = SR as f32;
    let total = (4.5 * sr) as usize;
    let on = (1.5 * sr) as usize;
    let fade = (0.03 * sr) as usize;
    (0..total)
        .map(|i| {
            if i >= on {
                return 0.0;
            }
            let g = (i.min(on - i) as f32 / fade as f32).min(1.0);
            0.2 * g * (2.0 * PI * 425.0 * i as f32 / sr).sin()
        })
        .collect()
}

fn buf(samples: Vec<f32>) -> rodio::buffer::SamplesBuffer<f32> {
    rodio::buffer::SamplesBuffer::new(1, SR, samples)
}

/// Returns a handle to play sounds. The audio device is opened lazily on a worker thread, and if
/// there is no sound device everything is silently skipped.
pub fn spawn() -> Sender<Sound> {
    let (tx, rx) = channel::<Sound>();
    std::thread::spawn(move || {
        let mut out: Option<(rodio::OutputStream, rodio::OutputStreamHandle)> = None;
        let mut ring: Option<rodio::Sink> = None;
        let mut call_sink: Option<rodio::Sink> = None;
        let mut last_ping: Option<Instant> = None;
        while let Ok(s) = rx.recv() {
            if matches!(s, Sound::StopRing) {
                if let Some(r) = ring.take() {
                    r.stop();
                }
                continue;
            }
            if out.is_none() {
                out = rodio::OutputStream::try_default().ok();
            }
            let Some((_, handle)) = &out else { continue };
            match s {
                Sound::Ping => {
                    if last_ping.map(|t| t.elapsed() < Duration::from_millis(200)).unwrap_or(false) {
                        continue;
                    }
                    last_ping = Some(Instant::now());
                    if let Ok(sink) = rodio::Sink::try_new(handle) {
                        sink.append(buf(ping()));
                        sink.detach();
                    }
                }
                Sound::RingIncoming | Sound::RingOutgoing => {
                    if let Some(r) = ring.take() {
                        r.stop();
                    }
                    let samples = if matches!(s, Sound::RingIncoming) { ring_incoming() } else { ring_outgoing() };
                    if let Ok(sink) = rodio::Sink::try_new(handle) {
                        sink.append(buf(samples).repeat_infinite());
                        ring = Some(sink);
                    }
                }
                Sound::Playback(call) => {
                    if let Some(old) = call_sink.take() {
                        old.stop();
                    }
                    if let Ok(sink) = rodio::Sink::try_new(handle) {
                        sink.append(CallSource::new(call));
                        call_sink = Some(sink);
                    }
                }
                Sound::StopRing => {}
            }
        }
    });
    tx
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peak(v: &[f32]) -> f32 {
        v.iter().fold(0.0f32, |a, b| a.max(b.abs()))
    }

    #[test]
    fn tones_are_audible_distinct_and_click_free() {
        let (a, b, p) = (ring_incoming(), ring_outgoing(), ping());
        assert!((a.len() as f32 / SR as f32 - 2.6).abs() < 0.01);
        assert!((b.len() as f32 / SR as f32 - 4.5).abs() < 0.01);
        for v in [&a, &b, &p] {
            assert!(peak(v) > 0.1 && peak(v) <= 1.0);
        }
        assert_ne!(a.len(), b.len(), "the two ringtones differ in rhythm");
        // the outgoing tone is a plain 425 Hz sine, the incoming one is a melody with a much brighter spectrum
        let zc = |v: &[f32]| v[..SR as usize].windows(2).filter(|w| w[0] <= 0.0 && w[1] > 0.0).count();
        assert!((zc(&b) as i32 - 425).abs() < 40, "{}", zc(&b));
        assert!(zc(&a) > zc(&b) + 100, "incoming {} vs outgoing {}", zc(&a), zc(&b));
        // loops without a click: both cycles start and end on silence
        for v in [&a, &b] {
            assert!(v[0].abs() < 0.01 && v[v.len() - 1].abs() < 0.01);
        }
    }
}
