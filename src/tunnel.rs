//! Built-in client for the `bore` TCP tunnel protocol (https://github.com/ekzhang/bore, MIT).
//! It makes the server reachable from the internet through any bore relay (e.g. the free public
//! bore.pub) without installing anything. The relay only forwards raw TCP bytes: everything on
//! top is already encrypted end-to-end between client and server (Noise), so the relay cannot read
//! or alter it, and the pinned fingerprint makes impersonation detectable.
//!
//! Fallback: a watchdog pings the bore relay; if it misses 2 pings in a row (or the tunnel session
//! drops and 2 pings confirm the relay is gone) the server switches to a Tor onion service
//! (see `onion.rs`), which is free, open source and end-to-end encrypted.
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{sleep, timeout},
};

const CONTROL_PORT: u16 = 7835;

#[derive(Clone)]
pub struct Opts {
    pub server: String,
    pub port: u16, // requested public port, 0 = any
    pub secret: Option<String>,
    pub local_port: u16,
}

fn es<E: ToString>(e: E) -> String {
    e.to_string()
}

async fn connect(server: &str) -> Result<TcpStream, String> {
    match timeout(Duration::from_secs(6), TcpStream::connect((server, CONTROL_PORT))).await {
        Ok(Ok(s)) => {
            let _ = s.set_nodelay(true);
            Ok(s)
        }
        Ok(Err(e)) => Err(format!("cannot reach tunnel server {server}:{CONTROL_PORT}: {e}")),
        Err(_) => Err(format!("tunnel server {server} did not answer in time")),
    }
}

// Messages are JSON objects terminated by a NUL byte. Read byte-wise so no bytes are ever
// swallowed in a buffer before the connection turns into a raw proxy.
async fn read_msg(s: &mut TcpStream) -> Result<Value, String> {
    let mut buf = Vec::new();
    loop {
        let b = s.read_u8().await.map_err(es)?;
        if b == 0 {
            break;
        }
        buf.push(b);
        if buf.len() > 256 {
            return Err("frame too large".into());
        }
    }
    serde_json::from_slice(&buf).map_err(es)
}

async fn write_msg(s: &mut TcpStream, json: &str) -> Result<(), String> {
    let mut v = json.as_bytes().to_vec();
    v.push(0);
    s.write_all(&v).await.map_err(es)
}

fn uuid_bytes(s: &str) -> Option<[u8; 16]> {
    let h: String = s.chars().filter(|c| *c != '-').collect();
    if h.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(h.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

fn answer(secret: &str, challenge: [u8; 16]) -> String {
    let key = Sha256::digest(secret.as_bytes());
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key).unwrap();
    mac.update(&challenge);
    mac.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

async fn auth(s: &mut TcpStream, secret: &Option<String>) -> Result<(), String> {
    let Some(sec) = secret else { return Ok(()) };
    let m = timeout(Duration::from_secs(4), read_msg(s)).await.map_err(|_| "no challenge from the tunnel server (does it use a secret?)".to_string())??;
    let c = m.get("Challenge").and_then(|x| x.as_str()).and_then(uuid_bytes).ok_or("bad challenge from the tunnel server")?;
    write_msg(s, &format!("{{\"Authenticate\":\"{}\"}}", answer(sec, c))).await
}

async fn accept(o: &Opts, id: &str) -> Result<(), String> {
    let mut remote = connect(&o.server).await?;
    auth(&mut remote, &o.secret).await?;
    write_msg(&mut remote, &format!("{{\"Accept\":\"{id}\"}}")).await?;
    let mut local = TcpStream::connect(("127.0.0.1", o.local_port)).await.map_err(es)?;
    let _ = tokio::io::copy_bidirectional(&mut remote, &mut local).await;
    Ok(())
}

async fn session(o: &Opts, ready: &(dyn Fn(String) + Send + Sync)) -> Result<(), String> {
    let mut ctl = connect(&o.server).await?;
    auth(&mut ctl, &o.secret).await?;
    write_msg(&mut ctl, &format!("{{\"Hello\":{}}}", o.port)).await?;
    let first = timeout(Duration::from_secs(5), read_msg(&mut ctl)).await.map_err(|_| "tunnel server did not answer".to_string())??;
    if let Some(e) = first.get("Error").and_then(|x| x.as_str()) {
        return Err(format!("tunnel server refused: {e}"));
    }
    let port = first.get("Hello").and_then(|x| x.as_u64()).ok_or("unexpected answer from the tunnel server")?;
    ready(format!("{}:{}", o.server, port));
    loop {
        let m = timeout(Duration::from_secs(10), read_msg(&mut ctl)).await.map_err(|_| "tunnel server went silent".to_string())??;
        if let Some(id) = m.get("Connection").and_then(|x| x.as_str()) {
            let (o2, id) = (o.clone(), id.to_string());
            tokio::spawn(async move {
                if let Err(e) = accept(&o2, &id).await {
                    eprintln!("tunnel: connection failed: {e}");
                }
            });
        } else if let Some(e) = m.get("Error").and_then(|x| x.as_str()) {
            return Err(e.to_string());
        } // "Heartbeat": nothing to do
    }
}

/// Which tunnel the address belongs to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Provider {
    Bore,
    Tor,
}

/// Seconds between pings while the bore tunnel is up.
const PING_INTERVAL: Duration = Duration::from_secs(5);
const PING_TIMEOUT: Duration = Duration::from_secs(4);
/// Consecutive unanswered pings before the relay is declared dead.
pub const MAX_MISSED_PINGS: u32 = 2;

/// One "ping": can we open a TCP connection to the relay's control port?
pub async fn ping(server: &str) -> bool {
    matches!(timeout(PING_TIMEOUT, TcpStream::connect((server, CONTROL_PORT))).await, Ok(Ok(_)))
}

/// Pings the relay periodically; returns once it has missed `MAX_MISSED_PINGS` in a row.
async fn watchdog(server: &str) {
    let mut missed = 0;
    loop {
        sleep(PING_INTERVAL).await;
        if ping(server).await {
            missed = 0;
        } else {
            missed += 1;
            eprintln!("tunnel: relay {server} did not answer ping {missed}/{MAX_MISSED_PINGS}");
            if missed >= MAX_MISSED_PINGS {
                return;
            }
        }
    }
}

/// After the tunnel session broke: is the relay really gone? (`MAX_MISSED_PINGS` pings, none answered)
async fn relay_is_dead(server: &str) -> bool {
    for i in 0..MAX_MISSED_PINGS {
        if ping(server).await {
            return false;
        }
        eprintln!("tunnel: relay {server} did not answer ping {}/{MAX_MISSED_PINGS}", i + 1);
        if i + 1 < MAX_MISSED_PINGS {
            sleep(Duration::from_secs(1)).await;
        }
    }
    true
}

type Ready = Arc<dyn Fn(Provider, String) + Send + Sync>;

/// Runs the Tor onion service; restarts it if tor dies. Only returns if tor cannot be started.
async fn tor_loop(dir: &PathBuf, local_port: u16, ready: &Ready) -> Result<(), String> {
    loop {
        let (mut child, addr) = crate::onion::start_service(dir, local_port).await?;
        ready(Provider::Tor, addr);
        let _ = child.wait().await;
        eprintln!("tunnel: tor stopped, restarting it");
        sleep(Duration::from_secs(3)).await;
    }
}

/// Keeps the server reachable forever: bore first; if the relay stops answering 2 pings, falls
/// back to a Tor onion service (when `fallback_dir` is given). `force_tor` skips bore entirely.
pub async fn run(
    o: Opts,
    fallback_dir: Option<PathBuf>,
    force_tor: bool,
    ready: impl Fn(Provider, String) + Send + Sync + 'static,
) {
    let ready: Ready = Arc::new(ready);
    if force_tor {
        let Some(dir) = fallback_dir else { return };
        loop {
            if let Err(e) = tor_loop(&dir, o.local_port, &ready).await {
                eprintln!("tunnel: Tor: {e} (retrying in 30s)");
            }
            sleep(Duration::from_secs(30)).await;
        }
    }
    let mut wait = 1u64;
    loop {
        let rd = ready.clone();
        let cb = move |a: String| rd(Provider::Bore, a);
        let outcome = tokio::select! {
            r = session(&o, &cb) => Some(r),
            _ = watchdog(&o.server) => None,
        };
        let dead = match outcome {
            None => {
                eprintln!("tunnel: bore relay {} stopped answering", o.server);
                true
            }
            Some(Ok(())) => {
                wait = 1;
                false
            }
            Some(Err(e)) => {
                eprintln!("tunnel: {e} (retrying in {wait}s)");
                relay_is_dead(&o.server).await
            }
        };
        if dead {
            if let Some(dir) = &fallback_dir {
                eprintln!("tunnel: bore is down, switching to a Tor onion service ...");
                match tor_loop(dir, o.local_port, &ready).await {
                    Ok(()) => {}
                    Err(e) => eprintln!("tunnel: Tor fallback failed: {e} (will keep trying bore)"),
                }
                sleep(Duration::from_secs(30)).await;
                wait = 1;
                continue;
            }
        }
        sleep(Duration::from_secs(wait)).await;
        wait = (wait * 2).min(30);
    }
}
