use crate::proto::*;
use crate::secure::{self, Secure};
use crate::netinfo;
use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        ConnectInfo, State,
    },
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use futures_util::{
    stream::{SplitSink, SplitStream},
    SinkExt, StreamExt,
};
use rand::{distributions::Alphanumeric, Rng};
use rusqlite::{params, Connection};
use std::{
    collections::HashMap,
    io::Write,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::{broadcast, mpsc};

pub struct TunnelCfg {
    pub server: String,
    pub port: u16,
    pub secret: Option<String>,
    /// Switch to a Tor onion service when the bore relay stops answering pings.
    pub fallback: bool,
    /// Skip bore and publish on Tor right away.
    pub tor_only: bool,
}

pub struct Opts {
    pub port: u16,
    pub reg_code: Option<String>,
    pub upnp: bool,
    pub tunnel: Option<TunnelCfg>,
    pub open_registration: bool,
}

type Db = Arc<Mutex<Connection>>;

#[derive(Clone)]
struct AppState {
    db: Db,
    tx: broadcast::Sender<Event>,
    key: Arc<Vec<u8>>,
    reg_code: Option<Arc<String>>,
    limiter: Arc<Limiter>,
    voice: Arc<Mutex<Voice>>,
    next_conn: Arc<AtomicU64>,
}

#[derive(Clone)]
enum Event {
    Message(Msg),
    MessageEdited(Msg),
    MessageDeleted(i64, i64),
    GuildChanged(i64),
    Refresh(Vec<i64>),
    UserChanged(i64),
    /// (channel, user who is typing)
    Typing(i64, i64),
}

// ---------- abuse protection (the server may be exposed to the internet) ----------

const FAIL_WINDOW: Duration = Duration::from_secs(600);
const MAX_FAILS: u32 = 12;
const MAX_CONNS_PER_IP: u32 = 32;
const MAX_USER_FAILS: u32 = 10;

/// Connections that arrive through a tunnel all look like 127.0.0.1, so that "address" gets much
/// higher limits; the per-account failure limit below is what protects passwords in that case.
fn caps(ip: IpAddr) -> (u32, u32) {
    if ip.is_loopback() { (MAX_FAILS * 50, 512) } else { (MAX_FAILS, MAX_CONNS_PER_IP) }
}

#[derive(Default)]
struct Limiter {
    inner: Mutex<LimInner>,
}

#[derive(Default)]
struct LimInner {
    fails: HashMap<IpAddr, (u32, Instant)>,
    conns: HashMap<IpAddr, u32>,
    users: HashMap<String, (u32, Instant)>,
}

impl Limiter {
    fn blocked(&self, ip: IpAddr) -> bool {
        let mut g = self.inner.lock().unwrap();
        if matches!(g.fails.get(&ip), Some((_, t)) if t.elapsed() >= FAIL_WINDOW) {
            g.fails.remove(&ip);
        }
        g.fails.get(&ip).map(|(n, _)| *n >= caps(ip).0).unwrap_or(false)
    }
    fn user_blocked(&self, name: &str) -> bool {
        let mut g = self.inner.lock().unwrap();
        let k = name.to_lowercase();
        if matches!(g.users.get(&k), Some((_, t)) if t.elapsed() >= FAIL_WINDOW) {
            g.users.remove(&k);
        }
        g.users.get(&k).map(|(n, _)| *n >= MAX_USER_FAILS).unwrap_or(false)
    }
    fn user_fail(&self, name: &str) {
        let mut g = self.inner.lock().unwrap();
        let e = g.users.entry(name.to_lowercase()).or_insert((0, Instant::now()));
        if e.1.elapsed() >= FAIL_WINDOW {
            *e = (0, Instant::now());
        }
        e.0 += 1;
    }
    fn fail(&self, ip: IpAddr) {
        let mut g = self.inner.lock().unwrap();
        let e = g.fails.entry(ip).or_insert((0, Instant::now()));
        if e.1.elapsed() >= FAIL_WINDOW {
            *e = (0, Instant::now());
        }
        e.0 += 1;
    }
    fn enter(&self, ip: IpAddr) -> bool {
        let mut g = self.inner.lock().unwrap();
        let c = g.conns.entry(ip).or_insert(0);
        if *c >= caps(ip).1 {
            return false;
        }
        *c += 1;
        true
    }
    fn leave(&self, ip: IpAddr) {
        let mut g = self.inner.lock().unwrap();
        if let Some(c) = g.conns.get_mut(&ip) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                g.conns.remove(&ip);
            }
        }
    }
}

const SCHEMA: &str = "
PRAGMA journal_mode=WAL;
PRAGMA secure_delete=ON;
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL COLLATE NOCASE, hash TEXT NOT NULL,
  display TEXT NOT NULL, avatar BLOB, avatar_rev INTEGER NOT NULL DEFAULT 0, pubkey BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS guilds(id INTEGER PRIMARY KEY, name TEXT NOT NULL, owner INTEGER NOT NULL, invite TEXT UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS members(guild_id INTEGER NOT NULL, user_id INTEGER NOT NULL, PRIMARY KEY(guild_id, user_id));
CREATE TABLE IF NOT EXISTS channels(id INTEGER PRIMARY KEY, guild_id INTEGER NOT NULL, name TEXT NOT NULL, voice INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS guild_keys(guild_id INTEGER NOT NULL, user_id INTEGER NOT NULL, from_id INTEGER NOT NULL, blob BLOB NOT NULL, PRIMARY KEY(guild_id, user_id));
CREATE TABLE IF NOT EXISTS dm_members(channel_id INTEGER NOT NULL, user_id INTEGER NOT NULL, PRIMARY KEY(channel_id, user_id));
CREATE TABLE IF NOT EXISTS friends(requester INTEGER NOT NULL, target INTEGER NOT NULL, accepted INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(requester, target));
CREATE TABLE IF NOT EXISTS attachments(id INTEGER PRIMARY KEY, channel_id INTEGER NOT NULL, data BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY, channel_id INTEGER NOT NULL, author_id INTEGER NOT NULL,
  content TEXT NOT NULL, ts INTEGER NOT NULL, image_id INTEGER, edited INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_msg ON messages(channel_id, id);
";

/// Server identity key (private||public). Created on first run, readable only by the owner.
fn load_key(dir: &Path) -> (Vec<u8>, Vec<u8>) {
    let p = dir.join("server.key");
    if let Ok(b) = std::fs::read(&p) {
        if b.len() == 64 {
            return (b[..32].to_vec(), b[32..].to_vec());
        }
    }
    let kp = secure::builder().generate_keypair().expect("keygen");
    let mut all = kp.private.clone();
    all.extend_from_slice(&kp.public);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(&p).expect("write server.key");
    f.write_all(&all).expect("write server.key");
    (kp.private, kp.public)
}

pub async fn run(opts: Opts, dir: PathBuf) {
    let mut opts = opts;
    let port = opts.port;
    // A tunnelled server is public by definition: never leave account creation open by accident.
    let mut auto_code = false;
    if opts.tunnel.is_some() && opts.reg_code.is_none() && !opts.open_registration {
        opts.reg_code = Some(rand::thread_rng().sample_iter(Alphanumeric).take(8).map(char::from).collect());
        auto_code = true;
    }
    let path = dir.join("rcord-server.db");
    let conn = Connection::open(&path).expect("cannot open database");
    conn.execute_batch(SCHEMA).expect("schema");
    // databases created before voice channels existed: add the column (fails harmlessly if it is already there)
    let _ = conn.execute("ALTER TABLE channels ADD COLUMN voice INTEGER NOT NULL DEFAULT 0", []);
    let (private, public) = load_key(&dir);
    let fp = secure::fingerprint(&public);
    let (tx, _) = broadcast::channel(512);
    let st = AppState {
        db: Arc::new(Mutex::new(conn)),
        tx,
        key: Arc::new(private),
        reg_code: opts.reg_code.clone().map(Arc::new),
        limiter: Arc::new(Limiter::default()),
        voice: Arc::new(Mutex::new(Voice::default())),
        next_conn: Arc::new(AtomicU64::new(1)),
    };
    let app = Router::new().route("/ws", get(ws_handler)).with_state(st);
    // Tor mode (not bore, not --no-tunnel): only the local tor talks to us, so listen on loopback only.
    // Listening on every interface would let anybody on the LAN/IPv6 reach the server directly, outside Tor.
    let tor_only_mode = opts.tunnel.as_ref().map(|t| t.tor_only).unwrap_or(false);
    let l = if tor_only_mode {
        tokio::net::TcpListener::bind(("127.0.0.1", port)).await.expect("cannot bind port")
    } else {
        match tokio::net::TcpListener::bind(("::", port)).await {
            Ok(l) => l, // dual-stack: IPv6 and IPv4
            Err(_) => tokio::net::TcpListener::bind(("0.0.0.0", port)).await.expect("cannot bind port"),
        }
    };
    println!("rcord server on TCP port {port}, all traffic encrypted (Noise XX + ML-KEM-1024, quantum-resistant)");
    println!("data: {}", dir.display());
    println!("server fingerprint: {fp}");
    println!(
        "registration: {}",
        if let Some(c) = &opts.reg_code {
            if auto_code { format!("needs the registration code {c}  (generated because the server is public; choose your own with --reg-code)") } else { "needs the registration code you set".to_string() }
        } else { "OPEN to anyone who can reach the server (use --reg-code CODE if exposed to the internet)".to_string() }
    );
    println!("\nGive people one of these addresses. The part after # pins the server key, so nobody can");
    println!("impersonate your server even on the very first connection:");
    let lan = netinfo::local_ipv4();
    if !tor_only_mode {
        if let Some(ip) = lan {
            println!("  same network : {ip}:{port}#{fp}");
        }
        if let Some(v6) = netinfo::global_ipv6() {
            println!("  IPv6         : [{v6}]:{port}#{fp}   (your router's IPv6 firewall must allow inbound TCP {port})");
        }
    }
    if let Some(t) = opts.tunnel.take() {
        let fp2 = fp.clone();
        let server = t.server.clone();
        if t.tor_only {
            println!("  tunnel       : starting the Tor onion service (this can take up to a minute) ...");
        } else {
            println!("  tunnel       : connecting to the relay {server} ...");
            if t.fallback {
                println!("                 (if the relay stops answering 2 pings, the server switches to Tor automatically)");
            }
        }
        let dir2 = dir.clone();
        let tor_only = t.tor_only;
        tokio::spawn(crate::tunnel::run(
            crate::tunnel::Opts { server: t.server, port: t.port, secret: t.secret, local_port: port },
            if t.fallback || t.tor_only { Some(dir2) } else { None },
            t.tor_only,
            move |prov, addr| match prov {
                crate::tunnel::Provider::Bore => {
                    println!("  internet     : {addr}#{fp2}");
                    println!("                 reachable from anywhere through the free open-source relay {server}.");
                    println!("                 The relay only sees encrypted bytes; the #fingerprint makes tampering detectable.");
                }
                crate::tunnel::Provider::Tor => {
                    let full = format!("{addr}#{fp2}");
                    println!("  internet (Tor): {full}");
                    if tor_only {
                        println!("                 Free open-source Tor onion service: end-to-end encrypted, hides everyone's IP.");
                    } else {
                        println!("                 NEW ADDRESS: bore is down, so this Tor address is the one that works now.");
                    }
                    if full == crate::client::DEFAULT_SERVER {
                        println!("                 This is the address built into the rcord client: friends only type username + password.");
                    } else {
                        println!("                 This differs from the address built into the client; friends must paste it under");
                        println!("                 \"Advanced\" on the login screen (or you rebuild with DEFAULT_SERVER set to it).");
                    }
                    println!("                 It stays the same on every run: keep rcord-data/tor-server/hs/ and rcord-data/server.key.");
                    println!("                 The first client connection takes ~30 s while its Tor starts.");
                }
            },
        ));
    } else if opts.upnp {
        if let Some(ip) = lan {
            let fp2 = fp.clone();
            std::thread::spawn(move || upnp_loop(port, ip, fp2));
        } else {
            println!("  (no LAN address found, skipping automatic port forwarding)");
        }
    } else {
        println!("  (automatic port forwarding disabled; forward TCP {port} on your router yourself, or use --tunnel)");
    }
    println!();
    axum::serve(l, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
}

/// Opens the port on the router with UPnP and keeps the lease alive.
fn upnp_loop(port: u16, local: std::net::Ipv4Addr, fp: String) {
    let mut last: Option<String> = None;
    loop {
        let msg = match netinfo::upnp_map(port, local) {
            netinfo::Upnp::Mapped(ip) if !netinfo::is_unroutable(ip) => {
                format!("  internet     : {ip}:{port}#{fp}   (router forwarded the port automatically)")
            }
            netinfo::Upnp::Mapped(ip) => format!(
                "  internet     : NOT reachable. Your router's WAN address is {ip}, which is private or carrier-grade NAT (CGNAT).\n                 Your ISP shares one public IP between customers; port forwarding cannot work. Use the IPv6 address\n                 above if you have one, or ask your ISP for a public IPv4."
            ),
            netinfo::Upnp::NoRouter(e) => format!(
                "  internet     : automatic port forwarding failed: {e}.\n                 Enable UPnP in your router, or forward TCP {port} to {local} manually (and allow it in your firewall).\n                 Easier: restart with --tunnel to use a free open-source relay instead (works behind any router/CGNAT)."
            ),
        };
        if last.as_deref() != Some(msg.as_str()) {
            println!("{msg}");
            last = Some(msg);
        }
        std::thread::sleep(Duration::from_secs(1800));
    }
}

async fn ws_handler(ws: WebSocketUpgrade, State(st): State<AppState>, ConnectInfo(addr): ConnectInfo<SocketAddr>) -> Response {
    let ip = addr.ip().to_canonical();
    if st.limiter.blocked(ip) || !st.limiter.enter(ip) {
        return (StatusCode::TOO_MANY_REQUESTS, "slow down").into_response();
    }
    ws.max_message_size(70 * 1024)
        .max_frame_size(70 * 1024)
        .on_upgrade(move |s| async move {
            conn(s, st.clone(), ip).await;
            st.limiter.leave(ip);
        })
        .into_response()
}

async fn next_bin(stream: &mut SplitStream<WebSocket>) -> Option<Vec<u8>> {
    match stream.next().await {
        Some(Ok(Message::Binary(b))) => Some(b),
        _ => None,
    }
}

async fn handshake(sink: &mut SplitSink<WebSocket, Message>, stream: &mut SplitStream<WebSocket>, key: &[u8]) -> Option<Secure> {
    // post-quantum step first (see pq.rs): no valid ML-KEM exchange -> no session, no downgrade
    let pq1 = next_bin(stream).await?;
    let (pq_reply, psk) = crate::pq::server_respond(&pq1)?;
    sink.send(Message::Binary(pq_reply)).await.ok()?;
    let mut hs = secure::builder_psk(&psk).local_private_key(key).build_responder().ok()?;
    let mut buf = vec![0u8; 65535];
    let m1 = next_bin(stream).await?;
    hs.read_message(&m1, &mut buf).ok()?;
    let n = hs.write_message(&[], &mut buf).ok()?;
    sink.send(Message::Binary(buf[..n].to_vec())).await.ok()?;
    let m3 = next_bin(stream).await?;
    hs.read_message(&m3, &mut buf).ok()?;
    Some(Secure::new(hs.into_transport_mode().ok()?))
}

/// Queues a message; the pacer (see `secure::Pacer`) decides when its records actually leave.
fn enqueue(sec: &mut Secure, m: &ServerMsg) -> Result<(), ()> {
    sec.enqueue(&encode(m));
    Ok(())
}

async fn conn(sock: WebSocket, st: AppState, ip: IpAddr) {
    let (mut sink, mut stream) = sock.split();
    let hs = tokio::time::timeout(Duration::from_secs(10), handshake(&mut sink, &mut stream, &st.key)).await;
    let Ok(Some(mut sec)) = hs else {
        st.limiter.fail(ip);
        return;
    };
    let mut rx = st.tx.subscribe();
    let mut user: Option<i64> = None;
    // records leave on a schedule (real or dummy) so relays on the path learn as little as possible
    let mut pacer = secure::Pacer::new();
    let mut tick = Box::pin(tokio::time::sleep(Duration::from_millis(250)));
    // voice: this connection's id, its private queues (signalling is lossless, audio drops when the link is slow)
    let conn_id = st.next_conn.fetch_add(1, Ordering::Relaxed);
    let _guard = ConnGuard { st: st.clone(), id: conn_id };
    let (ctl_tx, mut ctl_rx) = mpsc::unbounded_channel::<ServerMsg>();
    let (aud_tx, mut aud_rx) = mpsc::channel::<ServerMsg>(48);
    let mut rate = (Instant::now(), 0u32);
    let mut last_typing: Option<Instant> = None;
    loop {
        tokio::select! {
            incoming = stream.next() => {
                let Some(Ok(m)) = incoming else { break };
                let frame = match m { Message::Binary(b) => b, Message::Close(_) => break, _ => continue };
                let plain = match sec.open(&frame) { Ok(Some(p)) => p, Ok(None) => continue, Err(_) => break };
                let Some(cm) = decode::<ClientMsg>(&plain) else { continue };
                // "typing..." hint: cosmetic, so it is rate limited per connection and dropped silently when not allowed
                if let ClientMsg::Typing { channel_id } = cm {
                    let Some(uid) = user else { continue };
                    if last_typing.map(|t| t.elapsed() < Duration::from_millis(1500)).unwrap_or(false) { continue; }
                    last_typing = Some(Instant::now());
                    let ok = {
                        let db = st.db.lock().unwrap();
                        can_access(&db, channel_id, uid) && !chan_is_voice(&db, channel_id)
                    };
                    if ok {
                        let _ = st.tx.send(Event::Typing(channel_id, uid));
                    }
                    continue;
                }
                if msg_is_voice(&cm) {
                    let Some(uid) = user else { continue };
                    if matches!(cm, ClientMsg::VoiceData { .. }) {
                        if rate.0.elapsed() >= Duration::from_secs(1) {
                            rate = (Instant::now(), 0);
                        }
                        rate.1 += 1;
                        if rate.1 > 80 { continue; } // a normal speaker sends 25 frames/s
                    }
                    for r in voice_handle(&st, conn_id, uid, cm) {
                        if enqueue(&mut sec, &r).is_err() { return; }
                    }
                    continue;
                }
                let before = user;
                let joined_guild = matches!(cm, ClientMsg::JoinGuild { .. });
                let was_anon = user.is_none();
                if matches!(cm, ClientMsg::Register { .. }) {
                    st.limiter.fail(ip); // account creation is rate limited too
                }
                let replies = handle(&st, &mut user, cm);
                if was_anon && user.is_none() && replies.iter().any(|r| matches!(r, ServerMsg::Error { .. })) {
                    st.limiter.fail(ip);
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    if st.limiter.blocked(ip) { return; }
                }
                let mut extra: Vec<ServerMsg> = vec![];
                if user != before {
                    if let Some(uid) = user {
                        voice_register(&st, conn_id, uid, ctl_tx.clone(), aud_tx.clone());
                        extra = voice_snapshot(&st, uid);
                    }
                } else if joined_guild {
                    if let Some(uid) = user { extra = voice_snapshot(&st, uid); }
                }
                for r in replies.into_iter().chain(extra) {
                    if enqueue(&mut sec, &r).is_err() { return; }
                }
            }
            _ = &mut tick => {
                let in_call = user.is_some() && st.voice.lock().unwrap().rooms.values().any(|r| r.iter().any(|m| m.conn == conn_id));
                let Ok((frames, wait)) = pacer.pump(&mut sec, in_call) else { return };
                for f in frames {
                    if sink.send(Message::Binary(f)).await.is_err() { return; }
                }
                tick.as_mut().reset(tokio::time::Instant::now() + wait);
            }
            m = ctl_rx.recv() => {
                let Some(m) = m else { continue };
                if enqueue(&mut sec, &m).is_err() { return; }
            }
            // a slow link loses audio instead of building up delay: only take more audio while the queue is short
            m = aud_rx.recv(), if sec.queued() < 48 => {
                let Some(m) = m else { continue };
                if enqueue(&mut sec, &m).is_err() { return; }
            }
            ev = rx.recv() => {
                match ev {
                    Ok(ev) => {
                        let Some(uid) = user else { continue };
                        let out: Vec<ServerMsg> = {
                            let db = st.db.lock().unwrap();
                            match ev {
                                Event::Message(msg) => if can_access(&db, msg.channel_id, uid) { vec![ServerMsg::New { msg }] } else { vec![] },
                                Event::MessageEdited(msg) => if can_access(&db, msg.channel_id, uid) { vec![ServerMsg::Edited { msg }] } else { vec![] },
                                Event::MessageDeleted(channel_id, id) => if can_access(&db, channel_id, uid) { vec![ServerMsg::Deleted { channel_id, id }] } else { vec![] },
                                Event::GuildChanged(g) => if member(&db, g, uid) { vec![guilds_msg(&db, uid)] } else { vec![] },
                                Event::Refresh(ids) => if ids.contains(&uid) { full_state(&db, uid) } else { vec![] },
                                Event::UserChanged(id) => user_info(&db, id).map(|info| vec![ServerMsg::User { info }]).unwrap_or_default(),
                                Event::Typing(channel_id, from) => if from != uid && can_access(&db, channel_id, uid) { vec![ServerMsg::Typing { channel_id, user: from }] } else { vec![] },
                            }
                        };
                        for r in out {
                            if enqueue(&mut sec, &r).is_err() { return; }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(_) => break,
                }
            }
        }
    }
}

fn err(s: &str) -> ServerMsg {
    ServerMsg::Error { msg: s.to_string() }
}

fn hash_pw(p: &str) -> String {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default().hash_password(p.as_bytes(), &salt).unwrap().to_string()
}

fn verify_pw(p: &str, h: &str) -> bool {
    PasswordHash::new(h)
        .map(|ph| Argon2::default().verify_password(p.as_bytes(), &ph).is_ok())
        .unwrap_or(false)
}

fn looks_like_image(b: &[u8]) -> bool {
    b.starts_with(&[0x89, b'P', b'N', b'G']) || b.starts_with(&[0xFF, 0xD8]) || b.starts_with(b"GIF8") || (b.len() > 12 && &b[..4] == b"RIFF" && &b[8..12] == b"WEBP")
}

fn user_info(db: &Connection, id: i64) -> Option<UserInfo> {
    db.query_row("SELECT id, name, display, avatar_rev, pubkey FROM users WHERE id=?1", [id], |r| {
        Ok(UserInfo { id: r.get(0)?, name: r.get(1)?, display: r.get(2)?, avatar_rev: r.get(3)?, pubkey: r.get(4)? })
    })
    .ok()
}

fn load_msg(db: &Connection, id: i64) -> Option<Msg> {
    db.query_row("SELECT id, channel_id, author_id, content, ts, image_id, edited FROM messages WHERE id=?1", [id], |r| {
        Ok(Msg { id: r.get(0)?, channel_id: r.get(1)?, author_id: r.get(2)?, content: r.get(3)?, ts: r.get(4)?, image_id: r.get(5)?, edited: r.get::<_, i64>(6)? != 0 })
    })
    .ok()
}

fn member(db: &Connection, g: i64, u: i64) -> bool {
    db.query_row("SELECT 1 FROM members WHERE guild_id=?1 AND user_id=?2", params![g, u], |_| Ok(())).is_ok()
}

fn guild_of(db: &Connection, ch: i64) -> Option<i64> {
    db.query_row("SELECT guild_id FROM channels WHERE id=?1", [ch], |r| r.get(0)).ok()
}

fn chan_is_voice(db: &Connection, ch: i64) -> bool {
    db.query_row("SELECT voice FROM channels WHERE id=?1", [ch], |r| r.get::<_, i64>(0)).map(|v| v != 0).unwrap_or(false)
}

fn can_access(db: &Connection, ch: i64, uid: i64) -> bool {
    match guild_of(db, ch) {
        Some(0) => db.query_row("SELECT 1 FROM dm_members WHERE channel_id=?1 AND user_id=?2", params![ch, uid], |_| Ok(())).is_ok(),
        Some(g) => member(db, g, uid),
        None => false,
    }
}

fn are_friends(db: &Connection, a: i64, b: i64) -> bool {
    db.query_row(
        "SELECT 1 FROM friends WHERE accepted=1 AND ((requester=?1 AND target=?2) OR (requester=?2 AND target=?1))",
        params![a, b],
        |_| Ok(()),
    )
    .is_ok()
}

fn guilds_msg(db: &Connection, uid: i64) -> ServerMsg {
    let mut out = vec![];
    let mut q = db
        .prepare("SELECT g.id, g.name, g.invite, g.owner FROM guilds g JOIN members m ON m.guild_id=g.id WHERE m.user_id=?1 ORDER BY g.id")
        .unwrap();
    let rows: Vec<(i64, String, String, i64)> = q.query_map([uid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).unwrap().flatten().collect();
    for (id, name, invite, owner) in rows {
        let mut cq = db.prepare("SELECT id, name, voice FROM channels WHERE guild_id=?1 ORDER BY id").unwrap();
        let channels = cq.query_map([id], |r| Ok(ChannelInfo { id: r.get(0)?, name: r.get(1)?, voice: r.get::<_, i64>(2)? != 0 })).unwrap().flatten().collect();
        out.push(GuildInfo { id, name, invite, owner, channels });
    }
    ServerMsg::Guilds { guilds: out }
}

fn friends_msg(db: &Connection, uid: i64) -> ServerMsg {
    let mut q = db.prepare("SELECT requester, target, accepted FROM friends WHERE requester=?1 OR target=?1").unwrap();
    let rows: Vec<(i64, i64, bool)> = q.query_map([uid], |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? != 0))).unwrap().flatten().collect();
    let (mut friends, mut incoming, mut outgoing) = (vec![], vec![], vec![]);
    for (req, tgt, acc) in rows {
        let other = if req == uid { tgt } else { req };
        let Some(info) = user_info(db, other) else { continue };
        if acc {
            friends.push(info)
        } else if req == uid {
            outgoing.push(info)
        } else {
            incoming.push(info)
        }
    }
    ServerMsg::Friends { friends, incoming, outgoing }
}

fn dms_msg(db: &Connection, uid: i64) -> ServerMsg {
    let mut q = db
        .prepare("SELECT a.channel_id, b.user_id FROM dm_members a JOIN dm_members b ON a.channel_id=b.channel_id AND b.user_id!=a.user_id WHERE a.user_id=?1 ORDER BY a.channel_id")
        .unwrap();
    let rows: Vec<(i64, i64)> = q.query_map([uid], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().flatten().collect();
    let dms = rows.into_iter().filter_map(|(c, u)| user_info(db, u).map(|user| DmInfo { channel_id: c, user })).collect();
    ServerMsg::Dms { dms }
}

fn full_state(db: &Connection, uid: i64) -> Vec<ServerMsg> {
    vec![guilds_msg(db, uid), friends_msg(db, uid), dms_msg(db, uid)]
}

fn auth(st: &AppState, user: &mut Option<i64>, cm: ClientMsg) -> Vec<ServerMsg> {
    match cm {
        ClientMsg::Register { username, auth, pubkey, code } => {
            let u = username.trim().to_string();
            if u.chars().count() < 2 || u.chars().count() > 32 || u.chars().any(|c| c.is_whitespace() || c == '@') {
                return vec![err("username: 2-32 chars, no spaces or @")];
            }
            if auth.len() != 32 || pubkey.len() != crate::e2e::PUB_LEN {
                return vec![err("bad credentials format (outdated client?)")];
            }
            if let Some(rc) = &st.reg_code {
                if code.trim() != rc.as_str() {
                    return vec![err("this server needs a valid registration code")];
                }
            }
            let h = hash_pw(&secure::hex(&auth));
            let db = st.db.lock().unwrap();
            let res = db
                .execute("INSERT INTO users(name, hash, display, pubkey) VALUES(?1, ?2, ?1, ?3)", params![u, h, pubkey])
                .map(|_| db.last_insert_rowid());
            match res {
                Ok(id) => {
                    *user = Some(id);
                    let mut out = vec![ServerMsg::Authed { me: user_info(&db, id).unwrap() }];
                    out.extend(full_state(&db, id));
                    out
                }
                Err(_) => vec![err("that username is taken")],
            }
        }
        ClientMsg::Login { username, auth, pubkey } => {
            if st.limiter.user_blocked(&username) {
                return vec![err("too many failed attempts for this account, try again in a few minutes")];
            }
            let row: Option<(i64, String)> = {
                let db = st.db.lock().unwrap();
                db.query_row("SELECT id, hash FROM users WHERE name=?1", [username.trim()], |r| Ok((r.get(0)?, r.get(1)?))).ok()
            };
            match row {
                Some((id, hash)) if auth.len() == 32 && verify_pw(&secure::hex(&auth), &hash) => {
                    *user = Some(id);
                    let db = st.db.lock().unwrap();
                    // account from before the post-quantum upgrade: it only has its 32-byte X25519 key. The
                    // password-derived identity is the same, so add the ML-KEM part (X25519 half must match).
                    if pubkey.len() == crate::e2e::PUB_LEN {
                        let _ = db.execute(
                            "UPDATE users SET pubkey=?2 WHERE id=?1 AND length(pubkey)=32 AND pubkey=?3",
                            params![id, pubkey, &pubkey[..32]],
                        );
                    }
                    let mut out = vec![ServerMsg::Authed { me: user_info(&db, id).unwrap() }];
                    out.extend(full_state(&db, id));
                    out
                }
                _ => {
                    st.limiter.user_fail(&username);
                    vec![err("wrong username or password")]
                }
            }
        }
        _ => vec![],
    }
}

fn handle(st: &AppState, user: &mut Option<i64>, cm: ClientMsg) -> Vec<ServerMsg> {
    if matches!(cm, ClientMsg::Register { .. } | ClientMsg::Login { .. }) {
        return auth(st, user, cm);
    }
    let Some(uid) = *user else { return vec![err("not logged in")] };
    let db = st.db.lock().unwrap();
    match cm {
        ClientMsg::CreateGuild { name } => {
            let name: String = name.trim().chars().take(50).collect();
            if name.is_empty() {
                return vec![err("server name is empty")];
            }
            let invite: String = rand::thread_rng().sample_iter(Alphanumeric).take(8).map(char::from).collect();
            db.execute("INSERT INTO guilds(name, owner, invite) VALUES(?1, ?2, ?3)", params![name, uid, invite]).unwrap();
            let gid = db.last_insert_rowid();
            db.execute("INSERT INTO members(guild_id, user_id) VALUES(?1, ?2)", params![gid, uid]).unwrap();
            db.execute("INSERT INTO channels(guild_id, name) VALUES(?1, 'general')", [gid]).unwrap();
            vec![guilds_msg(&db, uid)]
        }
        ClientMsg::JoinGuild { invite } => {
            let gid: Option<i64> = db.query_row("SELECT id FROM guilds WHERE invite=?1", [invite.trim()], |r| r.get(0)).ok();
            match gid {
                Some(g) => {
                    let added = db.execute("INSERT OR IGNORE INTO members(guild_id, user_id) VALUES(?1, ?2)", params![g, uid]).unwrap();
                    if added > 0 {
                        // key holders learn that somebody needs the group key
                        let _ = st.tx.send(Event::GuildChanged(g));
                    }
                    vec![guilds_msg(&db, uid)]
                }
                None => vec![err("invalid invite code")],
            }
        }
        ClientMsg::CreateChannel { guild_id, name, voice } => {
            let clean: String = name.trim().to_lowercase().chars().map(|c| if c.is_alphanumeric() { c } else { '-' }).take(32).collect();
            if clean.is_empty() {
                return vec![err("channel name is empty")];
            }
            let owner: Option<i64> = db.query_row("SELECT owner FROM guilds WHERE id=?1", [guild_id], |r| r.get(0)).ok();
            if owner != Some(uid) {
                return vec![err("only the server owner can create channels")];
            }
            db.execute("INSERT INTO channels(guild_id, name, voice) VALUES(?1, ?2, ?3)", params![guild_id, clean, voice as i64]).unwrap();
            let _ = st.tx.send(Event::GuildChanged(guild_id));
            vec![]
        }
        ClientMsg::History { channel_id } => {
            if !can_access(&db, channel_id, uid) {
                return vec![err("no access to that channel")];
            }
            if chan_is_voice(&db, channel_id) {
                return vec![err("voice channels have no text chat")];
            }
            let mut q = db
                .prepare("SELECT id, channel_id, author_id, content, ts, image_id, edited FROM (SELECT * FROM messages WHERE channel_id=?1 ORDER BY id DESC LIMIT 100) ORDER BY id")
                .unwrap();
            let messages = q
                .query_map([channel_id], |r| {
                    Ok(Msg { id: r.get(0)?, channel_id: r.get(1)?, author_id: r.get(2)?, content: r.get(3)?, ts: r.get(4)?, image_id: r.get(5)?, edited: r.get::<_, i64>(6)? != 0 })
                })
                .unwrap()
                .flatten()
                .collect();
            vec![ServerMsg::History { channel_id, messages }]
        }
        ClientMsg::Send { channel_id, content, image } => {
            let content = content.trim().to_string();
            if content.len() > MAX_CONTENT || (content.is_empty() && image.is_none()) {
                return vec![err("message too long or empty")];
            }
            let Some(guild) = guild_of(&db, channel_id) else { return vec![err("no such channel")] };
            if !can_access(&db, channel_id, uid) {
                return vec![err("no access to that channel")];
            }
            if chan_is_voice(&db, channel_id) {
                return vec![err("voice channels have no text chat")];
            }
            let _ = guild;
            // Every message is end-to-end encrypted (DMs with the pairwise key, servers with the group key):
            // the server only accepts ciphertext.
            if !content.is_empty() && !content.starts_with(crate::e2e::PREFIX) {
                return vec![err("messages must be end-to-end encrypted (outdated client?)")];
            }
            if let Some(i) = &image {
                if i.len() > 6_000_000 || i.is_empty() {
                    return vec![err("image max 6 MB")];
                }
            }
            let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
            let image_id = image.map(|data| {
                db.execute("INSERT INTO attachments(channel_id, data) VALUES(?1, ?2)", params![channel_id, data]).unwrap();
                db.last_insert_rowid()
            });
            db.execute(
                "INSERT INTO messages(channel_id, author_id, content, ts, image_id) VALUES(?1, ?2, ?3, ?4, ?5)",
                params![channel_id, uid, content, ts, image_id],
            )
            .unwrap();
            let id = db.last_insert_rowid();
            let _ = st.tx.send(Event::Message(Msg { id, channel_id, author_id: uid, content, ts, image_id, edited: false }));
            vec![]
        }
        ClientMsg::EditMessage { id, content } => {
            let content = content.trim().to_string();
            let Some(old) = load_msg(&db, id) else { return vec![err("no such message")] };
            if old.author_id != uid {
                return vec![err("you can only edit your own messages")];
            }
            if !can_access(&db, old.channel_id, uid) {
                return vec![err("no access to that channel")];
            }
            if content.len() > MAX_CONTENT || (content.is_empty() && old.image_id.is_none()) {
                return vec![err("message too long or empty")];
            }
            if !content.is_empty() && !content.starts_with(crate::e2e::PREFIX) {
                return vec![err("messages must be end-to-end encrypted (outdated client?)")];
            }
            db.execute("UPDATE messages SET content=?1, edited=1 WHERE id=?2", params![content, id]).unwrap();
            if let Some(m) = load_msg(&db, id) {
                let _ = st.tx.send(Event::MessageEdited(m));
            }
            vec![]
        }
        ClientMsg::DeleteMessage { id } => {
            let Some(old) = load_msg(&db, id) else { return vec![err("no such message")] };
            let guild_owner: Option<i64> = db
                .query_row("SELECT g.owner FROM channels c JOIN guilds g ON g.id=c.guild_id WHERE c.id=?1", [old.channel_id], |r| r.get(0))
                .ok();
            if old.author_id != uid && guild_owner != Some(uid) {
                return vec![err("you can only delete your own messages")];
            }
            if let Some(img) = old.image_id {
                db.execute("DELETE FROM attachments WHERE id=?1", [img]).unwrap();
            }
            db.execute("DELETE FROM messages WHERE id=?1", [id]).unwrap();
            let _ = st.tx.send(Event::MessageDeleted(old.channel_id, id));
            vec![]
        }
        ClientMsg::GuildKeyPut { guild_id, to, blob } => {
            if blob.is_empty() || blob.len() > MAX_KEY_BLOB {
                return vec![err("bad key blob")];
            }
            if !member(&db, guild_id, uid) || !member(&db, guild_id, to) {
                return vec![err("not a member of that server")];
            }
            let holds = |u: i64| db.query_row("SELECT 1 FROM guild_keys WHERE guild_id=?1 AND user_id=?2", params![guild_id, u], |_| Ok(())).is_ok();
            if to == uid {
                // bootstrap: only the owner, and only while the server has no key at all
                let owner: Option<i64> = db.query_row("SELECT owner FROM guilds WHERE id=?1", [guild_id], |r| r.get(0)).ok();
                let any = db.query_row("SELECT 1 FROM guild_keys WHERE guild_id=?1", [guild_id], |_| Ok(())).is_ok();
                if owner != Some(uid) || any {
                    return vec![err("group key already exists")];
                }
            } else if !holds(uid) {
                return vec![err("you do not hold the group key")];
            }
            let n = db.execute("INSERT OR IGNORE INTO guild_keys(guild_id, user_id, from_id, blob) VALUES(?1, ?2, ?3, ?4)", params![guild_id, to, uid, blob]).unwrap();
            if n > 0 {
                let _ = st.tx.send(Event::GuildChanged(guild_id));
            }
            vec![]
        }
        ClientMsg::GuildKeyGet { guild_id } => {
            if !member(&db, guild_id, uid) {
                return vec![];
            }
            let row: Option<(i64, Vec<u8>)> = db
                .query_row("SELECT from_id, blob FROM guild_keys WHERE guild_id=?1 AND user_id=?2", params![guild_id, uid], |r| Ok((r.get(0)?, r.get(1)?)))
                .ok();
            match row {
                Some((from, blob)) => vec![ServerMsg::GuildKey { guild_id, from: user_info(&db, from), blob }],
                None => vec![ServerMsg::GuildKey { guild_id, from: None, blob: vec![] }],
            }
        }
        ClientMsg::GuildKeyNeeded { guild_id } => {
            let holds = db.query_row("SELECT 1 FROM guild_keys WHERE guild_id=?1 AND user_id=?2", params![guild_id, uid], |_| Ok(())).is_ok();
            if !member(&db, guild_id, uid) || !holds {
                return vec![];
            }
            let mut q = db
                .prepare("SELECT m.user_id FROM members m WHERE m.guild_id=?1 AND NOT EXISTS (SELECT 1 FROM guild_keys k WHERE k.guild_id=m.guild_id AND k.user_id=m.user_id) LIMIT 200")
                .unwrap();
            let ids: Vec<i64> = q.query_map([guild_id], |r| r.get(0)).unwrap().flatten().collect();
            let users: Vec<UserInfo> = ids.into_iter().filter_map(|i| user_info(&db, i)).collect();
            if users.is_empty() {
                return vec![];
            }
            vec![ServerMsg::GuildKeyNeeded { guild_id, users }]
        }
        ClientMsg::GetUser { id } => user_info(&db, id).map(|info| vec![ServerMsg::User { info }]).unwrap_or_default(),
        ClientMsg::GetAvatar { id } => {
            let row: Option<(Option<Vec<u8>>, i64)> =
                db.query_row("SELECT avatar, avatar_rev FROM users WHERE id=?1", [id], |r| Ok((r.get(0)?, r.get(1)?))).ok();
            match row {
                Some((Some(png), rev)) => vec![ServerMsg::Avatar { id, rev, png }],
                _ => vec![],
            }
        }
        ClientMsg::GetImage { id } => {
            let row: Option<(i64, Vec<u8>)> = db.query_row("SELECT channel_id, data FROM attachments WHERE id=?1", [id], |r| Ok((r.get(0)?, r.get(1)?))).ok();
            match row {
                Some((ch, data)) if can_access(&db, ch, uid) => vec![ServerMsg::Image { id, data }],
                _ => vec![],
            }
        }
        ClientMsg::SetProfile { display } => {
            let d: String = display.trim().chars().take(32).collect();
            if d.is_empty() {
                return vec![err("display name is empty")];
            }
            db.execute("UPDATE users SET display=?1 WHERE id=?2", params![d, uid]).unwrap();
            let _ = st.tx.send(Event::UserChanged(uid));
            vec![]
        }
        ClientMsg::SetAvatar { png } => {
            if png.len() > 300_000 || !looks_like_image(&png) {
                return vec![err("avatar must be an image under 300 KB")];
            }
            db.execute("UPDATE users SET avatar=?1, avatar_rev=avatar_rev+1 WHERE id=?2", params![png, uid]).unwrap();
            let _ = st.tx.send(Event::UserChanged(uid));
            vec![]
        }
        ClientMsg::FriendRequest { username } => {
            let target: Option<i64> = db.query_row("SELECT id FROM users WHERE name=?1", [username.trim()], |r| r.get(0)).ok();
            let Some(t) = target else { return vec![err("no such user")] };
            if t == uid {
                return vec![err("you cannot add yourself")];
            }
            let reverse: Option<i64> = db.query_row("SELECT accepted FROM friends WHERE requester=?1 AND target=?2", params![t, uid], |r| r.get(0)).ok();
            let forward: Option<i64> = db.query_row("SELECT accepted FROM friends WHERE requester=?1 AND target=?2", params![uid, t], |r| r.get(0)).ok();
            if reverse == Some(0) {
                db.execute("UPDATE friends SET accepted=1 WHERE requester=?1 AND target=?2", params![t, uid]).unwrap();
            } else if forward.is_some() || reverse.is_some() {
                return vec![err("already friends or request already sent")];
            } else {
                db.execute("INSERT INTO friends(requester, target, accepted) VALUES(?1, ?2, 0)", params![uid, t]).unwrap();
            }
            let _ = st.tx.send(Event::Refresh(vec![uid, t]));
            vec![]
        }
        ClientMsg::FriendAccept { id } => {
            let n = db.execute("UPDATE friends SET accepted=1 WHERE requester=?1 AND target=?2 AND accepted=0", params![id, uid]).unwrap();
            if n == 0 {
                return vec![err("no such friend request")];
            }
            let _ = st.tx.send(Event::Refresh(vec![uid, id]));
            vec![]
        }
        ClientMsg::FriendRemove { id } => {
            db.execute("DELETE FROM friends WHERE (requester=?1 AND target=?2) OR (requester=?2 AND target=?1)", params![uid, id]).unwrap();
            let _ = st.tx.send(Event::Refresh(vec![uid, id]));
            vec![]
        }
        ClientMsg::OpenDm { id } => {
            if !are_friends(&db, uid, id) {
                return vec![err("you can only message friends")];
            }
            let existing: Option<i64> = db
                .query_row(
                    "SELECT a.channel_id FROM dm_members a JOIN dm_members b ON a.channel_id=b.channel_id WHERE a.user_id=?1 AND b.user_id=?2",
                    params![uid, id],
                    |r| r.get(0),
                )
                .ok();
            let ch = match existing {
                Some(c) => c,
                None => {
                    db.execute("INSERT INTO channels(guild_id, name) VALUES(0, '')", []).unwrap();
                    let c = db.last_insert_rowid();
                    db.execute("INSERT INTO dm_members(channel_id, user_id) VALUES(?1, ?2)", params![c, uid]).unwrap();
                    db.execute("INSERT INTO dm_members(channel_id, user_id) VALUES(?1, ?2)", params![c, id]).unwrap();
                    let _ = st.tx.send(Event::Refresh(vec![uid, id]));
                    c
                }
            };
            vec![ServerMsg::DmOpened { channel_id: ch }]
        }
        // voice messages are handled in `voice_handle` before they get here
        _ => vec![],
    }
}

// ---------- voice: DM calls and voice channels ----------
//
// The server is only a relay. Audio frames and the per-speaker keys are encrypted by the clients
// (see voice.rs); the server learns who is in which call and when somebody is sending, nothing more.

/// Most people in one call (the server sends every frame to every other participant).
const MAX_ROOM: usize = 8;
/// Sealed messages carry a 1568-byte ML-KEM ciphertext (base64: ~2.1 KB) on top of the text.
const MAX_CONTENT: usize = 8192;
/// Sealed group/call keys carry the same ciphertext.
const MAX_KEY_BLOB: usize = 4096;

struct Member {
    conn: u64,
    uid: i64,
    muted: bool,
}

struct Peer {
    uid: i64,
    ctl: mpsc::UnboundedSender<ServerMsg>,
    audio: mpsc::Sender<ServerMsg>,
}

#[derive(Default)]
struct Voice {
    rooms: HashMap<i64, Vec<Member>>,
    peers: HashMap<u64, Peer>,
}

/// Removes the connection from every call when it goes away, whatever way the handler returns.
struct ConnGuard {
    st: AppState,
    id: u64,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let (uid, rooms) = {
            let mut v = self.st.voice.lock().unwrap();
            let uid = v.peers.remove(&self.id).map(|p| p.uid);
            (uid, remove_conn(&mut v, self.id))
        };
        if let Some(uid) = uid {
            finish_leave(&self.st, &rooms, uid);
        }
    }
}

fn msg_is_voice(m: &ClientMsg) -> bool {
    matches!(
        m,
        ClientMsg::VoiceJoin { .. }
            | ClientMsg::VoiceLeave { .. }
            | ClientMsg::VoiceDecline { .. }
            | ClientMsg::VoiceMute { .. }
            | ClientMsg::VoiceKey { .. }
            | ClientMsg::VoiceData { .. }
    )
}

fn voice_register(st: &AppState, conn: u64, uid: i64, ctl: mpsc::UnboundedSender<ServerMsg>, audio: mpsc::Sender<ServerMsg>) {
    let rooms = {
        let mut v = st.voice.lock().unwrap();
        // the connection logged in as somebody else: it leaves whatever call it was in
        let rooms = remove_conn(&mut v, conn);
        v.peers.insert(conn, Peer { uid, ctl, audio });
        rooms
    };
    finish_leave(st, &rooms, uid);
}

/// Who is in calls this user may see (so the sidebar can show people in voice channels).
fn voice_snapshot(st: &AppState, uid: i64) -> Vec<ServerMsg> {
    let rooms: Vec<(i64, Vec<(i64, bool)>)> = {
        let v = st.voice.lock().unwrap();
        v.rooms.iter().filter(|(_, r)| !r.is_empty()).map(|(c, r)| (*c, r.iter().map(|m| (m.uid, m.muted)).collect())).collect()
    };
    let db = st.db.lock().unwrap();
    rooms.into_iter().filter(|(c, _)| can_access(&db, *c, uid)).map(|(channel_id, members)| ServerMsg::VoiceRoom { channel_id, members }).collect()
}

fn audience(db: &Connection, ch: i64) -> Vec<i64> {
    let sql = match guild_of(db, ch) {
        Some(0) => "SELECT user_id FROM dm_members WHERE channel_id=?1",
        Some(_) => "SELECT m.user_id FROM members m JOIN channels c ON c.guild_id=m.guild_id WHERE c.id=?1",
        None => return vec![],
    };
    let mut q = db.prepare(sql).unwrap();
    q.query_map([ch], |r| r.get(0)).unwrap().flatten().collect()
}

fn dm_other(db: &Connection, ch: i64, uid: i64) -> Option<i64> {
    db.query_row("SELECT user_id FROM dm_members WHERE channel_id=?1 AND user_id!=?2", params![ch, uid], |r| r.get(0)).ok()
}

fn send_to_uid(v: &Voice, uid: i64, m: ServerMsg) {
    for p in v.peers.values().filter(|p| p.uid == uid) {
        let _ = p.ctl.send(m.clone());
    }
}

/// Tells everybody who may see the channel who is in its call now.
fn notify_room(st: &AppState, ch: i64) {
    let aud = {
        let db = st.db.lock().unwrap();
        audience(&db, ch)
    };
    let v = st.voice.lock().unwrap();
    let members = v.rooms.get(&ch).map(|r| r.iter().map(|m| (m.uid, m.muted)).collect()).unwrap_or_default();
    let msg = ServerMsg::VoiceRoom { channel_id: ch, members };
    for p in v.peers.values().filter(|p| aud.contains(&p.uid)) {
        let _ = p.ctl.send(msg.clone());
    }
}

fn remove_conn(v: &mut Voice, conn: u64) -> Vec<i64> {
    let mut hit = vec![];
    for (ch, room) in v.rooms.iter_mut() {
        let n = room.len();
        room.retain(|m| m.conn != conn);
        if room.len() != n {
            hit.push(*ch);
        }
    }
    v.rooms.retain(|_, r| !r.is_empty());
    hit
}

/// Removes every membership of the user (on any of its connections): returns (room, connection).
fn remove_uid(v: &mut Voice, uid: i64) -> Vec<(i64, u64)> {
    let mut hit = vec![];
    for (ch, room) in v.rooms.iter_mut() {
        for m in room.iter().filter(|m| m.uid == uid) {
            hit.push((*ch, m.conn));
        }
        room.retain(|m| m.uid != uid);
    }
    v.rooms.retain(|_, r| !r.is_empty());
    hit
}

/// After somebody left: refresh the member lists, and stop the ringing of a DM call nobody is in any more.
fn finish_leave(st: &AppState, rooms: &[i64], uid: i64) {
    for &ch in rooms {
        notify_room(st, ch);
        let other = {
            let db = st.db.lock().unwrap();
            if guild_of(&db, ch) == Some(0) { dm_other(&db, ch, uid) } else { None }
        };
        if let Some(o) = other {
            let v = st.voice.lock().unwrap();
            if v.rooms.get(&ch).map(|r| r.is_empty()).unwrap_or(true) {
                send_to_uid(&v, o, ServerMsg::VoiceRingEnd { channel_id: ch, missed: true });
            }
        }
    }
}

fn voice_handle(st: &AppState, conn: u64, uid: i64, cm: ClientMsg) -> Vec<ServerMsg> {
    match cm {
        ClientMsg::VoiceJoin { channel_id } => voice_join(st, conn, uid, channel_id).into_iter().collect(),
        ClientMsg::VoiceLeave { channel_id } => {
            let left = {
                let mut v = st.voice.lock().unwrap();
                let mut left = false;
                if let Some(room) = v.rooms.get_mut(&channel_id) {
                    let n = room.len();
                    room.retain(|m| m.conn != conn);
                    left = room.len() != n;
                }
                v.rooms.retain(|_, r| !r.is_empty());
                left
            };
            if left {
                finish_leave(st, &[channel_id], uid);
            }
            vec![]
        }
        ClientMsg::VoiceDecline { channel_id } => {
            let is_dm = {
                let db = st.db.lock().unwrap();
                guild_of(&db, channel_id) == Some(0) && can_access(&db, channel_id, uid)
            };
            if is_dm {
                let v = st.voice.lock().unwrap();
                if let Some(room) = v.rooms.get(&channel_id) {
                    for m in room.iter().filter(|m| m.uid != uid) {
                        if let Some(p) = v.peers.get(&m.conn) {
                            let _ = p.ctl.send(ServerMsg::VoiceDeclined { channel_id, by: uid });
                        }
                    }
                }
                send_to_uid(&v, uid, ServerMsg::VoiceRingEnd { channel_id, missed: false });
            }
            vec![]
        }
        ClientMsg::VoiceMute { channel_id, muted } => {
            let changed = {
                let mut v = st.voice.lock().unwrap();
                match v.rooms.get_mut(&channel_id).and_then(|r| r.iter_mut().find(|m| m.conn == conn)) {
                    Some(m) if m.muted != muted => {
                        m.muted = muted;
                        true
                    }
                    _ => false,
                }
            };
            if changed {
                notify_room(st, channel_id);
            }
            vec![]
        }
        ClientMsg::VoiceKey { channel_id, to, blob } => {
            if blob.len() <= MAX_KEY_BLOB {
                let v = st.voice.lock().unwrap();
                if let Some(room) = v.rooms.get(&channel_id) {
                    if room.iter().any(|m| m.conn == conn) {
                        if let Some(p) = room.iter().find(|m| m.uid == to).and_then(|m| v.peers.get(&m.conn)) {
                            let _ = p.ctl.send(ServerMsg::VoiceKey { channel_id, from: uid, blob });
                        }
                    }
                }
            }
            vec![]
        }
        ClientMsg::VoiceData { channel_id, data } => {
            if data.len() <= 1200 {
                let v = st.voice.lock().unwrap();
                if let Some(room) = v.rooms.get(&channel_id) {
                    // frames from a muted participant are dropped here too
                    if room.iter().any(|m| m.conn == conn && !m.muted) {
                        for m in room.iter().filter(|m| m.conn != conn) {
                            if let Some(p) = v.peers.get(&m.conn) {
                                // a slow listener loses frames instead of building up delay
                                let _ = p.audio.try_send(ServerMsg::VoiceData { channel_id, from: uid, data: data.clone() });
                            }
                        }
                    }
                }
            }
            vec![]
        }
        _ => vec![],
    }
}

fn voice_join(st: &AppState, conn: u64, uid: i64, ch: i64) -> Option<ServerMsg> {
    let (is_dm, other) = {
        let db = st.db.lock().unwrap();
        if !can_access(&db, ch, uid) {
            return Some(err("no access to that channel"));
        }
        if guild_of(&db, ch) == Some(0) {
            (true, dm_other(&db, ch, uid))
        } else if chan_is_voice(&db, ch) {
            (false, None)
        } else {
            return Some(err("that is not a voice channel"));
        }
    };
    let (left, was_empty) = {
        let mut v = st.voice.lock().unwrap();
        let already = v.rooms.get(&ch).map(|r| r.iter().any(|m| m.uid == uid)).unwrap_or(false);
        if !already && v.rooms.get(&ch).map(|r| r.len()).unwrap_or(0) >= MAX_ROOM {
            return Some(err("this call is full"));
        }
        // one call at a time per user: leaving the others (on any device) first
        let removed = remove_uid(&mut v, uid);
        for (rid, c) in &removed {
            if !(*rid == ch && *c == conn) {
                if let Some(p) = v.peers.get(c) {
                    let _ = p.ctl.send(ServerMsg::VoiceEnded { channel_id: *rid });
                }
            }
        }
        let room = v.rooms.entry(ch).or_default();
        let was_empty = room.is_empty();
        room.push(Member { conn, uid, muted: false });
        let mut left: Vec<i64> = removed.into_iter().map(|(r, _)| r).filter(|r| *r != ch).collect();
        left.sort_unstable();
        left.dedup();
        (left, was_empty)
    };
    finish_leave(st, &left, uid);
    notify_room(st, ch);
    if is_dm {
        let v = st.voice.lock().unwrap();
        if was_empty {
            if let Some(o) = other {
                send_to_uid(&v, o, ServerMsg::VoiceRing { channel_id: ch, from: uid });
            }
        } else {
            // somebody answered: stop the ringing on the answerer's other devices
            send_to_uid(&v, uid, ServerMsg::VoiceRingEnd { channel_id: ch, missed: false });
        }
    }
    None
}
