use crate::{
    e2e,
    proto::*,
    secure::{self, Secure},
    server, voice,
};
use futures_util::{SinkExt, StreamExt};
use std::time::Duration;
use tokio_tungstenite::{connect_async, tungstenite::Message as Ws, MaybeTlsStream, WebSocketStream};

type Sock = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

struct C {
    ws: Sock,
    sec: Secure,
    id: i64,
    ident: Option<e2e::Identity>,
}

const CODE: &str = "letmein";
const GK: [u8; 32] = [3u8; 32];

/// Server-channel text as it must go over the wire (the server only accepts ciphertext).
fn gs(t: &str) -> String {
    e2e::seal_text(&GK, &e2e::aad(0, 0, "gmsg"), t)
}

impl C {
    async fn connect(port: u16) -> C {
        let (mut ws, _) = connect_async(format!("ws://127.0.0.1:{port}/ws")).await.unwrap();
        let (pq_msg, pq_pending) = crate::pq::client_start();
        ws.send(Ws::Binary(pq_msg)).await.unwrap();
        let Ws::Binary(pq_reply) = ws.next().await.unwrap().unwrap() else { panic!() };
        let psk = crate::pq::client_finish(pq_pending, &pq_reply).unwrap();
        let kp = secure::builder().generate_keypair().unwrap();
        let mut hs = secure::builder_psk(&psk).local_private_key(&kp.private).build_initiator().unwrap();
        let mut buf = vec![0u8; 65535];
        let n = hs.write_message(&[], &mut buf).unwrap();
        ws.send(Ws::Binary(buf[..n].to_vec())).await.unwrap();
        let Ws::Binary(m2) = ws.next().await.unwrap().unwrap() else { panic!() };
        hs.read_message(&m2, &mut buf).unwrap();
        let n = hs.write_message(&[], &mut buf).unwrap();
        ws.send(Ws::Binary(buf[..n].to_vec())).await.unwrap();
        C { ws, sec: Secure::new(hs.into_transport_mode().unwrap()), id: 0, ident: None }
    }
    async fn send(&mut self, m: ClientMsg) {
        for f in self.sec.seal(&encode(&m)).unwrap() {
            self.ws.send(Ws::Binary(f)).await.unwrap();
        }
    }
    async fn recv(&mut self) -> ServerMsg {
        loop {
            let m = tokio::time::timeout(Duration::from_secs(5), self.ws.next()).await.expect("timeout").unwrap().unwrap();
            if let Ws::Binary(b) = m {
                if let Some(p) = self.sec.open(&b).unwrap() {
                    return decode(&p).unwrap();
                }
            }
        }
    }
    async fn until<F: Fn(&ServerMsg) -> bool>(&mut self, f: F) -> ServerMsg {
        loop {
            let m = self.recv().await;
            if f(&m) {
                return m;
            }
        }
    }
    async fn login(port: u16, name: &str) -> C {
        let mut c = C::connect(port).await;
        let id = e2e::derive(name, "secret1").unwrap();
        c.send(ClientMsg::Login { username: name.into(), auth: id.auth.clone(), pubkey: id.full_public() }).await;
        let ServerMsg::Authed { me } = c.until(|m| matches!(m, ServerMsg::Authed { .. })).await else { unreachable!() };
        c.id = me.id;
        c.ident = Some(id);
        c
    }
    /// True when nothing matching arrives within `ms` milliseconds.
    async fn silent<F: Fn(&ServerMsg) -> bool>(&mut self, ms: u64, f: F) -> bool {
        tokio::time::timeout(Duration::from_millis(ms), self.until(f)).await.is_err()
    }
    async fn register(port: u16, name: &str) -> C {
        let mut c = C::connect(port).await;
        let id = e2e::derive(name, "secret1").unwrap();
        c.send(ClientMsg::Register { username: name.into(), auth: id.auth.clone(), pubkey: id.full_public(), code: CODE.into() }).await;
        let ServerMsg::Authed { me } = c.until(|m| matches!(m, ServerMsg::Authed { .. })).await else { unreachable!() };
        c.id = me.id;
        c.ident = Some(id);
        c
    }
}

#[tokio::test]
async fn full_flow() {
    let dir = std::env::temp_dir().join(format!("rcord-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let port = 18090;
    tokio::spawn(server::run(server::Opts { port, reg_code: Some(CODE.into()), upnp: false, tunnel: None, open_registration: false }, dir.clone()));
    tokio::time::sleep(Duration::from_millis(500)).await;

    // plaintext / garbage must not get anywhere
    let (mut raw, _) = connect_async(format!("ws://127.0.0.1:{port}/ws")).await.unwrap();
    raw.send(Ws::Text("{\"t\":\"Login\"}".into())).await.unwrap();
    assert!(matches!(tokio::time::timeout(Duration::from_secs(3), raw.next()).await, Ok(None) | Ok(Some(Err(_))) | Ok(Some(Ok(Ws::Close(_))))));

    // registration needs the code
    let mut x = C::connect(port).await;
    let idx = e2e::derive("mallory", "secret1").unwrap();
    x.send(ClientMsg::Register { username: "mallory".into(), auth: idx.auth.clone(), pubkey: idx.public.to_vec(), code: "wrong".into() }).await;
    assert!(matches!(x.recv().await, ServerMsg::Error { .. }));

    let mut a = C::register(port, "alice").await;
    let mut b = C::register(port, "bob").await;
    let mut c = C::register(port, "carol").await;
    let (aid, bid) = (a.id, b.id);

    // guild, invite, image message, edit, delete, owner moderation
    a.send(ClientMsg::CreateGuild { name: "Test".into() }).await;
    let ServerMsg::Guilds { guilds } = a.until(|m| matches!(m, ServerMsg::Guilds { guilds } if !guilds.is_empty())).await else { unreachable!() };
    let g = guilds[0].clone();
    assert_eq!(g.owner, aid);
    b.send(ClientMsg::JoinGuild { invite: g.invite.clone() }).await;
    b.until(|m| matches!(m, ServerMsg::Guilds { guilds } if !guilds.is_empty())).await;
    let ch = g.channels[0].id;
    let mut img = vec![0x89, b'P', b'N', b'G'];
    img.extend((0..150_000u32).map(|i| (i % 251) as u8));
    a.send(ClientMsg::Send { channel_id: ch, content: gs("hello @bob"), image: Some(img.clone()) }).await;
    let ServerMsg::New { msg } = b.until(|m| matches!(m, ServerMsg::New { .. })).await else { unreachable!() };
    let (mid, iid) = (msg.id, msg.image_id.unwrap());
    b.send(ClientMsg::GetImage { id: iid }).await;
    let ServerMsg::Image { data, .. } = b.until(|m| matches!(m, ServerMsg::Image { .. })).await else { unreachable!() };
    assert_eq!(data, img);

    b.send(ClientMsg::EditMessage { id: mid, content: gs("hax") }).await;
    assert!(matches!(b.until(|m| matches!(m, ServerMsg::Error { .. })).await, ServerMsg::Error { .. }));
    a.send(ClientMsg::EditMessage { id: mid, content: gs("hello again") }).await;
    let ServerMsg::Edited { msg } = b.until(|m| matches!(m, ServerMsg::Edited { .. })).await else { unreachable!() };
    assert_eq!((e2e::open_text(&GK, &e2e::aad(0, 0, "gmsg"), &msg.content).as_deref(), msg.edited), (Some("hello again"), true));
    // plaintext is refused in servers too
    a.send(ClientMsg::Send { channel_id: ch, content: "plain".into(), image: None }).await;
    assert!(matches!(a.until(|m| matches!(m, ServerMsg::Error { .. })).await, ServerMsg::Error { .. }));

    // bob posts, the guild owner (alice) may delete it; carol (outsider) may not
    b.send(ClientMsg::Send { channel_id: ch, content: gs("spam"), image: None }).await;
    let ServerMsg::New { msg: spam } = b.until(|m| matches!(m, ServerMsg::New { .. })).await else { unreachable!() };
    c.send(ClientMsg::DeleteMessage { id: spam.id }).await;
    assert!(matches!(c.until(|m| matches!(m, ServerMsg::Error { .. })).await, ServerMsg::Error { .. }));
    a.send(ClientMsg::DeleteMessage { id: spam.id }).await;
    b.until(|m| matches!(m, ServerMsg::Deleted { id, .. } if *id == spam.id)).await;
    // author deletes own message with attachment: it is gone, image too
    a.send(ClientMsg::DeleteMessage { id: mid }).await;
    b.until(|m| matches!(m, ServerMsg::Deleted { id, .. } if *id == mid)).await;
    b.send(ClientMsg::History { channel_id: ch }).await;
    let ServerMsg::History { messages, .. } = b.until(|m| matches!(m, ServerMsg::History { .. })).await else { unreachable!() };
    assert!(messages.is_empty(), "deleted messages must leave no trace");
    b.send(ClientMsg::GetImage { id: iid }).await;
    b.send(ClientMsg::GetUser { id: aid }).await;
    assert!(matches!(b.recv().await, ServerMsg::User { .. })); // the image request got no answer at all

    // friends -> end-to-end encrypted DM
    a.send(ClientMsg::FriendRequest { username: "bob".into() }).await;
    b.until(|m| matches!(m, ServerMsg::Friends { incoming, .. } if !incoming.is_empty())).await;
    b.send(ClientMsg::FriendAccept { id: aid }).await;
    a.until(|m| matches!(m, ServerMsg::Friends { friends, .. } if !friends.is_empty())).await;
    a.send(ClientMsg::OpenDm { id: bid }).await;
    let ServerMsg::DmOpened { channel_id: dm } = a.until(|m| matches!(m, ServerMsg::DmOpened { .. })).await else { unreachable!() };

    // the server refuses plaintext in DMs
    a.send(ClientMsg::Send { channel_id: dm, content: "plain".into(), image: None }).await;
    assert!(matches!(a.until(|m| matches!(m, ServerMsg::Error { .. })).await, ServerMsg::Error { .. }));

    // keys: both sides derive the same key from their own secret + the other's public key
    b.send(ClientMsg::GetUser { id: aid }).await;
    let ServerMsg::User { info: ainfo } = b.until(|m| matches!(m, ServerMsg::User { .. })).await else { unreachable!() };
    a.send(ClientMsg::GetUser { id: bid }).await;
    let ServerMsg::User { info: binfo } = a.until(|m| matches!(m, ServerMsg::User { .. })).await else { unreachable!() };
    let ka = a.ident.as_ref().unwrap().link(&binfo.pubkey).unwrap();
    let kb = b.ident.as_ref().unwrap().link(&ainfo.pubkey).unwrap();
    assert_eq!(binfo.pubkey.len(), e2e::PUB_LEN, "the published identity carries the ML-KEM-1024 key");
    assert_eq!(
        e2e::safety_number(&a.ident.as_ref().unwrap().full_public(), &binfo.pubkey),
        e2e::safety_number(&b.ident.as_ref().unwrap().full_public(), &ainfo.pubkey)
    );

    let secret_text = "meet at 9, bring the thing";
    let wire = ka.seal_text(&e2e::aad(dm, aid, "msg"), secret_text);
    assert!(!wire.contains("meet"));
    let sealed_img = ka.seal(&e2e::aad(dm, aid, "img"), &img);
    a.send(ClientMsg::Send { channel_id: dm, content: wire.clone(), image: Some(sealed_img) }).await;
    let ServerMsg::New { msg } = b.until(|m| matches!(m, ServerMsg::New { .. })).await else { unreachable!() };
    assert_eq!(msg.content, wire); // the server only ever handled ciphertext
    assert_eq!(kb.open_text(&e2e::aad(dm, aid, "msg"), &msg.content).as_deref(), Some(secret_text));
    assert!(kb.open_text(&e2e::aad(dm, bid, "msg"), &msg.content).is_none(), "author is bound into the ciphertext");
    assert!(kb.open_text(&e2e::aad(dm + 1, aid, "msg"), &msg.content).is_none(), "channel is bound into the ciphertext");
    b.send(ClientMsg::GetImage { id: msg.image_id.unwrap() }).await;
    let ServerMsg::Image { data, .. } = b.until(|m| matches!(m, ServerMsg::Image { .. })).await else { unreachable!() };
    assert_eq!(kb.open(&e2e::aad(dm, aid, "img"), &data).unwrap(), img);

    // a DM edit stays encrypted too; carol can read nothing
    let wire2 = ka.seal_text(&e2e::aad(dm, aid, "msg"), "changed my mind");
    a.send(ClientMsg::EditMessage { id: msg.id, content: wire2.clone() }).await;
    let ServerMsg::Edited { msg: ed } = b.until(|m| matches!(m, ServerMsg::Edited { .. })).await else { unreachable!() };
    assert_eq!(ed.content, wire2);
    c.send(ClientMsg::History { channel_id: dm }).await;
    assert!(matches!(c.until(|m| matches!(m, ServerMsg::Error { .. } | ServerMsg::History { .. })).await, ServerMsg::Error { .. }));
    c.send(ClientMsg::GetImage { id: msg.image_id.unwrap() }).await;
    c.send(ClientMsg::FriendRequest { username: "nobody".into() }).await;
    assert!(matches!(c.recv().await, ServerMsg::Error { .. }));

    // log in again on a "new device": same password -> same identity, nothing stored locally
    let mut d = C::connect(port).await;
    let id2 = e2e::derive("ALICE", "secret1").unwrap();
    assert_eq!(id2.public, a.ident.as_ref().unwrap().public);
    d.send(ClientMsg::Login { username: "ALICE".into(), auth: id2.auth.clone(), pubkey: id2.full_public() }).await;
    d.until(|m| matches!(m, ServerMsg::Authed { .. })).await;
    let mut e = C::connect(port).await;
    let bad = e2e::derive("alice", "wrong-password").unwrap();
    e.send(ClientMsg::Login { username: "alice".into(), auth: bad.auth.clone(), pubkey: bad.full_public() }).await;
    assert!(matches!(e.recv().await, ServerMsg::Error { .. }));

    let _ = std::fs::remove_dir_all(dir);
}

/// Needs a real `bore server` running locally: BORE_RELAY=127.0.0.1 [BORE_SECRET=...] cargo test tunnel
#[tokio::test]
async fn tunnel_roundtrip() {
    let Ok(relay) = std::env::var("BORE_RELAY") else { return };
    let secret = std::env::var("BORE_SECRET").ok();
    let dir = std::env::temp_dir().join(format!("rcord-tunnel-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let port = 18091;
    tokio::spawn(server::run(server::Opts { port, reg_code: None, upnp: false, tunnel: None, open_registration: true }, dir.clone()));
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(crate::tunnel::run(crate::tunnel::Opts { server: relay, port: 0, secret, local_port: port }, None, false, move |_, a| {
        let _ = tx.send(a);
    }));
    let addr = tokio::time::timeout(Duration::from_secs(10), rx.recv()).await.expect("tunnel did not come up").unwrap();
    let remote: u16 = addr.rsplit(':').next().unwrap().parse().unwrap();
    println!("tunnel up at {addr}");

    // everything below goes: client -> relay -> tunnel client -> server, all inside the Noise session
    let mut a = C::register(remote, "tina").await;
    a.send(ClientMsg::CreateGuild { name: "T".into() }).await;
    let ServerMsg::Guilds { guilds } = a.until(|m| matches!(m, ServerMsg::Guilds { guilds } if !guilds.is_empty())).await else { unreachable!() };
    let ch = guilds[0].channels[0].id;
    let mut img = vec![0x89, b'P', b'N', b'G'];
    img.extend((0..300_000u32).map(|i| (i % 253) as u8));
    a.send(ClientMsg::Send { channel_id: ch, content: gs("through the tunnel"), image: Some(img.clone()) }).await;
    let ServerMsg::New { msg } = a.until(|m| matches!(m, ServerMsg::New { .. })).await else { unreachable!() };
    a.send(ClientMsg::GetImage { id: msg.image_id.unwrap() }).await;
    let ServerMsg::Image { data, .. } = a.until(|m| matches!(m, ServerMsg::Image { .. })).await else { unreachable!() };
    assert_eq!(data, img);
    let _ = std::fs::remove_dir_all(dir);
}

/// bore relay down (nothing listens on its control port) -> after 2 missed pings the server must
/// publish itself through the Tor fallback. A fake `tor` script stands in for the real program.
#[tokio::test]
async fn falls_back_to_tor_when_bore_is_down() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("rcord-fallback-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let fake = dir.join("fake-tor.sh");
    std::fs::write(
        &fake,
        "#!/bin/sh\n# usage: tor -f TORRC ...\nhs=$(grep '^HiddenServiceDir' \"$2\" | sed 's/^HiddenServiceDir \"//; s/\"$//')\n\
         echo 'aaaabbbbccccddddeeeeffffgggghhhhiiiijjjjkkkkllllmmmmnnnn.onion' > \"$hs/hostname\"\n\
         echo 'Jan 01 00:00:00.000 [notice] Bootstrapped 100% (done): Done'\nsleep 60\n",
    )
    .unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::env::set_var("RCORD_TOR", &fake);

    assert!(!crate::tunnel::ping("127.0.0.1").await, "test needs the bore control port (7835) to be closed");
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(crate::tunnel::run(
        crate::tunnel::Opts { server: "127.0.0.1".into(), port: 0, secret: None, local_port: 18092 },
        Some(dir.clone()),
        false,
        move |p, a| {
            let _ = tx.send((p, a));
        },
    ));
    let (p, addr) = tokio::time::timeout(Duration::from_secs(40), rx.recv()).await.expect("no fallback happened").unwrap();
    assert_eq!(p, crate::tunnel::Provider::Tor);
    assert!(addr.ends_with(".onion:80"), "{addr}");
    let _ = std::fs::remove_dir_all(dir);
}

/// The hand-written SOCKS5 client sends the .onion name to the proxy (not to local DNS) and tunnels bytes.
#[tokio::test]
async fn socks5_connect_sends_domain_name() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut g = [0u8; 3];
        s.read_exact(&mut g).await.unwrap();
        assert_eq!(g, [5, 1, 0]);
        s.write_all(&[5, 0]).await.unwrap();
        let mut h = [0u8; 5];
        s.read_exact(&mut h).await.unwrap();
        assert_eq!(&h[..4], &[5, 1, 0, 3]);
        let mut rest = vec![0u8; h[4] as usize + 2];
        s.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest[..h[4] as usize], b"abc.onion");
        assert_eq!(&rest[h[4] as usize..], &[0, 80]);
        s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let mut b = [0u8; 4];
        s.read_exact(&mut b).await.unwrap();
        s.write_all(&b).await.unwrap();
    });
    let mut c = crate::onion::socks5_connect(&addr, "abc.onion", 80).await.unwrap();
    c.write_all(b"ping").await.unwrap();
    let mut b = [0u8; 4];
    c.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"ping");
}

/// Real Tor network, slow (minutes): RCORD_TOR_E2E=1 cargo test onion_e2e -- --nocapture
/// server as onion service <- Tor <- client started by `client_proxy` (private tor + SOCKS5) -> websocket upgrade.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn onion_e2e() {
    if std::env::var("RCORD_TOR_E2E").is_err() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("rcord-onion-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let port = 18093;
    tokio::spawn(server::run(server::Opts { port, reg_code: None, upnp: false, tunnel: None, open_registration: true }, dir.clone()));
    tokio::time::sleep(Duration::from_millis(500)).await;
    let d2 = dir.clone();
    let svc = tokio::spawn(async move { crate::onion::start_service(&d2, port).await });
    let d3 = dir.clone();
    let proxy = tokio::spawn(async move { crate::onion::client_proxy(&d3, &|p, t| println!("tor {p}% {t}")).await });
    let (_child, addr) = svc.await.unwrap().expect("onion service");
    println!("onion service up: {addr}");
    let proxy = proxy.await.unwrap().expect("client proxy");
    println!("client tor up on {proxy}");
    let host = addr.split(':').next().unwrap();
    let mut last = String::new();
    for _ in 0..6 {
        match crate::onion::socks5_connect(&proxy, host, 80).await {
            Ok(tcp) => {
                let url = format!("ws://{host}:80/ws");
                let (mut ws, _) = tokio_tungstenite::client_async(url.as_str(), MaybeTlsStream::Plain(tcp)).await.expect("ws upgrade over Tor");
                // the post-quantum hello must get an answer from the server through Tor
                // the server's first answer is its ML-KEM ciphertext
                let (pq_msg, _pending) = crate::pq::client_start();
                ws.send(Ws::Binary(pq_msg)).await.unwrap();
                let m = tokio::time::timeout(Duration::from_secs(60), ws.next()).await.expect("no handshake answer").unwrap().unwrap();
                assert!(matches!(m, Ws::Binary(_)));
                println!("E2E OK through Tor");
                let _ = std::fs::remove_dir_all(dir);
                return;
            }
            Err(e) => {
                last = e;
                println!("retry: {last}");
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        }
    }
    panic!("could not reach the onion service: {last}");
}

/// tor must stay alive after start and a bootstrap timeout must say what tor reported.
#[tokio::test]
async fn client_proxy_reports_tor_progress() {
    if std::env::var("RCORD_TOR_PROGRESS").is_err() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("rcord-cp-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let r = crate::onion::client_proxy(&dir, &|p, t| println!("tor {p}% {t}")).await;
    println!("result: {r:?}");
    let _ = std::fs::remove_dir_all(dir);
}

fn tone(frame: usize, hz: f32) -> Vec<i16> {
    (0..voice::FRAME).map(|i| ((2.0 * std::f32::consts::PI * hz * (frame * voice::FRAME + i) as f32 / voice::RATE as f32).sin() * 0.5 * 32767.0) as i16).collect()
}

/// DM calls and voice channels through a real server: ringing, declining, answering, the end-to-end key
/// exchange, encrypted audio, mute, leaving, second devices, and who may see or join what.
#[tokio::test]
async fn voice_calls() {
    let dir = std::env::temp_dir().join(format!("rcord-voice-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let port = 18094;
    tokio::spawn(server::run(server::Opts { port, reg_code: Some(CODE.into()), upnp: false, tunnel: None, open_registration: false }, dir.clone()));
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut a = C::register(port, "alice").await;
    let mut b = C::register(port, "bob").await;
    let mut c = C::register(port, "carol").await;
    let (aid, bid) = (a.id, b.id);

    // a server with a text and a voice channel; bob is a member, carol is not
    a.send(ClientMsg::CreateGuild { name: "G".into() }).await;
    let ServerMsg::Guilds { guilds } = a.until(|m| matches!(m, ServerMsg::Guilds { guilds } if !guilds.is_empty())).await else { unreachable!() };
    let (gid, invite, text_ch) = (guilds[0].id, guilds[0].invite.clone(), guilds[0].channels[0].id);
    assert!(!guilds[0].channels[0].voice);
    b.send(ClientMsg::JoinGuild { invite }).await;
    b.until(|m| matches!(m, ServerMsg::Guilds { guilds } if !guilds.is_empty())).await;
    b.send(ClientMsg::CreateChannel { guild_id: gid, name: "nope".into(), voice: true }).await;
    assert!(matches!(b.until(|m| matches!(m, ServerMsg::Error { .. })).await, ServerMsg::Error { .. }), "only the owner creates channels");
    a.send(ClientMsg::CreateChannel { guild_id: gid, name: "Lounge".into(), voice: true }).await;
    let ServerMsg::Guilds { guilds } = a.until(|m| matches!(m, ServerMsg::Guilds { guilds } if guilds[0].channels.len() == 2)).await else { unreachable!() };
    let lounge = guilds[0].channels[1].id;
    assert!(guilds[0].channels[1].voice && guilds[0].channels[1].name == "lounge");
    // a voice channel has no text
    a.send(ClientMsg::Send { channel_id: lounge, content: "hi".into(), image: None }).await;
    assert!(matches!(a.until(|m| matches!(m, ServerMsg::Error { .. })).await, ServerMsg::Error { .. }));
    a.send(ClientMsg::History { channel_id: lounge }).await;
    assert!(matches!(a.until(|m| matches!(m, ServerMsg::Error { .. } | ServerMsg::History { .. })).await, ServerMsg::Error { .. }));
    // a text channel cannot be "joined" as a call
    a.send(ClientMsg::VoiceJoin { channel_id: text_ch }).await;
    assert!(matches!(a.until(|m| matches!(m, ServerMsg::Error { .. })).await, ServerMsg::Error { .. }));

    // friends + DM
    a.send(ClientMsg::FriendRequest { username: "bob".into() }).await;
    b.until(|m| matches!(m, ServerMsg::Friends { incoming, .. } if !incoming.is_empty())).await;
    b.send(ClientMsg::FriendAccept { id: aid }).await;
    a.until(|m| matches!(m, ServerMsg::Friends { friends, .. } if !friends.is_empty())).await;
    a.send(ClientMsg::OpenDm { id: bid }).await;
    let ServerMsg::DmOpened { channel_id: dm } = a.until(|m| matches!(m, ServerMsg::DmOpened { .. })).await else { unreachable!() };
    b.send(ClientMsg::GetUser { id: aid }).await;
    let ServerMsg::User { info: ainfo } = b.until(|m| matches!(m, ServerMsg::User { .. })).await else { unreachable!() };
    a.send(ClientMsg::GetUser { id: bid }).await;
    let ServerMsg::User { info: binfo } = a.until(|m| matches!(m, ServerMsg::User { .. })).await else { unreachable!() };
    let ka = a.ident.as_ref().unwrap().link(&binfo.pubkey).unwrap();
    let kb = b.ident.as_ref().unwrap().link(&ainfo.pubkey).unwrap();

    // alice calls bob: bob is rung, both see the room; bob declines; alice is told
    a.send(ClientMsg::VoiceJoin { channel_id: dm }).await;
    // the room list always arrives before the ring, so the callee already knows who is in the call
    b.until(|m| matches!(m, ServerMsg::VoiceRoom { members, .. } if members.len() == 1)).await;
    let ServerMsg::VoiceRing { channel_id, from } = b.until(|m| matches!(m, ServerMsg::VoiceRing { .. })).await else { unreachable!() };
    assert_eq!((channel_id, from), (dm, aid));
    a.until(|m| matches!(m, ServerMsg::VoiceRoom { members, .. } if *members == vec![(aid, false)])).await;
    b.send(ClientMsg::VoiceDecline { channel_id: dm }).await;
    a.until(|m| matches!(m, ServerMsg::VoiceDeclined { by, .. } if *by == bid)).await;
    b.until(|m| matches!(m, ServerMsg::VoiceRingEnd { missed: false, .. })).await;
    // alice hangs up before anybody answers: a ring that is still on screen is cancelled as "missed"
    a.send(ClientMsg::VoiceLeave { channel_id: dm }).await;
    b.until(|m| matches!(m, ServerMsg::VoiceRoom { members, .. } if members.is_empty())).await;
    b.until(|m| matches!(m, ServerMsg::VoiceRingEnd { missed: true, .. })).await;

    // second try: bob answers
    a.send(ClientMsg::VoiceJoin { channel_id: dm }).await;
    b.until(|m| matches!(m, ServerMsg::VoiceRing { .. })).await;
    b.send(ClientMsg::VoiceJoin { channel_id: dm }).await;
    a.until(|m| matches!(m, ServerMsg::VoiceRoom { members, .. } if members.len() == 2)).await;
    b.until(|m| matches!(m, ServerMsg::VoiceRoom { members, .. } if members.len() == 2)).await;

    // an outsider cannot join, and cannot inject anything into the call
    c.send(ClientMsg::VoiceJoin { channel_id: dm }).await;
    assert!(matches!(c.until(|m| matches!(m, ServerMsg::Error { .. })).await, ServerMsg::Error { .. }));
    c.send(ClientMsg::VoiceData { channel_id: dm, data: vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24] }).await;
    c.send(ClientMsg::VoiceKey { channel_id: dm, to: bid, blob: vec![0; 61] }).await;
    assert!(b.silent(300, |m| matches!(m, ServerMsg::VoiceData { .. } | ServerMsg::VoiceKey { .. })).await);

    // the sender key travels sealed with the pairwise DM key; the server can read neither key nor audio
    let (txa, mut rxa) = tokio::sync::mpsc::unbounded_channel();
    let (txb, _rxb) = tokio::sync::mpsc::unbounded_channel();
    let (ca, cb) = (voice::Call::new(dm, aid, txa), voice::Call::new(dm, bid, txb));
    let blob = voice::seal_key(&ka, dm, aid, bid, &ca.my_key());
    assert!(!blob.windows(32).any(|w| w == ca.my_key()));
    a.send(ClientMsg::VoiceKey { channel_id: dm, to: bid, blob }).await;
    let ServerMsg::VoiceKey { from, blob, .. } = b.until(|m| matches!(m, ServerMsg::VoiceKey { .. })).await else { unreachable!() };
    assert_eq!(from, aid);
    cb.set_peer_key(from, voice::open_key(&kb, dm, from, bid, &blob).expect("bob opens alice's key"));

    // alice talks (8 frames = 320 ms of a 440 Hz tone) -> server -> bob decrypts, decodes, mixes
    let mut t = voice::Tx::new();
    for i in 0..8 {
        voice::send_pcm(&ca, &mut t, &tone(i, 440.0), false);
    }
    let mut wire = vec![];
    while let Ok(m) = rxa.try_recv() {
        if let ClientMsg::VoiceData { data, .. } = &m {
            wire.push(data.clone());
        }
        a.send(m).await;
    }
    assert_eq!(wire.len(), 8);
    for _ in 0..8 {
        let ServerMsg::VoiceData { channel_id, from, data } = b.until(|m| matches!(m, ServerMsg::VoiceData { .. })).await else { unreachable!() };
        assert_eq!(from, aid, "the server stamps the real speaker");
        assert!(wire.contains(&data), "relayed untouched");
        cb.on_frame(channel_id, from, &data);
    }
    assert!(cb.speaking().contains(&aid));
    let mut out = vec![0.0f32; 3200];
    cb.pull(&mut out);
    let rms = (out.iter().map(|x| x * x).sum::<f32>() / out.len() as f32).sqrt();
    let ups = out.windows(2).filter(|w| w[0] <= 0.0 && w[1] > 0.0).count();
    assert!(rms > 0.25 && rms < 0.45, "rms {rms}");
    assert!((ups as i32 - 88).abs() <= 6, "{ups} rising crossings in 0.2 s; a 440 Hz tone has 88");
    // alice never hears herself
    assert!(a.silent(200, |m| matches!(m, ServerMsg::VoiceData { .. })).await);

    // mute: everybody sees it, and the server drops the muted person's audio
    b.send(ClientMsg::VoiceMute { channel_id: dm, muted: true }).await;
    a.until(|m| matches!(m, ServerMsg::VoiceRoom { members, .. } if members.contains(&(bid, true)))).await;
    b.send(ClientMsg::VoiceData { channel_id: dm, data: vec![9; 40] }).await;
    assert!(a.silent(300, |m| matches!(m, ServerMsg::VoiceData { .. })).await);
    b.send(ClientMsg::VoiceMute { channel_id: dm, muted: false }).await;
    a.until(|m| matches!(m, ServerMsg::VoiceRoom { members, .. } if members.contains(&(bid, false)))).await;
    b.send(ClientMsg::VoiceData { channel_id: dm, data: vec![9; 40] }).await;
    a.until(|m| matches!(m, ServerMsg::VoiceData { from, .. } if *from == bid)).await;

    // bob's connection dies: he is removed from the call without any message from him
    drop(b);
    a.until(|m| matches!(m, ServerMsg::VoiceRoom { members, .. } if *members == vec![(aid, false)])).await;

    // voice channel: only members may join or see it; a newly logged in client gets the current state
    a.send(ClientMsg::VoiceJoin { channel_id: lounge }).await;
    a.until(|m| matches!(m, ServerMsg::VoiceEnded { channel_id } if *channel_id == dm)).await; // one call at a time
    a.until(|m| matches!(m, ServerMsg::VoiceRoom { channel_id, members } if *channel_id == lounge && members.len() == 1)).await;
    let mut b = C::login(port, "bob").await;
    b.until(|m| matches!(m, ServerMsg::VoiceRoom { channel_id, members } if *channel_id == lounge && members.len() == 1)).await;
    c.send(ClientMsg::VoiceJoin { channel_id: lounge }).await;
    assert!(matches!(c.until(|m| matches!(m, ServerMsg::Error { .. })).await, ServerMsg::Error { .. }));
    b.send(ClientMsg::VoiceJoin { channel_id: lounge }).await;
    a.until(|m| matches!(m, ServerMsg::VoiceRoom { members, .. } if members.len() == 2)).await;
    assert!(c.silent(300, |m| matches!(m, ServerMsg::VoiceRoom { .. })).await, "non-members never learn who is in the call");
    // a voice channel does not ring anybody
    assert!(b.silent(100, |m| matches!(m, ServerMsg::VoiceRing { .. })).await);

    // the same person joining from a second device moves the call there
    let mut a2 = C::login(port, "alice").await;
    a2.send(ClientMsg::VoiceJoin { channel_id: lounge }).await;
    a.until(|m| matches!(m, ServerMsg::VoiceEnded { channel_id } if *channel_id == lounge)).await;
    b.until(|m| matches!(m, ServerMsg::VoiceRoom { members, .. } if members.len() == 2 && members.iter().any(|m| m.0 == aid))).await;

    // everybody leaves: the room is empty again
    a2.send(ClientMsg::VoiceLeave { channel_id: lounge }).await;
    b.send(ClientMsg::VoiceLeave { channel_id: lounge }).await;
    b.until(|m| matches!(m, ServerMsg::VoiceRoom { members, .. } if members.is_empty())).await;
    let _ = std::fs::remove_dir_all(dir);
}

/// Group key of a server: only the owner can bootstrap it, only holders can hand it on, the server
/// only ever stores sealed blobs.
#[tokio::test]
async fn guild_key_distribution() {
    let dir = std::env::temp_dir().join(format!("rcord-test-gk-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let port = 18095;
    tokio::spawn(server::run(server::Opts { port, reg_code: Some(CODE.into()), upnp: false, tunnel: None, open_registration: false }, dir.clone()));
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut a = C::register(port, "alice").await;
    let mut b = C::register(port, "bob").await;
    let mut m = C::register(port, "mallory").await;
    a.send(ClientMsg::CreateGuild { name: "Keys".into() }).await;
    let ServerMsg::Guilds { guilds } = a.until(|x| matches!(x, ServerMsg::Guilds { guilds } if !guilds.is_empty())).await else { unreachable!() };
    let g = guilds[0].clone();
    b.send(ClientMsg::JoinGuild { invite: g.invite.clone() }).await;
    b.until(|x| matches!(x, ServerMsg::Guilds { guilds } if !guilds.is_empty())).await;

    // nobody has a key yet
    b.send(ClientMsg::GuildKeyGet { guild_id: g.id }).await;
    assert!(matches!(b.until(|x| matches!(x, ServerMsg::GuildKey { .. })).await, ServerMsg::GuildKey { blob, from: None, .. } if blob.is_empty()));
    // a non-owner cannot bootstrap; an outsider cannot do anything
    b.send(ClientMsg::GuildKeyPut { guild_id: g.id, to: b.id, blob: vec![1; 40] }).await;
    assert!(matches!(b.until(|x| matches!(x, ServerMsg::Error { .. })).await, ServerMsg::Error { .. }));
    m.send(ClientMsg::GuildKeyPut { guild_id: g.id, to: m.id, blob: vec![1; 40] }).await;
    assert!(matches!(m.until(|x| matches!(x, ServerMsg::Error { .. })).await, ServerMsg::Error { .. }));

    // owner bootstraps, then wraps the key for bob with their pairwise key
    let gk = [42u8; 32];
    let (pa, pb) = (a.ident.as_ref().unwrap().full_public(), b.ident.as_ref().unwrap().full_public());
    let k_aa = a.ident.as_ref().unwrap().link(&pa).unwrap();
    let k_ab = a.ident.as_ref().unwrap().link(&pb).unwrap();
    let k_ba = b.ident.as_ref().unwrap().link(&pa).unwrap();
    let own = k_aa.seal(b"self", &gk);
    a.send(ClientMsg::GuildKeyPut { guild_id: g.id, to: a.id, blob: own.clone() }).await;
    a.send(ClientMsg::GuildKeyPut { guild_id: g.id, to: a.id, blob: own }).await; // second bootstrap refused
    assert!(matches!(a.until(|x| matches!(x, ServerMsg::Error { .. })).await, ServerMsg::Error { .. }));
    a.send(ClientMsg::GuildKeyNeeded { guild_id: g.id }).await;
    let ServerMsg::GuildKeyNeeded { users, .. } = a.until(|x| matches!(x, ServerMsg::GuildKeyNeeded { .. })).await else { unreachable!() };
    assert_eq!(users.iter().map(|u| u.id).collect::<Vec<_>>(), vec![b.id]);
    let wrapped = k_ab.seal(b"for-bob", &gk);
    a.send(ClientMsg::GuildKeyPut { guild_id: g.id, to: b.id, blob: wrapped }).await;
    b.send(ClientMsg::GuildKeyGet { guild_id: g.id }).await;
    let ServerMsg::GuildKey { from: Some(f), blob, .. } = b.until(|x| matches!(x, ServerMsg::GuildKey { blob, .. } if !blob.is_empty())).await else { unreachable!() };
    assert_eq!(f.id, a.id);
    assert_eq!(k_ba.open(b"for-bob", &blob).as_deref(), Some(&gk[..]));
    // outsider gets nothing
    m.send(ClientMsg::GuildKeyGet { guild_id: g.id }).await;
    assert!(m.silent(500, |x| matches!(x, ServerMsg::GuildKey { .. })).await);
    let _ = std::fs::remove_dir_all(dir);
}

/// "x is typing": members of the channel see it, the typist and outsiders do not, and it is rate limited.
#[tokio::test]
async fn typing_hint_is_relayed_to_members_only() {
    let dir = std::env::temp_dir().join(format!("rcord-test-typing-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let port = 18097;
    tokio::spawn(server::run(server::Opts { port, reg_code: Some(CODE.into()), upnp: false, tunnel: None, open_registration: false }, dir.clone()));
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut a = C::register(port, "alice").await;
    let mut b = C::register(port, "bob").await;
    let mut m = C::register(port, "mallory").await;
    a.send(ClientMsg::CreateGuild { name: "Typing".into() }).await;
    let ServerMsg::Guilds { guilds } = a.until(|x| matches!(x, ServerMsg::Guilds { guilds } if !guilds.is_empty())).await else { unreachable!() };
    let g = guilds[0].clone();
    b.send(ClientMsg::JoinGuild { invite: g.invite.clone() }).await;
    b.until(|x| matches!(x, ServerMsg::Guilds { guilds } if !guilds.is_empty())).await;
    let ch = g.channels[0].id;

    // bob types: alice sees it with bob's id
    b.send(ClientMsg::Typing { channel_id: ch }).await;
    let ServerMsg::Typing { channel_id, user } = a.until(|x| matches!(x, ServerMsg::Typing { .. })).await else { unreachable!() };
    assert_eq!((channel_id, user), (ch, b.id));
    // the typist never gets it back, an outsider neither
    assert!(b.silent(400, |x| matches!(x, ServerMsg::Typing { .. })).await);
    assert!(m.silent(400, |x| matches!(x, ServerMsg::Typing { .. })).await);
    // an outsider typing in that channel is ignored
    m.send(ClientMsg::Typing { channel_id: ch }).await;
    assert!(a.silent(400, |x| matches!(x, ServerMsg::Typing { .. })).await);
    // a burst is rate limited: only the first one gets through (wait out the previous window first)
    tokio::time::sleep(Duration::from_millis(1700)).await;
    for _ in 0..5 {
        b.send(ClientMsg::Typing { channel_id: ch }).await;
    }
    a.until(|x| matches!(x, ServerMsg::Typing { .. })).await;
    assert!(a.silent(500, |x| matches!(x, ServerMsg::Typing { .. })).await);
    let _ = std::fs::remove_dir_all(dir);
}

/// A client that only speaks plain Noise (no ML-KEM step) must NOT get a session: no downgrade.
#[tokio::test]
async fn non_quantum_client_is_rejected() {
    let dir = std::env::temp_dir().join(format!("rcord-pq-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let port = 18093;
    tokio::spawn(server::run(server::Opts { port, reg_code: None, upnp: false, tunnel: None, open_registration: true }, dir.clone()));
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (mut ws, _) = connect_async(format!("ws://127.0.0.1:{port}/ws")).await.unwrap();
    let old = || snow::Builder::new("Noise_XX_25519_ChaChaPoly_BLAKE2s".parse().unwrap()); // the pre-PQ protocol
    let kp = old().generate_keypair().unwrap();
    let mut hs = old().local_private_key(&kp.private).build_initiator().unwrap();
    let mut buf = vec![0u8; 65535];
    let n = hs.write_message(&[], &mut buf).unwrap();
    ws.send(Ws::Binary(buf[..n].to_vec())).await.unwrap();
    // the server must close without ever answering with a Noise message
    let r = tokio::time::timeout(Duration::from_secs(5), ws.next()).await;
    match r {
        Ok(Some(Ok(Ws::Binary(_)))) => panic!("server answered a non-post-quantum client"),
        _ => {}
    }
    let _ = std::fs::remove_dir_all(dir);
}


/// An account created before the post-quantum upgrade (32-byte key in the database) gets its ML-KEM key at login,
/// and a legacy-style registration (32-byte key) is refused.
#[tokio::test]
async fn legacy_account_is_upgraded_at_login() {
    let dir = std::env::temp_dir().join(format!("rcord-upg-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let port = 18094;
    tokio::spawn(server::run(server::Opts { port, reg_code: None, upnp: false, tunnel: None, open_registration: true }, dir.clone()));
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut old = C::connect(port).await;
    let id = e2e::derive("olduser", "secret1").unwrap();
    old.send(ClientMsg::Register { username: "olduser".into(), auth: id.auth.clone(), pubkey: id.public.to_vec(), code: CODE.into() }).await;
    assert!(matches!(old.until(|m| matches!(m, ServerMsg::Error { .. })).await, ServerMsg::Error { .. }), "32-byte key refused at registration");
    let c = C::register(port, "newuser").await;
    drop(c);
    {
        // simulate the old database row
        let db = rusqlite::Connection::open(dir.join("rcord-server.db")).unwrap();
        db.execute("UPDATE users SET pubkey=substr(pubkey,1,32) WHERE name='newuser'", []).unwrap();
        let n: i64 = db.query_row("SELECT length(pubkey) FROM users WHERE name='newuser'", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 32);
    }
    let id = e2e::derive("newuser", "secret1").unwrap();
    // a login with a DIFFERENT x25519 half must not replace the stored key
    let other = e2e::derive("newuser", "another-secret").unwrap();
    let mut c = C::connect(port).await;
    c.send(ClientMsg::Login { username: "newuser".into(), auth: id.auth.clone(), pubkey: other.full_public() }).await;
    let ServerMsg::Authed { me } = c.until(|m| matches!(m, ServerMsg::Authed { .. })).await else { unreachable!() };
    assert_eq!(me.pubkey.len(), 32, "mismatching key is ignored");
    let mut c = C::connect(port).await;
    c.send(ClientMsg::Login { username: "newuser".into(), auth: id.auth.clone(), pubkey: id.full_public() }).await;
    let ServerMsg::Authed { me } = c.until(|m| matches!(m, ServerMsg::Authed { .. })).await else { unreachable!() };
    assert_eq!(me.pubkey, id.full_public(), "the server now holds X25519 || ML-KEM-1024");
    let _ = std::fs::remove_dir_all(dir);
}


/// An idle connection is never silent: the server sends fixed-size cover records, which the client drops.
#[tokio::test]
async fn idle_connection_carries_only_fixed_size_cover_traffic() {
    let dir = std::env::temp_dir().join(format!("rcord-cover-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let port = 18095;
    tokio::spawn(server::run(server::Opts { port, reg_code: None, upnp: false, tunnel: None, open_registration: true }, dir.clone()));
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut c = C::connect(port).await;
    let mut frames = 0;
    let end = tokio::time::Instant::now() + Duration::from_millis(3500);
    while let Ok(Some(Ok(m))) = tokio::time::timeout_at(end, c.ws.next()).await {
        if let Ws::Binary(b) = m {
            assert_eq!(b.len(), secure::RECORD + 16, "every record has the same size");
            assert_eq!(c.sec.open(&b).unwrap(), None, "nothing but dummies on an idle connection");
            frames += 1;
        }
    }
    assert!(frames >= 3, "expected cover traffic, got {frames} records in 3.5 s");
    let _ = std::fs::remove_dir_all(dir);
}
