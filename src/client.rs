use crate::proto::*;
use crate::theme;
use crate::secure::{self, Secure};
use crate::{
    audio::{self, Sound},
    e2e, voice,
};
use chrono::{Local, TimeZone};
use eframe::egui::{self, Color32, RichText};
use futures_util::{SinkExt, StreamExt};
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio_tungstenite::tungstenite::Message as Ws;


/// The one server everybody uses: a Tor onion service plus its pinned key fingerprint.
/// It never changes as long as the server keeps `rcord-data/tor-server/hs/` and `rcord-data/server.key`.
pub const DEFAULT_SERVER: &str = "quxemgtz2qepcbdi6wq5j45zsjhxppy5facer3lbyvntjattbhl7qnyd.onion:80#a5888f4c-bf9b5c9c-a6740bb6-8330468d";

#[derive(serde::Serialize, serde::Deserialize, Default)]
struct Config {
    server: String,
    username: String,
    #[serde(default)]
    mute: bool,
}

enum NetEvent {
    Closed(String),
    Secured { fingerprint: String, newly_pinned: bool },
    Msg(ServerMsg),
    /// What the connection is doing right now ("Connecting to Tor, please wait...").
    Stage(String),
    /// Real-time Tor bootstrap progress, 0..=100.
    TorProgress(u8, String),
}

struct Net {
    tx: tokio::sync::mpsc::UnboundedSender<ClientMsg>,
    rx: std::sync::mpsc::Receiver<NetEvent>,
}

#[derive(Clone, Copy, PartialEq)]
enum Dialog {
    None,
    NewGuild,
    JoinGuild,
    NewChannel,
    Profile,
    Attach,
}

fn es<E: ToString>(e: E) -> String {
    e.to_string()
}

fn ws_url(s: &str) -> String {
    let s = s.trim().trim_end_matches('/');
    let s = if s.starts_with("ws://") || s.starts_with("wss://") { s.to_string() } else { format!("ws://{s}") };
    if s.ends_with("/ws") { s } else { format!("{s}/ws") }
}

/// "host:port#fingerprint" -> (ws url, expected fingerprint). The fingerprint makes even the
/// very first connection safe against impersonation.
fn parse_server(s: &str) -> (String, Option<String>) {
    let s = s.trim();
    match s.split_once('#') {
        Some((a, f)) => (ws_url(a), Some(f.trim().to_string()).filter(|f| !f.is_empty())),
        None => (ws_url(s), None),
    }
}

/// Pin the server's static key on first use; refuse to talk to it if the key ever changes.
/// Is this server address on the internet (as opposed to LAN/loopback/VPN)?
fn is_public_host(url: &str) -> bool {
    let rest = url.trim_start_matches("ws://").trim_start_matches("wss://");
    let hostport = rest.split('/').next().unwrap_or("");
    let host = if let Some(h) = hostport.strip_prefix('[') { h.split(']').next().unwrap_or("") } else { hostport.rsplit_once(':').map(|x| x.0).unwrap_or(hostport) };
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => !crate::netinfo::is_unroutable(ip),
        Err(_) => host != "localhost",
    }
}

fn check_pin(path: &Path, host: &str, key: &[u8], have_fp: bool) -> Result<bool, String> {
    let mut map: HashMap<String, String> = std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    let h = secure::hex(key);
    match map.get(host) {
        Some(k) if *k == h => Ok(false),
        Some(_) => Err(format!(
            "SERVER KEY CHANGED for {host}! Someone may be intercepting the connection. If the server was reinstalled and you trust it, delete its line from known_servers.json."
        )),
        None => {
            if !have_fp && is_public_host(host) {
                return Err("this address is on the internet, so rcord needs the server's fingerprint to be sure it is really your server. Ask the owner for the full address: host:port#fingerprint".into());
            }
            map.insert(host.to_string(), h);
            let _ = std::fs::write(path, serde_json::to_vec_pretty(&map).unwrap());
            Ok(true)
        }
    }
}

async fn recv_bin<R>(s: &mut R) -> Result<Vec<u8>, String>
where
    R: futures_util::Stream<Item = Result<Ws, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    match tokio::time::timeout(Duration::from_secs(10), s.next()).await {
        Ok(Some(Ok(Ws::Binary(b)))) => Ok(b),
        Ok(Some(Err(e))) => Err(es(e)),
        _ => Err("handshake failed (is this an rcord server?)".into()),
    }
}

/// Queues a message; the pacer decides when its records actually leave (see `secure::Pacer`).
fn send_enc(sec: &mut Secure, m: &ClientMsg) -> bool {
    sec.enqueue(&encode(m));
    true
}

/// "ws://xxxx.onion:80/ws" -> ("xxxx.onion", 80); None for any other host.
fn onion_target(url: &str) -> Option<(String, u16)> {
    let rest = url.strip_prefix("ws://").or_else(|| url.strip_prefix("wss://"))?;
    let hostport = rest.split('/').next()?;
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().ok()?),
        None => (hostport, 80),
    };
    host.to_ascii_lowercase().ends_with(".onion").then(|| (host.to_string(), port))
}

fn spawn_net(url: String, expect_fp: Option<String>, ctx: egui::Context, first: ClientMsg, known: PathBuf, slot: voice::Slot) -> Net {
    let (utx, mut urx) = tokio::sync::mpsc::unbounded_channel::<ClientMsg>();
    let (etx, erx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async move {
            let emit = |e: NetEvent| {
                let _ = etx.send(e);
                ctx.request_repaint();
            };
            let ws = if let Some((host, port)) = onion_target(&url) {
                // Tor (.onion) address: go through a SOCKS5 proxy (bundled tor, started on demand).
                // Reaching an onion service can take a while, hence the long timeouts.
                emit(NetEvent::Stage("Connecting to Tor, please wait...".into()));
                let data_dir = known.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| PathBuf::from("."));
                let tcp = async {
                    let report = |p: u8, t: String| emit(NetEvent::TorProgress(p, t));
                    let proxy = crate::onion::client_proxy(&data_dir, &report).await?;
                    emit(NetEvent::Stage("Reaching the server through Tor...".into()));
                    crate::onion::socks5_connect(&proxy, &host, port).await
                };
                let tcp = match tokio::time::timeout(Duration::from_secs(240), tcp).await {
                    Ok(Ok(t)) => t,
                    Ok(Err(e)) => return emit(NetEvent::Closed(format!("could not connect through Tor: {e}"))),
                    Err(_) => return emit(NetEvent::Closed("connection through Tor timed out".into())),
                };
                emit(NetEvent::Stage("Opening the encrypted channel...".into()));
                match tokio::time::timeout(
                    Duration::from_secs(60),
                    tokio_tungstenite::client_async(url.as_str(), tokio_tungstenite::MaybeTlsStream::Plain(tcp)),
                )
                .await
                {
                    Ok(Ok((ws, _))) => ws,
                    Ok(Err(e)) => return emit(NetEvent::Closed(format!("could not connect: {e}"))),
                    Err(_) => return emit(NetEvent::Closed("connection timed out".into())),
                }
            } else {
                match tokio::time::timeout(Duration::from_secs(10), tokio_tungstenite::connect_async(url.as_str())).await {
                    Ok(Ok((ws, _))) => ws,
                    Ok(Err(e)) => return emit(NetEvent::Closed(format!("could not connect: {e}"))),
                    Err(_) => return emit(NetEvent::Closed("connection timed out".into())),
                }
            };
            let (mut sink, mut stream) = ws.split();

            // ML-KEM-1024 + Noise XXpsk0 handshake; the server's identity key gets pinned (trust on first use).
            let hs_res: Result<(Secure, String, bool), String> = async {
                // post-quantum step first: ephemeral ML-KEM-1024 exchange -> PSK for Noise (hybrid with X25519)
                let (pq_msg, pq_pending) = crate::pq::client_start();
                sink.send(Ws::Binary(pq_msg)).await.map_err(es)?;
                let pq_reply = recv_bin(&mut stream).await?;
                let psk = crate::pq::client_finish(pq_pending, &pq_reply)
                    .ok_or("post-quantum key exchange failed (is the server an up-to-date rcord?)")?;
                let kp = secure::builder().generate_keypair().map_err(es)?;
                let mut hs = secure::builder_psk(&psk).local_private_key(&kp.private).build_initiator().map_err(es)?;
                let mut buf = vec![0u8; 65535];
                let n = hs.write_message(&[], &mut buf).map_err(es)?;
                sink.send(Ws::Binary(buf[..n].to_vec())).await.map_err(es)?;
                let m2 = recv_bin(&mut stream).await?;
                hs.read_message(&m2, &mut buf).map_err(es)?;
                let n = hs.write_message(&[], &mut buf).map_err(es)?;
                sink.send(Ws::Binary(buf[..n].to_vec())).await.map_err(es)?;
                let remote = hs.get_remote_static().ok_or("server sent no key")?.to_vec();
                if let Some(exp) = &expect_fp {
                    let got = secure::fingerprint(&remote);
                    if !exp.eq_ignore_ascii_case(&got) {
                        return Err(format!("server fingerprint mismatch! expected {exp}, got {got}. This may not be your server."));
                    }
                }
                let newly = check_pin(&known, &url, &remote, expect_fp.is_some())?;
                let sec = Secure::new(hs.into_transport_mode().map_err(es)?);
                Ok((sec, secure::fingerprint(&remote), newly))
            }
            .await;
            let (mut sec, fingerprint, newly_pinned) = match hs_res {
                Ok(x) => x,
                Err(e) => return emit(NetEvent::Closed(e)),
            };
            emit(NetEvent::Secured { fingerprint, newly_pinned });
            let _ = send_enc(&mut sec, &first);
            let mut pacer = secure::Pacer::new();
            let mut tick = Box::pin(tokio::time::sleep(Duration::from_millis(250)));

            loop {
                tokio::select! {
                    _ = &mut tick => {
                        let in_call = slot.lock().unwrap().is_some();
                        let Ok((frames, wait)) = pacer.pump(&mut sec, in_call) else { break };
                        let mut failed = false;
                        for f in frames {
                            if sink.send(Ws::Binary(f)).await.is_err() { failed = true; break; }
                        }
                        if failed { break; }
                        tick.as_mut().reset(tokio::time::Instant::now() + wait);
                    }
                    out = urx.recv() => match out {
                        Some(m) => { if !send_enc(&mut sec, &m) { break; } }
                        None => break,
                    },
                    inc = stream.next() => match inc {
                        Some(Ok(Ws::Binary(b))) => match sec.open(&b) {
                            Ok(Some(p)) => match decode::<ServerMsg>(&p) {
                                // call audio: decrypted and mixed right here, so it keeps flowing even if the window is hidden
                                Some(ServerMsg::VoiceData { channel_id, from, data }) => {
                                    let call = slot.lock().unwrap().clone();
                                    if let Some(c) = call { c.on_frame(channel_id, from, &data); }
                                }
                                Some(m) => emit(NetEvent::Msg(m)),
                                None => {}
                            },
                            Ok(None) => {}
                            Err(e) => return emit(NetEvent::Closed(format!("encryption error: {e}"))),
                        },
                        Some(Ok(Ws::Close(_))) | None => break,
                        Some(Err(e)) => return emit(NetEvent::Closed(es(e))),
                        _ => {}
                    },
                }
            }
            emit(NetEvent::Closed("disconnected".into()));
        });
    });
    Net { tx: utx, rx: erx }
}

// ---------- images ----------

fn clean_path(p: &str) -> String {
    p.trim().trim_matches('\'').trim_matches('"').trim_start_matches("file://").to_string()
}

fn png_bytes(img: &image::DynamicImage) -> Result<Vec<u8>, String> {
    let mut buf = vec![];
    img.write_to(&mut std::io::Cursor::new(&mut buf), image::ImageFormat::Png).map_err(es)?;
    Ok(buf)
}

/// Decodes, downsizes and RE-ENCODES the picture: this strips EXIF/GPS/camera metadata.
fn prepare_image(path: &str, avatar: bool) -> Result<Vec<u8>, String> {
    let path = clean_path(path);
    let len = std::fs::metadata(&path).map_err(|e| format!("cannot read file: {e}"))?.len();
    if len > 40_000_000 {
        return Err("file is too big".into());
    }
    let img = image::open(&path).map_err(|e| format!("not a supported image: {e}"))?;
    if avatar {
        return png_bytes(&img.resize_to_fill(128, 128, image::imageops::FilterType::Lanczos3));
    }
    let img = if img.width() > 1280 || img.height() > 1280 { img.resize(1280, 1280, image::imageops::FilterType::Triangle) } else { img };
    let out = if img.color().has_alpha() {
        png_bytes(&img)?
    } else {
        use image::ImageEncoder;
        let rgb = img.to_rgb8();
        let mut buf = vec![];
        image::codecs::jpeg::JpegEncoder::new_with_quality(&mut buf, 85)
            .write_image(rgb.as_raw(), rgb.width(), rgb.height(), image::ExtendedColorType::Rgb8)
            .map_err(es)?;
        buf
    };
    if out.len() > 5_500_000 {
        return Err("image is still too large after compression".into());
    }
    Ok(out)
}

fn decode_tex(ctx: &egui::Context, name: String, bytes: &[u8]) -> Option<egui::TextureHandle> {
    let mut r = image::ImageReader::new(std::io::Cursor::new(bytes)).with_guessed_format().ok()?;
    let mut l = image::Limits::default();
    l.max_image_width = Some(2048);
    l.max_image_height = Some(2048);
    l.max_alloc = Some(256 * 1024 * 1024);
    r.limits(l);
    let img = r.decode().ok()?.to_rgba8();
    let size = [img.width() as usize, img.height() as usize];
    Some(ctx.load_texture(name, egui::ColorImage::from_rgba_unmultiplied(size, img.as_raw()), egui::TextureOptions::LINEAR))
}

// ---------- ui helpers ----------

fn fmt_time(ts: i64) -> String {
    Local.timestamp_opt(ts, 0).single().map(|d| d.format("%H:%M").to_string()).unwrap_or_default()
}

/// "Today at 17:03", "Yesterday at 09:10" or "03/12/2026 17:03".
fn fmt_stamp(ts: i64) -> String {
    let Some(d) = Local.timestamp_opt(ts, 0).single() else { return String::new() };
    let (today, day) = (Local::now().date_naive(), d.date_naive());
    if day == today {
        format!("Today at {}", d.format("%H:%M"))
    } else if today.pred_opt() == Some(day) {
        format!("Yesterday at {}", d.format("%H:%M"))
    } else {
        d.format("%d/%m/%Y %H:%M").to_string()
    }
}

fn day_key(ts: i64) -> Option<chrono::NaiveDate> {
    Local.timestamp_opt(ts, 0).single().map(|d| d.date_naive())
}

fn day_label(ts: i64) -> String {
    Local.timestamp_opt(ts, 0).single().map(|d| d.format("%B %-d, %Y").to_string()).unwrap_or_default()
}

/// Does `content` contain "@name" as a whole word (case-insensitive)?
fn mentions(content: &str, name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let hay = content.to_lowercase();
    let needle = format!("@{}", name.to_lowercase());
    let mut start = 0;
    while let Some(p) = hay[start..].find(&needle) {
        let end = start + p + needle.len();
        if hay[end..].chars().next().map(|c| !c.is_alphanumeric() && c != '_').unwrap_or(true) {
            return true;
        }
        start = end;
    }
    false
}

/// Splits a message into (text, is_mention_of_me) pieces so "@me" can be highlighted like in Discord.
fn split_mentions(content: &str, name: &str) -> Vec<(String, bool)> {
    let lower = content.to_lowercase();
    if name.is_empty() || lower.len() != content.len() {
        return vec![(content.to_string(), false)];
    }
    let needle = format!("@{}", name.to_lowercase());
    let (mut out, mut start, mut last) = (vec![], 0usize, 0usize);
    while let Some(p) = lower[start..].find(&needle) {
        let (s, e) = (start + p, start + p + needle.len());
        let boundary = lower[e..].chars().next().map(|c| !c.is_alphanumeric() && c != '_').unwrap_or(true);
        if boundary && content.is_char_boundary(s) && content.is_char_boundary(e) {
            if s > last {
                out.push((content[last..s].to_string(), false));
            }
            out.push((content[s..e].to_string(), true));
            last = e;
        }
        start = e;
    }
    if last < content.len() || out.is_empty() {
        out.push((content[last..].to_string(), false));
    }
    out
}

enum MsgAction {
    Edit(i64),
    Delete(i64),
    Copy(String),
}

struct ChatView<'a> {
    users: &'a HashMap<i64, UserInfo>,
    avatars: &'a HashMap<i64, (i64, egui::TextureHandle)>,
    images: &'a HashMap<i64, Option<egui::TextureHandle>>,
    me: i64,
    me_name: &'a str,
    can_delete_all: bool,
    /// Live messages and when they arrived (entrance animation).
    fresh: &'a HashMap<i64, Instant>,
}

/// Draws the message list like Discord: avatar + name + time for the first message of a group, hover highlight,
/// highlighted mentions, date dividers. Right-click a message for Copy / Edit / Delete.
fn draw_chat(ui: &mut egui::Ui, list: &[Msg], v: &ChatView, need_img: &mut Vec<(i64, i64, i64)>, actions: &mut Vec<MsgAction>) {
    use egui::{pos2, vec2, Align2, FontId, Rect, Sense, Shape};
    ui.spacing_mut().item_spacing = vec2(0.0, 0.0);
    ui.add_space(8.0);
    let mut prev: Option<&Msg> = None;
    for m in list {
        let new_day = prev.map(|p| day_key(p.ts) != day_key(m.ts)).unwrap_or(true);
        if new_day {
            theme::day_divider(ui, &day_label(m.ts));
        }
        let head = new_day || prev.map(|p| p.author_id != m.author_id || m.ts - p.ts > 420).unwrap_or(true);
        if head && !new_day && prev.is_some() {
            ui.add_space(14.0);
        }
        let name = v.users.get(&m.author_id).map(|u| u.display.clone()).unwrap_or_else(|| format!("user {}", m.author_id));
        let mine = m.author_id == v.me;
        let can_del = mine || v.can_delete_all;
        let pinged = !mine && mentions(&m.content, v.me_name);
        let (x0, x1) = (ui.max_rect().left(), ui.max_rect().right());
        let bg = ui.painter().add(Shape::Noop);
        let content_w = (ui.available_width() - 16.0 - 40.0 - 12.0 - 24.0).max(120.0);
        // entrance of a live message: it rises into place (the space above it shrinks) while it fades in
        let enter = v.fresh.get(&m.id).map(|t| ease_out(t.elapsed().as_secs_f32() / MSG_IN_SECS)).unwrap_or(1.0);
        if enter < 1.0 {
            ui.ctx().request_repaint();
        }
        let row = ui
            .vertical(|ui| {
                if enter < 1.0 {
                    ui.set_opacity(enter);
                    ui.add_space((1.0 - enter) * 18.0);
                }
                ui.add_space(2.0);
                ui.horizontal_top(|ui| {
                    ui.add_space(16.0);
                    if head {
                        let r = theme::avatar(ui, v.avatars.get(&m.author_id).map(|a| &a.1), &name, 40.0);
                        let _ = r;
                    } else {
                        ui.add_space(40.0);
                    }
                    ui.add_space(12.0);
                    ui.vertical(|ui| {
                        ui.set_max_width(content_w);
                        if head {
                            ui.horizontal(|ui| {
                                ui.label(theme::bold(&name, 15.5).color(theme::TEXT_HI));
                                ui.add_space(8.0);
                                ui.label(RichText::new(fmt_stamp(m.ts)).size(12.0).color(theme::MUTED));
                            });
                            ui.add_space(1.0);
                        }
                        let mut menu = |ui: &mut egui::Ui| {
                            if !m.content.is_empty() && ui.button("Copy text").clicked() {
                                actions.push(MsgAction::Copy(m.content.clone()));
                                ui.close_menu();
                            }
                            if mine && ui.button("Edit message").clicked() {
                                actions.push(MsgAction::Edit(m.id));
                                ui.close_menu();
                            }
                            if can_del && ui.add(egui::Button::new(RichText::new("Delete message").color(Color32::from_rgb(250, 119, 124)))).clicked() {
                                actions.push(MsgAction::Delete(m.id));
                                ui.close_menu();
                            }
                        };
                        if !m.content.is_empty() {
                            let font = FontId::proportional(15.5);
                            let mut job = egui::text::LayoutJob::default();
                            for (seg, mention) in split_mentions(&m.content, v.me_name) {
                                job.append(
                                    &seg,
                                    0.0,
                                    egui::TextFormat {
                                        font_id: font.clone(),
                                        color: if mention { Color32::from_rgb(201, 205, 251) } else { theme::TEXT },
                                        background: if mention { Color32::from_rgb(62, 68, 130) } else { Color32::TRANSPARENT },
                                        line_height: Some(22.0),
                                        ..Default::default()
                                    },
                                );
                            }
                            if m.edited {
                                job.append(" (edited)", 0.0, egui::TextFormat { font_id: FontId::proportional(11.5), color: theme::MUTED, line_height: Some(22.0), ..Default::default() });
                            }
                            let r = ui.add(egui::Label::new(job).sense(Sense::click()));
                            r.context_menu(&mut menu);
                        }
                        if let Some(id) = m.image_id {
                            match v.images.get(&id) {
                                Some(Some(t)) => {
                                    let s = t.size_vec2();
                                    let k = (420.0 / s.x).min(320.0 / s.y).min(1.0);
                                    ui.add_space(4.0);
                                    let r = ui.add(egui::Image::new((t.id(), s * k)).rounding(8.0).sense(Sense::click()));
                                    r.context_menu(&mut menu);
                                }
                                Some(None) => {
                                    ui.label(RichText::new("[image unavailable]").color(theme::MUTED));
                                }
                                None => {
                                    ui.label(RichText::new("loading image...").color(theme::MUTED));
                                    if !need_img.iter().any(|x| x.0 == id) {
                                        need_img.push((id, m.channel_id, m.author_id));
                                    }
                                }
                            }
                        }
                    });
                });
                ui.add_space(2.0);
            })
            .response
            .rect;
        let full = Rect::from_min_max(pos2(x0, row.top()), pos2(x1, row.bottom()));
        let hovered = ui.rect_contains_pointer(full);
        let ht = ui.ctx().animate_bool_with_time(egui::Id::new(("msg_hover", m.id)), hovered, 0.12);
        if pinged || ht > 0.01 {
            let fill = if pinged {
                theme::mix(Color32::from_rgb(66, 61, 54), Color32::from_rgb(72, 66, 54), ht)
            } else {
                theme::MSG_HOVER.gamma_multiply(ht)
            };
            ui.painter().set(bg, Shape::rect_filled(full, 0.0, fill));
        }
        if pinged {
            ui.painter().rect_filled(Rect::from_min_size(full.min, vec2(2.0, full.height())), 0.0, theme::YELLOW);
        }
        if ht > 0.01 && !head {
            ui.painter().text(pos2(x0 + 16.0 + 20.0, full.top() + 2.0 + 11.0), Align2::CENTER_CENTER, fmt_time(m.ts), FontId::proportional(11.0), theme::MUTED.gamma_multiply(ht));
        }
        prev = Some(m);
    }
    ui.add_space(16.0);
}

/// One row of the friends list: avatar, name, "@handle", and `buttons` on the right.
fn person_row(ui: &mut egui::Ui, tex: Option<&egui::TextureHandle>, u: &UserInfo, sub: &str, buttons: impl FnOnce(&mut egui::Ui)) {
    use egui::{pos2, vec2, Align, Align2, FontId, Layout, Rect, Sense};
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 62.0), Sense::hover());
    let inner = rect.shrink2(vec2(20.0, 0.0));
    if ui.rect_contains_pointer(rect) {
        ui.painter().rect_filled(rect.shrink2(vec2(10.0, 2.0)), 8.0, theme::MSG_HOVER);
    }
    ui.painter().hline(inner.x_range(), rect.top(), egui::Stroke::new(1.0, theme::DIVIDER));
    let a = Rect::from_center_size(pos2(inner.left() + 20.0, rect.center().y), vec2(40.0, 40.0));
    theme::avatar_in(ui, a, tex, &u.display);
    let p = ui.painter().with_clip_rect(Rect::from_min_max(inner.min, pos2(inner.right() - 190.0, inner.max.y)));
    p.text(pos2(a.right() + 14.0, rect.center().y - 9.0), Align2::LEFT_CENTER, &u.display, theme::bold_font(15.5), theme::TEXT_HI);
    p.text(pos2(a.right() + 14.0, rect.center().y + 10.0), Align2::LEFT_CENTER, sub, FontId::proportional(13.0), theme::MUTED);
    ui.allocate_new_ui(egui::UiBuilder::new().max_rect(Rect::from_min_max(inner.min, inner.max)), |ui| {
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            buttons(ui)
        });
    });
}

/// Friends page; `tab` is 0 = All, 1 = Pending, 2 = Add Friend (the tabs live in the header bar).
#[allow(clippy::too_many_arguments)]
fn friends_page(
    ui: &mut egui::Ui,
    tab: u8,
    friends: &[UserInfo],
    incoming: &[UserInfo],
    outgoing: &[UserInfo],
    avatars: &HashMap<i64, (i64, egui::TextureHandle)>,
    input: &mut String,
    out: &mut Vec<ClientMsg>,
) {
    let tex = |u: &UserInfo| avatars.get(&u.id).map(|a| &a.1);
    let section = |ui: &mut egui::Ui, text: String| {
        ui.add_space(16.0);
        ui.horizontal(|ui| {
            ui.add_space(20.0);
            ui.label(theme::bold(text, 12.0).color(theme::MUTED));
        });
        ui.add_space(8.0);
    };
    let empty = |ui: &mut egui::Ui, text: &str| {
        ui.add_space(60.0);
        ui.vertical_centered(|ui| ui.label(RichText::new(text).color(theme::MUTED)));
    };
    ui.spacing_mut().item_spacing.y = 0.0;
    match tab {
        2 => {
            ui.add_space(20.0);
            ui.horizontal(|ui| {
                ui.add_space(20.0);
                ui.vertical(|ui| {
                    ui.label(theme::bold("ADD FRIEND", 16.0).color(theme::TEXT_HI));
                    ui.add_space(4.0);
                    ui.label(RichText::new("You can add friends with their username.").color(theme::MUTED));
                    ui.add_space(14.0);
                    let w = (ui.available_width() - 20.0).clamp(300.0, 760.0);
                    let mut go = false;
                    egui::Frame::none().fill(theme::FIELD).rounding(8.0).inner_margin(egui::Margin::symmetric(14.0, 10.0)).show(ui, |ui| {
                        ui.set_width(w - 28.0);
                        ui.horizontal(|ui| {
                            let r = ui.add(
                                egui::TextEdit::singleline(input)
                                    .frame(false)
                                    .margin(egui::Margin::ZERO)
                                    .hint_text(RichText::new("You can add friends with their username").color(theme::DIM))
                                    .desired_width(w - 28.0 - 190.0),
                            );
                            if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                                go = true;
                            }
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.add_enabled_ui(!input.trim().is_empty(), |ui| {
                                    if theme::button_small(ui, "Send Friend Request", theme::Btn::Primary).clicked() {
                                        go = true;
                                    }
                                });
                            });
                        });
                    });
                    if go && !input.trim().is_empty() {
                        out.push(ClientMsg::FriendRequest { username: input.trim().to_string() });
                        input.clear();
                    }
                });
            });
        }
        1 => {
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                if incoming.is_empty() && outgoing.is_empty() {
                    empty(ui, "There are no pending friend requests.");
                    return;
                }
                section(ui, format!("PENDING - {}", incoming.len() + outgoing.len()));
                for u in incoming {
                    person_row(ui, tex(u), u, "Incoming Friend Request", |ui| {
                        if theme::button_small(ui, "Decline", theme::Btn::Secondary).clicked() {
                            out.push(ClientMsg::FriendRemove { id: u.id });
                        }
                        if theme::button_small(ui, "Accept", theme::Btn::Success).clicked() {
                            out.push(ClientMsg::FriendAccept { id: u.id });
                        }
                    });
                }
                for u in outgoing {
                    person_row(ui, tex(u), u, "Outgoing Friend Request", |ui| {
                        if theme::button_small(ui, "Cancel", theme::Btn::Secondary).clicked() {
                            out.push(ClientMsg::FriendRemove { id: u.id });
                        }
                    });
                }
            });
        }
        _ => {
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                if friends.is_empty() {
                    empty(ui, "No friends yet. Use \"Add Friend\" to send a request.");
                    return;
                }
                section(ui, format!("ALL FRIENDS - {}", friends.len()));
                for u in friends {
                    person_row(ui, tex(u), u, &format!("@{}", u.name), |ui| {
                        if theme::button_small(ui, "Remove", theme::Btn::Secondary).clicked() {
                            out.push(ClientMsg::FriendRemove { id: u.id });
                        }
                        if theme::button_small(ui, "Message", theme::Btn::Primary).clicked() {
                            out.push(ClientMsg::OpenDm { id: u.id });
                        }
                    });
                }
            });
        }
    }
}

// ---------- app ----------

struct App {
    cfg: Config,
    dir: PathBuf,
    password: String,
    reg_code: String,
    net: Option<Net>,
    status: String,
    /// A connection attempt is in progress (login screen shows `stage` and the Tor progress bar).
    connecting: bool,
    stage: String,
    tor_pct: Option<u8>,
    tor_line: String,
    authed: bool,
    me: Option<UserInfo>,
    identity: Option<e2e::Identity>,
    pending_identity: Option<e2e::Identity>,
    server_id: String,
    fingerprint: String,
    pins: HashMap<String, String>,
    key_warn: HashSet<i64>,
    key_cache: HashMap<i64, (Vec<u8>, std::sync::Arc<e2e::Link>)>,
    /// Group keys of the servers I belong to (kept in memory only; fetched from the server sealed for me).
    gkeys: HashMap<i64, [u8; 32]>,
    guilds: Vec<GuildInfo>,
    friends: Vec<UserInfo>,
    incoming: Vec<UserInfo>,
    outgoing: Vec<UserInfo>,
    dms: Vec<DmInfo>,
    home: bool,
    sel_guild: Option<i64>,
    sel_chan: Option<i64>,
    msgs: HashMap<i64, Vec<Msg>>,
    unread: HashMap<i64, Vec<(i64, bool)>>,
    users: HashMap<i64, UserInfo>,
    user_pending: HashSet<i64>,
    avatars: HashMap<i64, (i64, egui::TextureHandle)>,
    av_pending: HashSet<i64>,
    images: HashMap<i64, Option<egui::TextureHandle>>,
    img_pending: HashSet<i64>,
    img_ctx: HashMap<i64, (i64, i64)>,
    input: String,
    editing: Option<i64>,
    attach: Option<(String, Vec<u8>)>,
    friend_input: String,
    friends_tab: u8,
    dlg: Dialog,
    dlg_text: String,
    dlg_text2: String,
    dlg_voice: bool,
    audio: std::sync::mpsc::Sender<Sound>,
    // ---- voice ----
    voice_rooms: HashMap<i64, Vec<(i64, bool)>>,
    call: Option<ActiveCall>,
    /// Somebody is calling me: (DM channel, caller, since when).
    ring_in: Option<(i64, i64, Instant)>,
    ring_sound: RingSound,
    notice: Option<(String, Instant)>,
    voice_slot: voice::Slot,
    // ---- animations / typing hints ----
    /// Who is typing, per channel: (user id, last time we heard it).
    typing: HashMap<i64, Vec<(i64, Instant)>>,
    /// Text of the "x is typing..." strip, kept while it fades out.
    typing_label: String,
    /// Last time I told the server that I am typing.
    typing_sent: Option<Instant>,
    /// Messages that arrived live (not from history): id -> arrival, drives the slide-up/fade-in.
    fresh: HashMap<i64, Instant>,
    /// When the open channel was selected / its history arrived, drives a short fade-in of the message list.
    chan_enter: Instant,
    /// Phone layout: true while the chat page is shown (false: the list of servers/channels).
    m_chat: bool,
}

/// Windows narrower than this (in points) get the phone layout: one page at a time.
const MOBILE_W: f32 = 700.0;

/// A "x is typing" hint expires this long after the last one.
const TYPING_TTL: Duration = Duration::from_secs(6);
/// While I type, I tell the server at most this often.
const TYPING_SEND_EVERY: Duration = Duration::from_secs(3);
/// Entrance animation of a live message.
const MSG_IN_SECS: f32 = 0.42;

/// Smooth deceleration (0..1 -> 0..1): fast start, soft landing.
fn ease_out(t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    1.0 - (1.0 - t).powi(3)
}

/// "Alice is typing...", "Alice and Bob are typing...", "Several people are typing..."
fn typing_text(names: &[String]) -> String {
    match names.len() {
        0 => String::new(),
        1 => format!("{} is typing", names[0]),
        2 => format!("{} and {} are typing", names[0], names[1]),
        3 => format!("{}, {} and {} are typing", names[0], names[1], names[2]),
        _ => "Several people are typing".to_string(),
    }
}

/// A call ends by itself when you have been the only one in it this long.
const ALONE_LIMIT: Duration = Duration::from_secs(180);
/// An unanswered incoming call stops ringing after this long.
const RING_LIMIT: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, PartialEq)]
enum RingSound {
    Off,
    Incoming,
    Outgoing,
}

struct ActiveCall {
    ch: i64,
    call: Arc<voice::Call>,
    /// Participants I already sent my sender key to.
    keys_sent: HashSet<i64>,
    /// Sender keys received before I knew the sender's public key.
    pending_keys: Vec<(i64, Vec<u8>)>,
    alone_since: Option<Instant>,
    /// Somebody else has been in this call at some point (so "alone" means they left, not "still ringing").
    had_peer: bool,
    dm: bool,
}

impl App {
    fn save(&self) {
        let _ = std::fs::write(self.dir.join("client.json"), serde_json::to_vec_pretty(&self.cfg).unwrap());
    }

    fn save_pins(&self) {
        let _ = std::fs::write(self.dir.join("known_keys.json"), serde_json::to_vec_pretty(&self.pins).unwrap());
    }

    fn my_id(&self) -> i64 {
        self.me.as_ref().map(|m| m.id).unwrap_or(0)
    }

    fn send(&self, m: ClientMsg) {
        if let Some(n) = &self.net {
            let _ = n.tx.send(m);
        }
    }

    fn auth(&mut self, ctx: &egui::Context, register: bool) {
        if self.connecting {
            return;
        }
        let u = self.cfg.username.trim().to_string();
        if u.is_empty() || self.password.len() < 6 {
            self.status = "enter a username and a password of at least 6 characters".into();
            return;
        }
        // The password never leaves this machine: only a derived login key is sent (see e2e.rs).
        let id = match e2e::derive(&u, &self.password) {
            Ok(i) => i,
            Err(e) => {
                self.status = e;
                return;
            }
        };
        let m = if register {
            ClientMsg::Register { username: u, auth: id.auth.clone(), pubkey: id.full_public(), code: self.reg_code.clone() }
        } else {
            ClientMsg::Login { username: u, auth: id.auth.clone(), pubkey: id.full_public() }
        };
        self.pending_identity = Some(id);
        if self.net.is_none() {
            let (url, fp) = parse_server(&self.cfg.server);
            self.server_id = url.clone();
            self.net = Some(spawn_net(url, fp, ctx.clone(), m, self.dir.join("known_servers.json"), self.voice_slot.clone()));
            self.status.clear();
            self.connecting = true;
            self.stage = "Connecting...".into();
            self.tor_pct = None;
            self.tor_line.clear();
        } else {
            self.status.clear();
            self.connecting = true;
            self.stage = "Logging in...".into();
            self.tor_pct = None;
            self.send(m);
        }
    }

    fn select_channel(&mut self, id: i64) {
        if self.editing.take().is_some() {
            self.input.clear();
        }
        self.sel_chan = Some(id);
        self.chan_enter = Instant::now();
        self.unread.remove(&id);
        self.send(ClientMsg::History { channel_id: id });
    }

    fn reset_session(&mut self) {
        self.end_call(None);
        self.voice_rooms.clear();
        self.ring_in = None;
        self.sync_ring();
        self.net = None;
        self.connecting = false;
        self.tor_pct = None;
        self.authed = false;
        self.me = None;
        self.identity = None;
        self.pending_identity = None;
        self.password.clear();
        self.key_warn.clear();
        self.key_cache.clear();
        self.gkeys.clear();
        self.guilds.clear();
        self.friends.clear();
        self.incoming.clear();
        self.outgoing.clear();
        self.dms.clear();
        self.msgs.clear();
        self.unread.clear();
        self.users.clear();
        self.user_pending.clear();
        self.avatars.clear();
        self.av_pending.clear();
        self.images.clear();
        self.img_pending.clear();
        self.img_ctx.clear();
        self.sel_guild = None;
        self.sel_chan = None;
        self.home = true;
        self.attach = None;
        self.editing = None;
        self.input.clear();
        self.typing.clear();
        self.typing_sent = None;
        self.fresh.clear();
        self.m_chat = false;
        self.dlg = Dialog::None;
    }

    fn need_user(&mut self, id: i64) {
        if !self.users.contains_key(&id) && self.user_pending.insert(id) {
            self.send(ClientMsg::GetUser { id });
        }
    }

    /// Trust-on-first-use pin for friends' DM keys: a changed key blocks sending until confirmed.
    fn pin_user_key(&mut self, u: &UserInfo) {
        if (u.pubkey.len() != 32 && u.pubkey.len() != e2e::PUB_LEN) || u.id == self.my_id() {
            return;
        }
        let key = format!("{}|{}", self.server_id, u.name.to_lowercase());
        let h = secure::hex(&u.pubkey);
        match self.pins.get(&key) {
            Some(k) if *k == h => {
                self.key_warn.remove(&u.id);
            }
            // the friend upgraded to the post-quantum identity: same X25519 key plus an ML-KEM part. Accept silently.
            // (The opposite, a post-quantum key replaced by a 32-byte one, is a downgrade and stays a warning.)
            Some(k) if u.pubkey.len() == e2e::PUB_LEN && k.len() == 64 && h.starts_with(k.as_str()) => {
                self.pins.insert(key, h);
                self.save_pins();
                self.key_warn.remove(&u.id);
            }
            Some(_) => {
                self.key_warn.insert(u.id);
            }
            None => {
                self.pins.insert(key, h);
                self.save_pins();
            }
        }
    }

    fn trust_key(&mut self, id: i64) {
        if let Some(u) = self.users.get(&id).cloned() {
            let key = format!("{}|{}", self.server_id, u.name.to_lowercase());
            self.pins.insert(key, secure::hex(&u.pubkey));
            self.save_pins();
        }
        self.key_warn.remove(&id);
    }

    fn learn_user(&mut self, u: UserInfo) {
        if u.avatar_rev > 0 && self.avatars.get(&u.id).map(|a| a.0) != Some(u.avatar_rev) && self.av_pending.insert(u.id) {
            self.send(ClientMsg::GetAvatar { id: u.id });
        }
        if self.me.as_ref().map(|m| m.id) == Some(u.id) {
            self.me = Some(u.clone());
        }
        self.pin_user_key(&u);
        self.user_pending.remove(&u.id);
        self.users.insert(u.id, u);
    }

    // ----- end-to-end encrypted DMs -----

    fn peer_of(&self, ch: i64) -> Option<UserInfo> {
        self.dms.iter().find(|d| d.channel_id == ch).map(|d| self.users.get(&d.user.id).cloned().unwrap_or_else(|| d.user.clone()))
    }

    /// Quantum-resistant link (X25519 + ML-KEM-1024) with a friend; None if they have not upgraded yet.
    fn dm_key_for(&mut self, peer: &UserInfo) -> Option<std::sync::Arc<e2e::Link>> {
        if let Some((pk, k)) = self.key_cache.get(&peer.id) {
            if *pk == peer.pubkey {
                return Some(k.clone());
            }
        }
        let k = std::sync::Arc::new(self.identity.as_ref()?.link(&peer.pubkey)?);
        self.key_cache.insert(peer.id, (peer.pubkey.clone(), k.clone()));
        Some(k)
    }

    /// Reads a message written before the post-quantum upgrade (X25519-only key). Never used to write.
    fn legacy_text(&self, peer: &UserInfo, aad: &[u8], s: &str) -> Option<String> {
        let k = self.identity.as_ref()?.legacy_dm_key(&peer.pubkey)?;
        e2e::open_text(&k, aad, s)
    }

    fn dm_key_checked(&mut self, ch: i64) -> Result<std::sync::Arc<e2e::Link>, String> {
        let peer = self.peer_of(ch).ok_or("unknown conversation")?;
        if self.key_warn.contains(&peer.id) {
            return Err(format!("{}'s encryption key changed! Compare the safety number with them, then click 'Trust new key'.", peer.display));
        }
        if peer.pubkey.len() != e2e::PUB_LEN {
            return Err(format!("{} has not updated rcord yet (no quantum-resistant key): nothing is sent to them with weaker encryption. Ask them to update and log in once.", peer.display));
        }
        self.dm_key_for(&peer).ok_or_else(|| "cannot encrypt: missing key (log in again)".to_string())
    }

    fn guild_of_chan(&self, ch: i64) -> Option<i64> {
        self.guilds.iter().find(|g| g.channels.iter().any(|c| c.id == ch)).map(|g| g.id)
    }

    fn gk_aad(guild: i64, from: i64, to: i64) -> Vec<u8> {
        let mut a = e2e::aad(guild, from, "gkey");
        a.extend_from_slice(&to.to_le_bytes());
        a
    }

    /// Re-request the history of the loaded channels of a server (after its group key arrived).
    fn refresh_guild_history(&mut self, g: i64) {
        let chans: Vec<i64> = self.guilds.iter().find(|x| x.id == g).map(|x| x.channels.iter().filter(|c| !c.voice).map(|c| c.id).collect()).unwrap_or_default();
        for c in chans {
            if self.msgs.contains_key(&c) || self.sel_chan == Some(c) {
                self.send(ClientMsg::History { channel_id: c });
            }
        }
    }

    fn decrypt_msg(&mut self, m: &mut Msg) {
        if m.content.is_empty() {
            return;
        }
        let Some(peer) = self.peer_of(m.channel_id) else {
            if let Some(g) = self.guild_of_chan(m.channel_id) {
                if !m.content.starts_with(e2e::PREFIX) {
                    m.content = format!("[unencrypted] {}", m.content); // written before servers were encrypted
                    return;
                }
                let Some(key) = self.gkeys.get(&g).copied() else {
                    m.content = "[waiting for the group key...]".into();
                    return;
                };
                m.content = e2e::open_text(&key, &e2e::aad(m.channel_id, m.author_id, "gmsg"), &m.content).unwrap_or_else(|| "[could not decrypt]".into());
            }
            return;
        };
        if !m.content.starts_with(e2e::PREFIX) {
            m.content = "[unencrypted message ignored]".into();
            return;
        }
        let aad = e2e::aad(m.channel_id, m.author_id, "msg");
        let opened = match self.dm_key_for(&peer) {
            Some(link) => link.open_text(&aad, &m.content),
            // friend not upgraded yet: only their old (pre-quantum) messages can still be read
            None => self.legacy_text(&peer, &aad, &m.content),
        };
        m.content = opened.unwrap_or_else(|| "[could not decrypt]".into());
    }

    fn redecrypt_all(&mut self) {
        let mut all = std::mem::take(&mut self.msgs);
        for (ch, list) in all.iter_mut() {
            if self.peer_of(*ch).is_some() {
                for m in list.iter_mut().filter(|m| m.content.starts_with(e2e::PREFIX)) {
                    self.decrypt_msg(m);
                }
            }
        }
        self.msgs = all;
    }

    /// Text as it goes on the wire: plaintext in channels, ciphertext in DMs.
    fn wire_text(&mut self, ch: i64, text: &str) -> Result<String, String> {
        if text.is_empty() {
            return Ok(String::new());
        }
        if self.peer_of(ch).is_none() {
            let g = self.guild_of_chan(ch).ok_or("unknown channel")?;
            let key = self.gkeys.get(&g).copied().ok_or("no group key yet: waiting for a member to share it")?;
            if text.len() > 2900 {
                return Err("message too long (max about 2900 characters)".into());
            }
            return Ok(e2e::seal_text(&key, &e2e::aad(ch, self.my_id(), "gmsg"), text));
        }
        if text.len() > 2900 {
            return Err("DM too long (max about 2900 characters)".into());
        }
        let link = self.dm_key_checked(ch)?;
        Ok(link.seal_text(&e2e::aad(ch, self.my_id(), "msg"), text))
    }

    fn wire_image(&mut self, ch: i64) -> Result<Option<Vec<u8>>, String> {
        let Some((_, bytes)) = self.attach.clone() else { return Ok(None) };
        if self.peer_of(ch).is_none() {
            let g = self.guild_of_chan(ch).ok_or("unknown channel")?;
            let key = self.gkeys.get(&g).copied().ok_or("no group key yet: waiting for a member to share it")?;
            return Ok(Some(e2e::seal(&key, &e2e::aad(ch, self.my_id(), "gimg"), &bytes)));
        }
        let link = self.dm_key_checked(ch)?;
        Ok(Some(link.seal(&e2e::aad(ch, self.my_id(), "img"), &bytes)))
    }

    // ----- network events -----

    fn poll(&mut self, ctx: &egui::Context) {
        let mut evs = vec![];
        if let Some(n) = &self.net {
            while let Ok(e) = n.rx.try_recv() {
                evs.push(e);
            }
        }
        let focused = ctx.input(|i| i.focused);
        for e in evs {
            match e {
                NetEvent::Closed(s) => {
                    self.reset_session();
                    self.status = s;
                }
                NetEvent::Stage(t) => self.stage = t,
                NetEvent::TorProgress(p, t) => {
                    self.tor_pct = Some(p);
                    self.tor_line = t;
                }
                NetEvent::Secured { fingerprint, newly_pinned } => {
                    self.stage = "Logging in...".into();
                    self.tor_pct = None;
                    self.fingerprint = fingerprint;
                    if newly_pinned {
                        self.status = format!("new server pinned, fingerprint {}", self.fingerprint);
                    }
                }
                NetEvent::Msg(m) => match m {
                    ServerMsg::Authed { me } => {
                        self.connecting = false;
                        self.authed = true;
                        self.cfg.username = me.name.clone();
                        self.status.clear();
                        self.identity = self.pending_identity.take();
                        self.password.clear();
                        self.me = Some(me.clone());
                        if self.identity.as_ref().map(|i| i.full_public() != me.pubkey).unwrap_or(false) {
                            self.identity = None;
                            self.status = "your encryption key does not match the server's copy; DMs are disabled".into();
                        }
                        self.learn_user(me);
                        self.save();
                    }
                    ServerMsg::Error { msg } => {
                        self.connecting = false;
                        self.status = msg;
                    }
                    ServerMsg::Guilds { guilds } => {
                        self.guilds = guilds;
                        let gids: Vec<i64> = self.guilds.iter().map(|g| g.id).collect();
                        for g in gids {
                            if self.gkeys.contains_key(&g) {
                                self.send(ClientMsg::GuildKeyNeeded { guild_id: g });
                            } else {
                                self.send(ClientMsg::GuildKeyGet { guild_id: g });
                            }
                        }
                        let ok = self.sel_guild.map(|g| self.guilds.iter().any(|x| x.id == g)).unwrap_or(false);
                        if !ok {
                            self.sel_guild = self.guilds.first().map(|g| g.id);
                            if !self.home {
                                self.sel_chan = None;
                            }
                        }
                        if !self.home {
                            let chans: Vec<i64> = self
                                .guilds
                                .iter()
                                .find(|g| Some(g.id) == self.sel_guild)
                                .map(|g| g.channels.iter().filter(|c| !c.voice).map(|c| c.id).collect())
                                .unwrap_or_default();
                            if !self.sel_chan.map(|c| chans.contains(&c)).unwrap_or(false) {
                                match chans.first() {
                                    Some(&c) => self.select_channel(c),
                                    None => self.sel_chan = None,
                                }
                            }
                        }
                    }
                    ServerMsg::Friends { friends, incoming, outgoing } => {
                        for u in friends.iter().chain(&incoming).chain(&outgoing) {
                            self.learn_user(u.clone());
                        }
                        self.friends = friends;
                        self.incoming = incoming;
                        self.outgoing = outgoing;
                    }
                    ServerMsg::Dms { dms } => {
                        for d in &dms {
                            self.learn_user(d.user.clone());
                        }
                        self.dms = dms;
                        self.redecrypt_all();
                    }
                    ServerMsg::DmOpened { channel_id } => {
                        self.home = true;
                        self.select_channel(channel_id);
                    }
                    ServerMsg::History { channel_id, messages } => {
                        let mut messages = messages;
                        for m in messages.iter_mut() {
                            self.decrypt_msg(m);
                            self.need_user(m.author_id);
                        }
                        // first load of the open channel: let the list fade in instead of popping
                        if self.sel_chan == Some(channel_id) && self.msgs.get(&channel_id).map(|v| v.is_empty()).unwrap_or(true) {
                            self.chan_enter = Instant::now();
                        }
                        self.msgs.insert(channel_id, messages);
                    }
                    ServerMsg::New { msg } => {
                        let mut msg = msg;
                        self.decrypt_msg(&mut msg);
                        self.need_user(msg.author_id);
                        let me_id = self.my_id();
                        if msg.author_id != me_id {
                            let viewing = self.sel_chan == Some(msg.channel_id) && focused;
                            if !viewing {
                                let me_name = self.me.as_ref().map(|m| m.name.clone()).unwrap_or_default();
                                let ping = self.peer_of(msg.channel_id).is_some() || mentions(&msg.content, &me_name);
                                self.unread.entry(msg.channel_id).or_default().push((msg.id, ping));
                                if ping && !self.cfg.mute {
                                    let _ = self.audio.send(Sound::Ping);
                                }
                            }
                        }
                        // whoever wrote is not typing any more
                        if let Some(t) = self.typing.get_mut(&msg.channel_id) {
                            t.retain(|(u, _)| *u != msg.author_id);
                        }
                        let v = self.msgs.entry(msg.channel_id).or_default();
                        if v.last().map(|l| l.id < msg.id).unwrap_or(true) {
                            self.fresh.insert(msg.id, Instant::now());
                            v.push(msg);
                        }
                    }
                    ServerMsg::Typing { channel_id, user } => {
                        if user != self.my_id() {
                            self.need_user(user);
                            let t = self.typing.entry(channel_id).or_default();
                            match t.iter_mut().find(|(u, _)| *u == user) {
                                Some(e) => e.1 = Instant::now(),
                                None => t.push((user, Instant::now())),
                            }
                        }
                    }
                    ServerMsg::Edited { msg } => {
                        let mut msg = msg;
                        self.decrypt_msg(&mut msg);
                        if let Some(v) = self.msgs.get_mut(&msg.channel_id) {
                            if let Some(x) = v.iter_mut().find(|x| x.id == msg.id) {
                                *x = msg;
                            }
                        }
                    }
                    ServerMsg::Deleted { channel_id, id } => {
                        // The message and its notification vanish without a trace.
                        if let Some(v) = self.msgs.get_mut(&channel_id) {
                            v.retain(|m| m.id != id);
                        }
                        for v in self.unread.values_mut() {
                            v.retain(|(mid, _)| *mid != id);
                        }
                        self.unread.retain(|_, v| !v.is_empty());
                        if self.editing == Some(id) {
                            self.editing = None;
                            self.input.clear();
                        }
                    }
                    ServerMsg::VoiceRoom { channel_id, members } => {
                        for (u, _) in &members {
                            self.need_user(*u);
                        }
                        let ids: HashSet<i64> = members.iter().map(|m| m.0).collect();
                        if members.is_empty() {
                            self.voice_rooms.remove(&channel_id);
                        } else {
                            self.voice_rooms.insert(channel_id, members);
                        }
                        if let Some(ac) = &mut self.call {
                            if ac.ch == channel_id {
                                // whoever left loses their key; if they come back they send a new one
                                ac.keys_sent.retain(|u| ids.contains(u));
                                ac.pending_keys.retain(|(u, _)| ids.contains(u));
                                ac.call.retain_peers(&ids);
                            }
                        }
                    }
                    ServerMsg::VoiceRing { channel_id, from } => {
                        self.need_user(from);
                        if self.call.as_ref().map(|c| c.ch) != Some(channel_id) {
                            self.ring_in = Some((channel_id, from, Instant::now()));
                            if self.call.is_some() && !self.cfg.mute {
                                let _ = self.audio.send(Sound::Ping); // already talking: just a beep, no ringtone
                            }
                        }
                    }
                    ServerMsg::VoiceRingEnd { channel_id, missed } => {
                        if let Some((c, from, _)) = self.ring_in {
                            if c == channel_id {
                                self.ring_in = None;
                                if missed {
                                    let n = self.user_name(from);
                                    self.set_notice(format!("Missed call from {n}."));
                                }
                            }
                        }
                    }
                    ServerMsg::VoiceDeclined { channel_id, by } => {
                        if self.call.as_ref().map(|c| c.ch) == Some(channel_id) {
                            let n = self.user_name(by);
                            self.end_call(Some(format!("{n} declined the call.")));
                        }
                    }
                    ServerMsg::VoiceEnded { channel_id } => {
                        if self.call.as_ref().map(|c| c.ch) == Some(channel_id) {
                            self.end_call(Some("Call ended: you joined another call.".into()));
                        }
                    }
                    ServerMsg::VoiceKey { channel_id, from, blob } => {
                        if let Some(ac) = &mut self.call {
                            if ac.ch == channel_id {
                                ac.pending_keys.retain(|(u, _)| *u != from);
                                ac.pending_keys.push((from, blob));
                            }
                        }
                    }
                    ServerMsg::VoiceData { .. } => {} // handled on the network thread
                    ServerMsg::GuildKey { guild_id, from, blob } => {
                        let me_id = self.my_id();
                        if self.gkeys.contains_key(&guild_id) {
                            // already have it
                        } else if blob.is_empty() {
                            // Nobody shared a key yet. The owner creates it.
                            let owner = self.guilds.iter().find(|g| g.id == guild_id).map(|g| g.owner);
                            if owner == Some(me_id) {
                                let mut k = [0u8; 32];
                                {
                                    use rand::RngCore;
                                    rand::thread_rng().fill_bytes(&mut k);
                                }
                                if let Some(me) = self.me.clone() {
                                    if let Some(pk) = self.dm_key_for(&me) {
                                        let sealed = pk.seal(&Self::gk_aad(guild_id, me_id, me_id), &k);
                                        self.gkeys.insert(guild_id, k);
                                        self.send(ClientMsg::GuildKeyPut { guild_id, to: me_id, blob: sealed });
                                        self.refresh_guild_history(guild_id);
                                    }
                                }
                            }
                        } else if let Some(f) = from {
                            self.learn_user(f.clone());
                            if self.key_warn.contains(&f.id) {
                                self.status = format!("{}'s encryption key changed: cannot accept the group key until you trust the new key.", f.display);
                            } else if let Some(k) = self.dm_key_for(&f) {
                                if let Some(gk) = k.open(&Self::gk_aad(guild_id, f.id, me_id), &blob).and_then(|v| <[u8; 32]>::try_from(v).ok()) {
                                    self.gkeys.insert(guild_id, gk);
                                    self.refresh_guild_history(guild_id);
                                }
                            }
                        }
                    }
                    ServerMsg::GuildKeyNeeded { guild_id, users } => {
                        let me_id = self.my_id();
                        if let Some(gk) = self.gkeys.get(&guild_id).copied() {
                            for u in users {
                                if u.id == me_id {
                                    continue;
                                }
                                self.learn_user(u.clone());
                                if self.key_warn.contains(&u.id) {
                                    continue; // never hand the group key to a key that changed unverified
                                }
                                if let Some(k) = self.dm_key_for(&u) {
                                    let sealed = k.seal(&Self::gk_aad(guild_id, me_id, u.id), &gk);
                                    self.send(ClientMsg::GuildKeyPut { guild_id, to: u.id, blob: sealed });
                                }
                            }
                        }
                    }
                    ServerMsg::User { info } => self.learn_user(info),
                    ServerMsg::Avatar { id, rev, png } => {
                        self.av_pending.remove(&id);
                        if let Some(t) = decode_tex(ctx, format!("avatar{id}.{rev}"), &png) {
                            self.avatars.insert(id, (rev, t));
                        }
                    }
                    ServerMsg::Image { id, data } => {
                        self.img_pending.remove(&id);
                        let mut data = data;
                        if let Some((ch, author)) = self.img_ctx.get(&id).copied() {
                            if let Some(peer) = self.peer_of(ch) {
                                let iaad = e2e::aad(ch, author, "img");
                                let legacy = self.identity.as_ref().and_then(|i| i.legacy_dm_key(&peer.pubkey));
                                data = match self.dm_key_for(&peer).and_then(|k| k.open(&iaad, &data)).or_else(|| legacy.and_then(|k| e2e::open(&k, &iaad, &data))) {
                                    Some(d) => d,
                                    None => vec![],
                                };
                            } else if let Some(g) = self.guild_of_chan(ch) {
                                data = match self.gkeys.get(&g).and_then(|k| e2e::open(k, &e2e::aad(ch, author, "gimg"), &data)) {
                                    Some(d) => d,
                                    None => vec![],
                                };
                            }
                        }
                        let t = decode_tex(ctx, format!("img{id}"), &data);
                        self.images.insert(id, t);
                    }
                },
            }
        }
    }

    // ----- voice calls -----

    fn user_name(&self, id: i64) -> String {
        self.users.get(&id).map(|u| u.display.clone()).unwrap_or_else(|| "Someone".into())
    }

    fn set_notice(&mut self, t: String) {
        self.notice = Some((t, Instant::now()));
    }

    fn chan_title(&self, ch: i64) -> String {
        if let Some(p) = self.peer_of(ch) {
            return p.display;
        }
        for g in &self.guilds {
            if let Some(c) = g.channels.iter().find(|c| c.id == ch) {
                return format!("{} / {}", g.name, c.name);
            }
        }
        "call".into()
    }

    /// How many people other than me are in the call of this channel.
    fn others_in(&self, ch: i64) -> usize {
        let me = self.my_id();
        self.voice_rooms.get(&ch).map(|m| m.iter().filter(|(u, _)| *u != me).count()).unwrap_or(0)
    }

    /// Joins a voice channel, or starts / joins the call of a DM.
    fn start_call(&mut self, ch: i64) {
        if self.call.as_ref().map(|c| c.ch) == Some(ch) {
            return;
        }
        if self.identity.is_none() {
            self.status = "cannot start an encrypted call: no encryption key (log in again)".into();
            return;
        }
        self.end_call(None);
        self.status.clear();
        self.send(ClientMsg::VoiceJoin { channel_id: ch });
        let Some(net) = &self.net else { return };
        let call = voice::Call::start(ch, self.my_id(), net.tx.clone(), &self.audio);
        *self.voice_slot.lock().unwrap() = Some(call.clone());
        let dm = self.peer_of(ch).is_some();
        self.call = Some(ActiveCall { ch, call, keys_sent: HashSet::new(), pending_keys: vec![], alone_since: Some(Instant::now()), had_peer: false, dm });
        if self.ring_in.map(|r| r.0) == Some(ch) {
            self.ring_in = None;
        }
        self.notice = None;
    }

    /// Leaves the current call (hang up, timeout, declined...) and optionally tells the user why.
    fn end_call(&mut self, notice: Option<String>) {
        if let Some(ac) = self.call.take() {
            ac.call.stop();
            *self.voice_slot.lock().unwrap() = None;
            self.send(ClientMsg::VoiceLeave { channel_id: ac.ch });
        }
        if let Some(n) = notice {
            self.set_notice(n);
        }
        self.sync_ring();
    }

    /// Plays exactly one ringtone: the incoming one while somebody calls me, the (different) outgoing
    /// one while I call and nobody has answered, silence otherwise.
    fn sync_ring(&mut self) {
        let want = match &self.call {
            Some(c) if c.dm && !c.had_peer && self.others_in(c.ch) == 0 => RingSound::Outgoing,
            Some(_) => RingSound::Off,
            None if self.ring_in.is_some() && !self.cfg.mute => RingSound::Incoming,
            None => RingSound::Off,
        };
        if want != self.ring_sound {
            let _ = self.audio.send(match want {
                RingSound::Off => Sound::StopRing,
                RingSound::Incoming => Sound::RingIncoming,
                RingSound::Outgoing => Sound::RingOutgoing,
            });
            self.ring_sound = want;
        }
    }

    /// Sends my sender key to everybody in the call who has not got it, and installs the keys I received.
    fn exchange_keys(&mut self) {
        let me = self.my_id();
        let Some(ac) = &self.call else { return };
        let (ch, call) = (ac.ch, ac.call.clone());
        let members: Vec<i64> = self.voice_rooms.get(&ch).map(|m| m.iter().map(|x| x.0).filter(|u| *u != me).collect()).unwrap_or_default();
        for uid in members {
            if self.call.as_ref().map(|a| a.keys_sent.contains(&uid)).unwrap_or(true) {
                continue;
            }
            let Some(peer) = self.users.get(&uid).cloned() else {
                self.need_user(uid);
                continue;
            };
            if self.key_warn.contains(&uid) {
                continue; // their identity key changed: never hand them (or accept from them) call keys
            }
            let Some(dk) = self.dm_key_for(&peer) else { continue };
            let blob = voice::seal_key(&dk, ch, me, uid, &call.my_key());
            self.send(ClientMsg::VoiceKey { channel_id: ch, to: uid, blob });
            if let Some(a) = &mut self.call {
                a.keys_sent.insert(uid);
            }
        }
        let pending = self.call.as_mut().map(|a| std::mem::take(&mut a.pending_keys)).unwrap_or_default();
        let mut keep = vec![];
        for (from, blob) in pending {
            let Some(peer) = self.users.get(&from).cloned() else {
                self.need_user(from);
                keep.push((from, blob));
                continue;
            };
            if self.key_warn.contains(&from) {
                continue;
            }
            if let Some(k) = self.dm_key_for(&peer).and_then(|dk| voice::open_key(&dk, ch, from, me, &blob)) {
                call.set_peer_key(from, k);
            }
        }
        if let Some(a) = &mut self.call {
            a.pending_keys.extend(keep);
        }
    }

    /// Called every frame while logged in: key exchange, the 3-minute "alone" rule, ringing time-out.
    fn voice_tick(&mut self, ctx: &egui::Context) {
        if let Some((_, from, at)) = self.ring_in {
            if at.elapsed() >= RING_LIMIT {
                self.ring_in = None;
                let n = self.user_name(from);
                self.set_notice(format!("Missed call from {n}."));
            }
        }
        if self.call.is_some() {
            self.exchange_keys();
            let ch = self.call.as_ref().unwrap().ch;
            let alone = self.others_in(ch) == 0;
            let expired = {
                let ac = self.call.as_mut().unwrap();
                if !alone {
                    ac.alone_since = None;
                    ac.had_peer = true;
                } else if ac.alone_since.is_none() {
                    ac.alone_since = Some(Instant::now());
                }
                ac.alone_since.map(|t| t.elapsed() >= ALONE_LIMIT).unwrap_or(false)
            };
            if expired {
                self.end_call(Some("Call ended because nobody else was in it for 3 minutes.".into()));
            } else {
                ctx.request_repaint_after(Duration::from_millis(250));
            }
        }
        if self.ring_in.is_some() {
            ctx.request_repaint_after(Duration::from_millis(500));
        }
        self.sync_ring();
    }

    fn on_file(&mut self, path: String) {
        if self.dlg == Dialog::Profile {
            self.dlg_text2 = path;
            return;
        }
        if self.sel_chan.is_none() {
            self.status = "open a channel or DM first, then attach the image".into();
            return;
        }
        match prepare_image(&path, false) {
            Ok(b) => {
                let name = Path::new(&clean_path(&path)).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| "image".into());
                self.attach = Some((name, b));
                self.status.clear();
            }
            Err(e) => self.status = e,
        }
    }

    fn ui_login(&mut self, ctx: &egui::Context) {
        // card width: 376 on a PC, the whole screen minus margins on a phone
        let cw = (ctx.screen_rect().width() - 96.0).clamp(200.0, 376.0);
        theme::set_touch(ctx.screen_rect().width() < MOBILE_W);
        egui::CentralPanel::default().frame(egui::Frame::none().fill(theme::BLURPLE)).show(ctx, |ui| {
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                ui.add_space(((ui.available_height() - 560.0) / 2.0).max(16.0));
                ui.vertical_centered(|ui| {
                    let shadow = egui::epaint::Shadow { offset: egui::vec2(0.0, 8.0), blur: 32.0, spread: 0.0, color: Color32::from_black_alpha(110) };
                    egui::Frame::none().fill(theme::CHAT).rounding(8.0).shadow(shadow).inner_margin(egui::Margin::same(32.0)).show(ui, |ui| {
                        ui.set_width(cw);
                        ui.spacing_mut().item_spacing.y = 8.0;
                        ui.label(theme::bold("Welcome back!", 24.0).color(theme::TEXT_HI));
                        ui.label(RichText::new("Private chat, encrypted end to end.").color(theme::MUTED));
                        ui.add_space(10.0);
                        ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                            let mut login = false;
                            let mut reg = false;
                            ui.add_enabled_ui(!self.connecting, |ui| {
                                theme::caption(ui, "Username");
                                theme::field(ui, &mut self.cfg.username, "", false, cw);
                                ui.add_space(6.0);
                                theme::caption(ui, "Password");
                                let pw = theme::field(ui, &mut self.password, "", true, cw);
                                if pw.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                                    login = true;
                                }
                                ui.add_space(6.0);
                                theme::caption(ui, "Registration code");
                                theme::field(ui, &mut self.reg_code, "only to register, if the server asks", false, cw);
                                ui.add_space(2.0);
                                egui::CollapsingHeader::new(RichText::new("Advanced").size(12.5).color(theme::MUTED)).show(ui, |ui| {
                                    theme::caption(ui, "Server");
                                    theme::field(ui, &mut self.cfg.server, "host:port#fingerprint", false, cw);
                                    ui.add_enabled_ui(self.cfg.server != DEFAULT_SERVER, |ui| {
                                        if theme::button_small(ui, "Use the built-in server", theme::Btn::Secondary).clicked() {
                                            self.cfg.server = DEFAULT_SERVER.into();
                                        }
                                    });
                                });
                                if self.cfg.server == DEFAULT_SERVER {
                                    ui.label(RichText::new("Server: built-in Tor address (nothing to type)").size(12.0).color(theme::DIM));
                                }
                                ui.add_space(8.0);
                                if theme::button_ex(ui, "Log In", theme::Btn::Primary, 15.0, egui::vec2(16.0, 11.0), cw).clicked() {
                                    login = true;
                                }
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 4.0;
                                    ui.label(RichText::new("Need an account?").color(theme::MUTED));
                                    if theme::link(ui, "Register", theme::LINK).clicked() {
                                        reg = true;
                                    }
                                });
                            });
                            if login {
                                self.auth(ctx, false);
                            } else if reg {
                                self.auth(ctx, true);
                            }
                            if self.connecting {
                                ui.add_space(6.0);
                                ui.horizontal(|ui| {
                                    ui.spinner();
                                    ui.label(theme::bold(&self.stage, 14.0).color(theme::TEXT_HI));
                                });
                                if let Some(p) = self.tor_pct {
                                    ui.add(egui::ProgressBar::new(p as f32 / 100.0).desired_width(cw).fill(theme::BLURPLE).rounding(4.0).text(format!("{p}%")));
                                    if !self.tor_line.is_empty() {
                                        ui.label(RichText::new(format!("Tor: {}", self.tor_line)).size(12.0).color(theme::MUTED));
                                    }
                                }
                            }
                            if !self.status.is_empty() {
                                ui.add_space(4.0);
                                ui.label(RichText::new(&self.status).color(Color32::from_rgb(250, 119, 124)));
                            }
                            ui.add_space(8.0);
                            ui.label(RichText::new("Connection encrypted (Noise XX + ML-KEM-1024, quantum-resistant). DMs, calls and servers are end-to-end encrypted with X25519 + ML-KEM-1024. Your password never leaves this computer.").size(11.5).color(theme::DIM));
                        });
                    });
                });
            });
        });
    }

    fn ui_main(&mut self, ctx: &egui::Context) {
        let mut out: Vec<ClientMsg> = vec![];
        let mut go_home = false;
        let mut pick_guild = None;
        let mut pick_chan = None;
        let mut pick_friends = false;
        let mut open = None;
        let mut disconnect = false;
        let mut send = false;
        let mut cancel_edit = false;
        // typing hints: who is typing in the open channel (computed once per frame) and whether I should announce myself
        let mut typing_ping = false;
        let editing_now = self.editing.is_some();
        let typing_names: Vec<String> = self
            .sel_chan
            .and_then(|c| self.typing.get(&c))
            .map(|v| v.iter().filter(|(_, t)| t.elapsed() < TYPING_TTL).map(|(u, _)| self.user_name(*u)).collect())
            .unwrap_or_default();
        let any_typing = !typing_names.is_empty();
        let typing_label_now = typing_text(&typing_names);
        let mut trust: Option<i64> = None;
        let mut need_img: Vec<(i64, i64, i64)> = vec![];
        let mut actions: Vec<MsgAction> = vec![];
        let mut join_voice: Option<i64> = None;
        let mut hang_up = false;
        let mut toggle_mute = false;
        let mut clear_notice = false;
        let mut go_back = false;

        // phone layout: one page at a time (channel list <-> chat), bigger touch targets
        let screen_w = ctx.screen_rect().width();
        let narrow = screen_w < MOBILE_W;
        theme::set_touch(narrow);
        let show_nav = !narrow || !self.m_chat;
        let show_chat = !narrow || self.m_chat;
        let rail_w = if narrow { 64.0 } else { 72.0 };

        let me_id = self.my_id();
        let call_obj: Option<Arc<voice::Call>> = self.call.as_ref().map(|a| a.call.clone());
        let speaking: Vec<i64> = call_obj.as_ref().map(|c| c.speaking()).unwrap_or_default();
        let call_info = self.call.as_ref().map(|a| (a.ch, a.call.is_muted(), a.call.input_error(), a.dm && !a.had_peer, a.alone_since));
        let sel_call_state = self.sel_chan.map(|c| (self.call.as_ref().map(|a| a.ch) == Some(c), self.voice_rooms.get(&c).map(|m| m.len()).unwrap_or(0)));
        let me_name = self.me.as_ref().map(|m| m.name.clone()).unwrap_or_default();
        let guild = self.guilds.iter().find(|g| Some(g.id) == self.sel_guild).cloned();
        let can_delete_all = !self.home && guild.as_ref().map(|g| g.owner) == Some(me_id);
        let dm_peer = if self.home { self.sel_chan.and_then(|c| self.peer_of(c)) } else { None };
        let safety = match (&dm_peer, &self.identity) {
            (Some(p), Some(id)) => e2e::safety_number(&id.full_public(), &p.pubkey),
            _ => String::new(),
        };
        let dm_unread = self.dms.iter().fold((0, 0), |a, d| {
            let b = self.unread.get(&d.channel_id).map(|v| (v.len(), v.iter().filter(|x| x.1).count())).unwrap_or((0, 0));
            (a.0 + b.0, a.1 + b.1)
        });
        let badge = |ch: i64| self.unread.get(&ch).map(|v| (v.len(), v.iter().filter(|x| x.1).count())).unwrap_or((0, 0));

        let title = if self.home {
            dm_peer.as_ref().map(|p| p.display.clone())
        } else {
            guild.as_ref().and_then(|g| g.channels.iter().find(|c| Some(c.id) == self.sel_chan)).map(|c| c.name.clone())
        }
        .unwrap_or_default();
        let mut tab = self.friends_tab;

        // ---- server rail ----
        if show_nav {
        egui::SidePanel::left("guilds").exact_width(rail_w).resizable(false).frame(egui::Frame::none().fill(theme::RAIL)).show(ctx, |ui| {
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 8.0;
                ui.add_space(12.0);
                if theme::rail_button(ui, theme::Rail::Home, self.home, dm_unread.0 > 0, dm_unread.1).on_hover_text("Friends & direct messages").clicked() {
                    go_home = true;
                }
                theme::rail_separator(ui);
                for g in &self.guilds {
                    let gb = g.channels.iter().fold((0, 0), |a, c| {
                        let b = badge(c.id);
                        (a.0 + b.0, a.1 + b.1)
                    });
                    let sel = !self.home && self.sel_guild == Some(g.id);
                    if theme::rail_button(ui, theme::Rail::Guild(&g.name), sel, gb.0 > 0, gb.1).on_hover_text(&g.name).clicked() {
                        pick_guild = Some(g.id);
                    }
                }
                if !self.guilds.is_empty() {
                    theme::rail_separator(ui);
                }
                if theme::rail_button(ui, theme::Rail::Add, false, false, 0).on_hover_text("Create a server").clicked() {
                    open = Some(Dialog::NewGuild);
                }
                if theme::rail_button(ui, theme::Rail::Join, false, false, 0).on_hover_text("Join a server with an invite code").clicked() {
                    open = Some(Dialog::JoinGuild);
                }
                ui.add_space(12.0);
            });
        });

        // ---- channel list ----
        let chan_w = if narrow { (screen_w - rail_w).max(120.0) } else { 240.0 };
        egui::SidePanel::left("channels").exact_width(chan_w).resizable(false).frame(egui::Frame::none().fill(theme::SIDEBAR)).show(ctx, |ui| {
            let header = if self.home { "Direct Messages".to_string() } else { guild.as_ref().map(|g| g.name.clone()).unwrap_or_default() };
            theme::sidebar_header(ui, &header);

            egui::TopBottomPanel::bottom("sb_user").exact_height(54.0).frame(egui::Frame::none().fill(theme::USERBAR)).show_inside(ui, |ui| {
                ui.horizontal_centered(|ui| {
                    ui.add_space(8.0);
                    let w = (ui.available_width() - 76.0).max(40.0);
                    ui.allocate_ui_with_layout(egui::vec2(w, 40.0), egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        if let Some(me) = &self.me {
                            let r = theme::avatar(ui, self.avatars.get(&me.id).map(|a| &a.1), &me.display, 34.0);
                            // green dot: this client is connected
                            let d = r.right_bottom() - egui::vec2(3.0, 3.0);
                            ui.painter().circle_filled(d, 7.0, theme::USERBAR);
                            ui.painter().circle_filled(d, 4.5, theme::GREEN);
                            ui.add_space(2.0);
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 0.0;
                                ui.add(egui::Label::new(theme::bold(&me.display, 14.0).color(theme::TEXT_HI)).truncate());
                                ui.add(egui::Label::new(RichText::new(format!("@{}", me.name)).size(12.0).color(theme::MUTED)).truncate());
                            });
                        }
                    });
                    if theme::icon_button(ui, theme::Icon::Gear).on_hover_text("Edit profile").clicked() {
                        open = Some(Dialog::Profile);
                    }
                    if theme::icon_button(ui, theme::Icon::Power).on_hover_text("Disconnect").clicked() {
                        disconnect = true;
                    }
                });
            });
            egui::TopBottomPanel::bottom("sb_key").exact_height(24.0).frame(egui::Frame::none().fill(theme::SIDEBAR)).show_inside(ui, |ui| {
                ui.horizontal_centered(|ui| {
                    ui.add_space(14.0);
                    ui.add(egui::Label::new(RichText::new(format!("server key {}", self.fingerprint)).size(10.5).color(theme::DIM)).truncate())
                        .on_hover_text("Fingerprint of the server's identity key (pinned on first use)");
                });
            });
            egui::CentralPanel::default().frame(egui::Frame::none()).show_inside(ui, |ui| {
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    ui.add_space(8.0);
                    if self.home {
                        if theme::nav_row(ui, Some(theme::Icon::Friends), "Friends", self.sel_chan.is_none(), false, self.incoming.len()).clicked() {
                            pick_friends = true;
                        }
                        ui.add_space(8.0);
                        theme::category(ui, "DIRECT MESSAGES", false);
                        for d in &self.dms {
                            let b = badge(d.channel_id);
                            let r = theme::dm_row(
                                ui,
                                self.avatars.get(&d.user.id).map(|a| &a.1),
                                &d.user.display,
                                self.sel_chan == Some(d.channel_id),
                                b.0 > 0,
                                b.1,
                                self.voice_rooms.contains_key(&d.channel_id),
                            );
                            if r.clicked() {
                                pick_chan = Some(d.channel_id);
                            }
                        }
                    } else if let Some(g) = &guild {
                        ui.horizontal(|ui| {
                            ui.add_space(16.0);
                            ui.label(RichText::new(format!("Invite code  {}", g.invite)).size(12.0).color(theme::MUTED));
                            if theme::button_small(ui, "Copy", theme::Btn::Secondary).clicked() {
                                ui.output_mut(|o| o.copied_text = g.invite.clone());
                            }
                        });
                        ui.add_space(6.0);
                        if theme::category(ui, "TEXT CHANNELS", true) {
                            open = Some(Dialog::NewChannel);
                        }
                        for c in g.channels.iter().filter(|c| !c.voice) {
                            let b = badge(c.id);
                            if theme::nav_row(ui, None, &c.name, self.sel_chan == Some(c.id), b.0 > 0, b.1).clicked() {
                                pick_chan = Some(c.id);
                            }
                        }
                        if g.channels.iter().any(|c| c.voice) {
                            ui.add_space(8.0);
                            theme::category(ui, "VOICE CHANNELS", false);
                            for c in g.channels.iter().filter(|c| c.voice) {
                                let here = self.call.as_ref().map(|a| a.ch) == Some(c.id);
                                if theme::voice_row(ui, &c.name, here).on_hover_text("Voice channel: click to join").clicked() && !here {
                                    join_voice = Some(c.id);
                                }
                                for (uid, muted) in self.voice_rooms.get(&c.id).into_iter().flatten() {
                                    let name = self.users.get(uid).map(|u| u.display.clone()).unwrap_or_else(|| format!("user {uid}"));
                                    theme::voice_member(ui, self.avatars.get(uid).map(|a| &a.1), &name, *muted, speaking.contains(uid));
                                }
                            }
                        }
                    } else {
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            ui.add_space(16.0);
                            ui.add(egui::Label::new(RichText::new("Create or join a server with the buttons on the left.").color(theme::MUTED)));
                        });
                    }
                });
            });
        });

        }

        // ---- message box ----
        if show_chat && self.sel_chan.is_some() {
            let side = if narrow { 8.0 } else { 16.0 };
            let frame = egui::Frame::none().fill(theme::CHAT).inner_margin(egui::Margin { left: side, right: side, top: 4.0, bottom: 4.0 });
            egui::TopBottomPanel::bottom("input").frame(frame).show(ctx, |ui| {
                if self.editing.is_some() {
                    egui::Frame::none().fill(theme::SIDEBAR).rounding(6.0).inner_margin(egui::Margin::symmetric(12.0, 6.0)).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Editing message  -  Enter to save, Esc to cancel").size(12.5).color(theme::MUTED));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if theme::link(ui, "Cancel", theme::LINK).clicked() {
                                    cancel_edit = true;
                                }
                            });
                        });
                    });
                    ui.add_space(6.0);
                } else if let Some((name, bytes)) = &self.attach {
                    let (n, k) = (name.clone(), bytes.len() / 1024);
                    egui::Frame::none().fill(theme::SIDEBAR).rounding(6.0).inner_margin(egui::Margin::symmetric(12.0, 6.0)).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(format!("Attached: {n} ({k} KB)")).size(12.5).color(theme::TEXT));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if theme::link(ui, "Remove", theme::LINK).clicked() {
                                    self.attach = None;
                                }
                            });
                        });
                    });
                    ui.add_space(6.0);
                }
                egui::Frame::none().fill(theme::INPUT).rounding(8.0).inner_margin(egui::Margin::symmetric(14.0, 10.0)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 12.0;
                        if theme::plus_button(ui).on_hover_text("Attach an image (or drag a file onto the window)").clicked() {
                            open = Some(Dialog::Attach);
                        }
                        let hint = if self.editing.is_some() {
                            "Edit message".to_string()
                        } else if dm_peer.is_some() {
                            format!("Message @{title}")
                        } else {
                            format!("Message #{title}")
                        };
                        let r = ui.add(
                            egui::TextEdit::singleline(&mut self.input)
                                .frame(false)
                                .margin(egui::Margin::ZERO)
                                .font(egui::FontId::proportional(15.5))
                                .desired_width(f32::INFINITY)
                                .hint_text(RichText::new(hint).color(theme::DIM)),
                        );
                        if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                            send = true;
                            r.request_focus();
                        }
                        if r.changed() && !editing_now {
                            typing_ping = true;
                        }
                        if narrow {
                            let has_text = !self.input.trim().is_empty() || self.attach.is_some();
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if theme::send_button(ui, has_text).clicked() && has_text {
                                    send = true;
                                }
                            });
                        }
                    });
                });
                // "x is typing..." strip under the box: rises into view with a soft fade, dots do a wave
                let vis = ctx.animate_bool_with_time(egui::Id::new("typing_vis"), any_typing, 0.30);
                if any_typing {
                    self.typing_label = typing_label_now.clone();
                }
                theme::typing_strip(ui, &self.typing_label, ease_out(vis), ui.input(|i| i.time));
                if vis > 0.0 {
                    ctx.request_repaint_after(Duration::from_millis(33));
                }
            });
        }

        // ---- header bar ----
        if show_chat && (self.home || self.sel_chan.is_some()) {
            egui::TopBottomPanel::top("chat_header").exact_height(if narrow { 54.0 } else { 48.0 }).frame(egui::Frame::none().fill(theme::CHAT)).show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    ui.spacing_mut().item_spacing.x = 10.0;
                    if narrow {
                        ui.add_space(4.0);
                        if theme::back_button(ui).clicked() {
                            go_back = true;
                        }
                    } else {
                        ui.add_space(16.0);
                    }
                    if let Some(c) = self.sel_chan {
                        ui.label(RichText::new(if dm_peer.is_some() { "@" } else { "#" }).size(24.0).color(theme::DIM));
                        ui.label(theme::bold(&title, 16.0).color(theme::TEXT_HI));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.add_space(16.0);
                            if dm_peer.is_some() {
                                let (in_this, room_n) = sel_call_state.unwrap_or((false, 0));
                                if in_this {
                                    if theme::button(ui, "Hang up", theme::Btn::Danger).clicked() {
                                        hang_up = true;
                                    }
                                } else if room_n > 0 {
                                    if theme::button(ui, "Join call", theme::Btn::Success).clicked() {
                                        join_voice = Some(c);
                                    }
                                } else if theme::button(ui, "Start call", theme::Btn::Secondary).on_hover_text("Start an end-to-end encrypted voice call").clicked() {
                                    join_voice = Some(c);
                                }
                            }
                        });
                    } else {
                        let (r, _) = ui.allocate_exact_size(egui::vec2(24.0, 24.0), egui::Sense::hover());
                        theme::paint_icon(ui.painter(), r.center(), theme::Icon::Friends, theme::TEXT_HI);
                        if !narrow {
                            ui.label(theme::bold("Friends", 16.0).color(theme::TEXT_HI));
                        }
                        let (r, _) = ui.allocate_exact_size(egui::vec2(1.0, 24.0), egui::Sense::hover());
                        ui.painter().rect_filled(r, 0.0, theme::DIVIDER);
                        ui.spacing_mut().item_spacing.x = 6.0;
                        if theme::tab(ui, "All", tab == 0, false).clicked() {
                            tab = 0;
                        }
                        let pending = if self.incoming.is_empty() { "Pending".to_string() } else { format!("Pending ({})", self.incoming.len()) };
                        if theme::tab(ui, &pending, tab == 1, false).clicked() {
                            tab = 1;
                        }
                        if theme::tab(ui, "Add Friend", tab == 2, true).clicked() {
                            tab = 2;
                        }
                    }
                });
                let r = ui.max_rect();
                ui.painter().hline(r.x_range(), r.bottom() - 0.5, egui::Stroke::new(1.0, Color32::from_black_alpha(70)));
            });
        }

        // ---- voice call bar ----
        if let (true, Some((cch, cmuted, cerr, cdm, alone_since))) = (show_chat, call_info) {
            let call_title = self.chan_title(cch);
            let members = self.voice_rooms.get(&cch).cloned().unwrap_or_else(|| vec![(me_id, cmuted)]);
            let others = members.iter().filter(|(u, _)| *u != me_id).count();
            let frame = egui::Frame::none().fill(theme::RAIL).inner_margin(egui::Margin::symmetric(16.0, 10.0));
            egui::TopBottomPanel::top("callbar").frame(frame).show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    let (r, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
                    ui.painter().circle_filled(r.center(), 4.0, theme::GREEN);
                    ui.label(theme::bold("Voice Connected", 14.0).color(theme::GREEN));
                    ui.label(RichText::new(&call_title).color(theme::MUTED));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if theme::button_small(ui, "Hang up", theme::Btn::Danger).clicked() {
                            hang_up = true;
                        }
                        let (label, kind) = if cmuted { ("Unmute", theme::Btn::Danger) } else { ("Mute", theme::Btn::Secondary) };
                        if theme::button_small(ui, label, kind).on_hover_text("Mute / unmute your microphone").clicked() {
                            toggle_mute = true;
                        }
                    });
                });
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(8.0, 6.0);
                    for (uid, muted) in &members {
                        let name = self.users.get(uid).map(|u| u.display.clone()).unwrap_or_else(|| format!("user {uid}"));
                        let mut txt = name.clone();
                        if *muted {
                            txt.push_str(" (muted)");
                        }
                        if *uid != me_id {
                            if self.key_warn.contains(uid) {
                                txt.push_str(" [KEY CHANGED - not heard]");
                            } else if !call_obj.as_ref().map(|c| c.has_key(*uid)).unwrap_or(false) {
                                txt.push_str(" [exchanging keys...]");
                            }
                        }
                        let talking = speaking.contains(uid);
                        egui::Frame::none()
                            .fill(theme::SIDEBAR)
                            .rounding(16.0)
                            .stroke(if talking { egui::Stroke::new(2.0, theme::GREEN) } else { egui::Stroke::NONE })
                            .inner_margin(egui::Margin::symmetric(6.0, 4.0))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 8.0;
                                    theme::avatar(ui, self.avatars.get(uid).map(|a| &a.1), &name, 24.0);
                                    ui.label(RichText::new(txt).color(if talking { theme::TEXT_HI } else { theme::TEXT }));
                                    ui.add_space(4.0);
                                });
                            });
                    }
                });
                ui.add_space(4.0);
                if others == 0 {
                    let left = alone_since.map(|t| ALONE_LIMIT.saturating_sub(t.elapsed()).as_secs()).unwrap_or(ALONE_LIMIT.as_secs());
                    let what = if cdm { "Ringing..." } else { "Nobody else is in the call" };
                    ui.label(RichText::new(format!("{what}  (the call ends in {}:{:02} if nobody joins)", left / 60, left % 60)).size(12.5).color(theme::MUTED));
                } else {
                    ui.label(RichText::new("End-to-end encrypted voice").size(12.5).color(theme::MUTED));
                }
                if let Some(e) = &cerr {
                    ui.label(RichText::new(format!("{e} - you can listen but not talk")).color(Color32::from_rgb(250, 119, 124)));
                }
            });
        }

        // ---- main area ----
        egui::CentralPanel::default().frame(egui::Frame::none().fill(theme::CHAT)).show(ctx, |ui| {
            if !show_chat {
                return;
            }
            let pad = egui::Margin::symmetric(16.0, 6.0);
            if let Some((t, at)) = &self.notice {
                if at.elapsed() < Duration::from_secs(30) {
                    egui::Frame::none().inner_margin(pad).show(ui, |ui| {
                        let r = theme::banner(ui, t, theme::YELLOW);
                        if ui.interact(r.rect, ui.id().with("notice_x"), egui::Sense::click()).on_hover_text("Click to dismiss").clicked() {
                            clear_notice = true;
                        }
                    });
                }
            }
            if !self.status.is_empty() {
                egui::Frame::none().inner_margin(pad).show(ui, |ui| {
                    theme::banner(ui, &self.status, theme::RED);
                });
            }
            if let Some(c) = self.sel_chan {
                if let Some(p) = &dm_peer {
                    egui::Frame::none().inner_margin(pad).show(ui, |ui| {
                        if self.key_warn.contains(&p.id) {
                            theme::banner(ui, &format!("{}'s encryption key CHANGED. Safety number now: {safety}", p.display), theme::RED);
                            if theme::button_small(ui, "Trust new key", theme::Btn::Danger).clicked() {
                                trust = Some(p.id);
                            }
                        } else {
                            ui.label(RichText::new(format!("End-to-end encrypted  |  safety number: {safety}")).size(12.0).color(theme::MUTED));
                        }
                    });
                }
                let chan_fade = ease_out(self.chan_enter.elapsed().as_secs_f32() / 0.25);
                if chan_fade < 1.0 {
                    ctx.request_repaint();
                }
                egui::ScrollArea::vertical().auto_shrink([false, false]).stick_to_bottom(true).show(ui, |ui| {
                    if chan_fade < 1.0 {
                        ui.set_opacity(chan_fade);
                    }
                    let empty = vec![];
                    let list = self.msgs.get(&c).unwrap_or(&empty);
                    let view = ChatView { users: &self.users, avatars: &self.avatars, images: &self.images, me: me_id, me_name: &me_name, can_delete_all, fresh: &self.fresh };
                    draw_chat(ui, list, &view, &mut need_img, &mut actions);
                });
            } else if self.home {
                friends_page(ui, tab, &self.friends, &self.incoming, &self.outgoing, &self.avatars, &mut self.friend_input, &mut out);
            }
        });
        self.friends_tab = tab;

        for (id, ch, author) in need_img {
            if self.img_pending.insert(id) {
                self.img_ctx.insert(id, (ch, author));
                self.send(ClientMsg::GetImage { id });
            }
        }
        for a in actions {
            match a {
                MsgAction::Copy(t) => ctx.copy_text(t),
                MsgAction::Delete(id) => {
                    self.status.clear();
                    self.send(ClientMsg::DeleteMessage { id });
                }
                MsgAction::Edit(id) => {
                    let content = self.sel_chan.and_then(|c| self.msgs.get(&c)).and_then(|l| l.iter().find(|m| m.id == id)).map(|m| m.content.clone());
                    if let Some(c) = content {
                        self.editing = Some(id);
                        self.input = c;
                        self.attach = None;
                        self.status.clear();
                    }
                }
            }
        }
        if typing_ping && !self.input.trim().is_empty() {
            if let Some(c) = self.sel_chan {
                if self.typing_sent.map(|t| t.elapsed() >= TYPING_SEND_EVERY).unwrap_or(true) {
                    self.typing_sent = Some(Instant::now());
                    self.send(ClientMsg::Typing { channel_id: c });
                }
            }
        }
        if let Some(id) = trust {
            self.trust_key(id);
        }
        if self.editing.is_some() && ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            cancel_edit = true;
        }
        if cancel_edit {
            self.editing = None;
            self.input.clear();
        }
        if send {
            let t = self.input.trim().to_string();
            if let Some(c) = self.sel_chan {
                if let Some(eid) = self.editing {
                    let has_img = self.msgs.get(&c).and_then(|l| l.iter().find(|m| m.id == eid)).map(|m| m.image_id.is_some()).unwrap_or(false);
                    if t.is_empty() && !has_img {
                        self.status = "a message can't be empty - use Delete instead".into();
                    } else {
                        match self.wire_text(c, &t) {
                            Ok(w) => {
                                self.status.clear();
                                self.send(ClientMsg::EditMessage { id: eid, content: w });
                                self.editing = None;
                                self.input.clear();
                            }
                            Err(e) => self.status = e,
                        }
                    }
                } else if !t.is_empty() || self.attach.is_some() {
                    let prepared = self.wire_text(c, &t).and_then(|w| self.wire_image(c).map(|i| (w, i)));
                    match prepared {
                        Ok((w, image)) => {
                            self.status.clear();
                            self.send(ClientMsg::Send { channel_id: c, content: w, image });
                            self.typing_sent = None;
                            self.attach = None;
                            self.input.clear();
                        }
                        Err(e) => self.status = e,
                    }
                }
            }
        }
        if clear_notice {
            self.notice = None;
        }
        if toggle_mute {
            if let Some(ac) = &self.call {
                let m = !ac.call.is_muted();
                ac.call.set_muted(m);
                let ch = ac.ch;
                self.send(ClientMsg::VoiceMute { channel_id: ch, muted: m });
            }
        }
        if hang_up {
            self.end_call(None);
        }
        if let Some(ch) = join_voice {
            self.start_call(ch);
        }
        if go_back {
            self.m_chat = false;
        }
        if go_home {
            self.home = true;
            self.sel_chan = None;
        }
        if pick_friends {
            self.sel_chan = None;
            self.m_chat = true;
        }
        if let Some(g) = pick_guild {
            self.home = false;
            self.sel_guild = Some(g);
            let first = self.guilds.iter().find(|x| x.id == g).and_then(|x| x.channels.iter().find(|c| !c.voice)).map(|c| c.id);
            match first {
                Some(c) => self.select_channel(c),
                None => self.sel_chan = None,
            }
        }
        if let Some(c) = pick_chan {
            self.select_channel(c);
            self.m_chat = true;
        }
        if !out.is_empty() {
            self.status.clear();
            for m in out {
                self.send(m);
            }
        }
        if let Some(d) = open {
            self.dlg = d;
            self.dlg_text.clear();
            self.dlg_text2.clear();
            self.dlg_voice = false;
            if d == Dialog::Profile {
                self.dlg_text = self.me.as_ref().map(|m| m.display.clone()).unwrap_or_default();
            }
        }
        if disconnect {
            self.reset_session();
        }
    }

    fn ui_dialog(&mut self, ctx: &egui::Context) {
        // dialog width: 420 on a PC, the screen minus margins on a phone
        let dw = (ctx.screen_rect().width() - 40.0).clamp(240.0, 420.0);
        if self.dlg == Dialog::None {
            return;
        }
        let (title, sub, ok_label, caption) = match self.dlg {
            Dialog::NewGuild => ("Create your server", "Give your server a name. Friends can join with its invite code.", "Create", "Server name"),
            Dialog::JoinGuild => ("Join a server", "Enter an invite code to join an existing server.", "Join Server", "Invite code"),
            Dialog::NewChannel => ("Create channel", "Channels are where your conversations happen.", "Create Channel", "Channel name"),
            Dialog::Profile => ("Edit profile", "How you appear to other people.", "Save", "Display name"),
            Dialog::Attach => ("Attach an image", "Type the path of an image file (or drag it onto the window).", "Attach", "Path to image file"),
            Dialog::None => return,
        };
        let hint = match self.dlg {
            Dialog::NewGuild => "My server",
            Dialog::JoinGuild => "XXXX-XXXX",
            Dialog::NewChannel => "new-channel",
            Dialog::Profile => "display name",
            _ => "/home/you/picture.png",
        };
        let (mut ok, mut cancel) = (false, false);
        // dim everything behind the dialog
        egui::Area::new(egui::Id::new("scrim")).order(egui::Order::Middle).fixed_pos(egui::Pos2::ZERO).show(ctx, |ui| {
            let r = ctx.screen_rect();
            ui.allocate_rect(r, egui::Sense::click_and_drag());
            ui.painter().rect_filled(r, 0.0, Color32::from_black_alpha(150));
        });
        let frame = egui::Frame::window(&ctx.style()).fill(theme::CHAT).inner_margin(egui::Margin::same(0.0));
        egui::Window::new(title).title_bar(false).collapsible(false).resizable(false).order(egui::Order::Foreground).frame(frame).anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0]).show(ctx, |ui| {
            ui.set_width(dw);
            egui::Frame::none().inner_margin(egui::Margin::same(24.0)).show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 8.0;
                ui.vertical_centered(|ui| {
                    ui.label(theme::bold(title, 22.0).color(theme::TEXT_HI));
                    ui.label(RichText::new(sub).color(theme::MUTED));
                });
                ui.add_space(8.0);
                if self.dlg == Dialog::Profile {
                    if let Some(me) = &self.me {
                        ui.vertical_centered(|ui| {
                            theme::avatar(ui, self.avatars.get(&me.id).map(|a| &a.1), &me.display, 80.0);
                        });
                        ui.add_space(4.0);
                    }
                }
                theme::caption(ui, caption);
                let r = theme::field(ui, &mut self.dlg_text, hint, false, 372.0);
                if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    ok = true;
                }
                if self.dlg_text.is_empty() && !r.has_focus() && ctx.memory(|m| m.focused().is_none()) {
                    r.request_focus();
                }
                if self.dlg == Dialog::NewChannel {
                    ui.add_space(4.0);
                    ui.checkbox(&mut self.dlg_voice, "Voice channel");
                }
                if self.dlg == Dialog::Profile {
                    ui.add_space(4.0);
                    theme::caption(ui, "New profile picture");
                    theme::field(ui, &mut self.dlg_text2, "path to an image (or drag a file here)", false, 372.0);
                    ui.add_space(4.0);
                    ui.checkbox(&mut self.cfg.mute, "Mute notification sounds");
                }
                if !self.status.is_empty() {
                    ui.label(RichText::new(&self.status).color(Color32::from_rgb(250, 119, 124)));
                }
            });
            egui::Frame::none().fill(theme::SIDEBAR).rounding(egui::Rounding { nw: 0.0, ne: 0.0, sw: 8.0, se: 8.0 }).inner_margin(egui::Margin::symmetric(24.0, 14.0)).show(ui, |ui| {
                ui.allocate_ui_with_layout(egui::vec2(dw - 48.0, 34.0), egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if theme::button(ui, ok_label, theme::Btn::Primary).clicked() {
                        ok = true;
                    }
                    if theme::link(ui, "Cancel", theme::TEXT).clicked() {
                        cancel = true;
                    }
                });
            });
        });
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            cancel = true;
        }
        if ok {
            let t = self.dlg_text.trim().to_string();
            match self.dlg {
                Dialog::NewGuild if !t.is_empty() => self.send(ClientMsg::CreateGuild { name: t }),
                Dialog::JoinGuild if !t.is_empty() => self.send(ClientMsg::JoinGuild { invite: t }),
                Dialog::NewChannel if !t.is_empty() => self.send(ClientMsg::CreateChannel { guild_id: self.sel_guild.unwrap_or(0), name: t, voice: self.dlg_voice }),
                Dialog::Attach if !t.is_empty() => self.on_file(t),
                Dialog::Profile => {
                    if !self.dlg_text2.trim().is_empty() {
                        match prepare_image(&self.dlg_text2, true) {
                            Ok(png) => self.send(ClientMsg::SetAvatar { png }),
                            Err(e) => {
                                self.status = e;
                                return;
                            }
                        }
                    }
                    if !t.is_empty() {
                        self.send(ClientMsg::SetProfile { display: t });
                    }
                    self.save();
                }
                _ => {}
            }
            self.dlg = Dialog::None;
        }
        if cancel {
            self.dlg = Dialog::None;
            self.status.clear();
        }
    }
}

impl App {
    /// The "somebody is calling you" window.
    fn ui_call_prompts(&mut self, ctx: &egui::Context) {
        let Some((ch, from, _)) = self.ring_in else { return };
        let name = self.user_name(from);
        let (mut accept, mut decline) = (false, false);
        let frame = egui::Frame::window(&ctx.style()).fill(theme::CHAT).inner_margin(egui::Margin::same(24.0));
        egui::Window::new("Incoming call").title_bar(false).collapsible(false).resizable(false).order(egui::Order::Foreground).frame(frame).anchor(egui::Align2::CENTER_TOP, [0.0, 40.0]).show(ctx, |ui| {
            ui.set_width((ctx.screen_rect().width() - 32.0).min(280.0));
            ui.vertical_centered(|ui| {
                ui.spacing_mut().item_spacing.y = 8.0;
                theme::avatar(ui, self.avatars.get(&from).map(|a| &a.1), &name, 72.0);
                ui.label(theme::bold(&name, 18.0).color(theme::TEXT_HI));
                ui.label(RichText::new("Incoming end-to-end encrypted voice call").size(12.5).color(theme::MUTED));
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.add_space(((ui.available_width() - 210.0) / 2.0).max(0.0));
                    if theme::button_ex(ui, "Accept", theme::Btn::Success, 14.0, egui::vec2(16.0, 9.0), 100.0).clicked() {
                        accept = true;
                    }
                    if theme::button_ex(ui, "Decline", theme::Btn::Danger, 14.0, egui::vec2(16.0, 9.0), 100.0).clicked() {
                        decline = true;
                    }
                });
            });
        });
        if accept {
            self.ring_in = None;
            self.home = true;
            self.select_channel(ch);
            self.start_call(ch);
        } else if decline {
            self.ring_in = None;
            self.send(ClientMsg::VoiceDecline { channel_id: ch });
            self.sync_ring();
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _f: &mut eframe::Frame) {
        self.poll(ctx);
        // forget finished animations and stale typing hints
        self.fresh.retain(|_, t| t.elapsed().as_secs_f32() < MSG_IN_SECS + 0.1);
        self.typing.retain(|_, v| {
            v.retain(|(_, t)| t.elapsed() < TYPING_TTL);
            !v.is_empty()
        });
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        for f in dropped {
            if self.authed {
                if let Some(p) = f.path {
                    self.on_file(p.to_string_lossy().to_string());
                }
            }
        }
        if self.authed {
            if ctx.input(|i| i.focused) {
                if let Some(c) = self.sel_chan {
                    self.unread.remove(&c);
                }
            }
            self.voice_tick(ctx);
            self.ui_main(ctx);
            self.ui_dialog(ctx);
            self.ui_call_prompts(ctx);
        } else {
            self.ui_login(ctx);
        }
    }
}

pub fn run(dir: PathBuf) {
    let mut cfg: Config = std::fs::read(dir.join("client.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    // Everybody uses the same built-in server unless the old config points somewhere deliberate.
    let onion_host = DEFAULT_SERVER.split(':').next().unwrap_or("");
    if cfg.server.trim().is_empty() || cfg.server.trim() == "127.0.0.1:8080" || cfg.server.contains(onion_host) {
        cfg.server = DEFAULT_SERVER.into();
    }
    let pins: HashMap<String, String> = std::fs::read(dir.join("known_keys.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    let audio = audio::spawn();
    #[allow(unused_mut)]
    let mut opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size(window_size()).with_title("rcord").with_app_id("rcord"),
        ..Default::default()
    };
    #[cfg(target_os = "android")]
    {
        use winit::platform::android::EventLoopBuilderExtAndroid;
        let app = crate::ANDROID_APP.get().cloned().expect("android app not set");
        opts.event_loop_builder = Some(Box::new(move |b| {
            b.with_android_app(app);
        }));
    }
    eframe::run_native(
        "rcord",
        opts,
        Box::new(move |_cc| {
            theme::setup(&_cc.egui_ctx);
            let app = App {
                cfg,
                dir,
                password: String::new(),
                reg_code: String::new(),
                net: None,
                status: String::new(),
                connecting: false,
                stage: String::new(),
                tor_pct: None,
                tor_line: String::new(),
                authed: false,
                me: None,
                identity: None,
                pending_identity: None,
                server_id: String::new(),
                fingerprint: String::new(),
                pins,
                key_warn: HashSet::new(),
                key_cache: HashMap::new(),
                gkeys: HashMap::new(),
                guilds: vec![],
                friends: vec![],
                incoming: vec![],
                outgoing: vec![],
                dms: vec![],
                home: true,
                sel_guild: None,
                sel_chan: None,
                msgs: HashMap::new(),
                unread: HashMap::new(),
                users: HashMap::new(),
                user_pending: HashSet::new(),
                avatars: HashMap::new(),
                av_pending: HashSet::new(),
                images: HashMap::new(),
                img_pending: HashSet::new(),
                img_ctx: HashMap::new(),
                input: String::new(),
                editing: None,
                attach: None,
                friend_input: String::new(),
                friends_tab: 0,
                dlg: Dialog::None,
                dlg_text: String::new(),
                dlg_text2: String::new(),
                dlg_voice: false,
                audio,
                voice_rooms: HashMap::new(),
                call: None,
                ring_in: None,
                ring_sound: RingSound::Off,
                notice: None,
                voice_slot: Arc::new(Mutex::new(None)),
                typing: HashMap::new(),
                typing_label: String::new(),
                typing_sent: None,
                fresh: HashMap::new(),
                chan_enter: Instant::now(),
                m_chat: false,
            };
            Ok(Box::new(app))
        }),
    )
    .unwrap();
}

#[cfg(test)]
mod unit {
    use super::{is_public_host, mentions, onion_target};

    #[test]
    fn mention_detection() {
        assert!(mentions("hey @Claude, look", "claude"));
        assert!(mentions("@claude", "Claude"));
        assert!(mentions("ping @claude!", "claude"));
        assert!(!mentions("email me@claudette.com", "claude"));
        assert!(!mentions("@claudette hi", "claude"));
        assert!(!mentions("no mention here", "claude"));
        assert!(!mentions("claude without at", "claude"));
    }

    #[test]
    fn onion_addresses() {
        assert_eq!(onion_target("ws://abc.onion:80/ws"), Some(("abc.onion".into(), 80)));
        assert_eq!(onion_target("ws://ABC.onion/ws"), Some(("ABC.onion".into(), 80)));
        assert_eq!(onion_target("ws://bore.pub:1234/ws"), None);
        assert!(super::is_public_host("ws://abc.onion:80/ws"));
    }

    #[test]
    fn public_host_detection() {
        for u in ["ws://bore.pub:12345/ws", "ws://8.8.8.8:80/ws", "ws://[2a0c:1::1]:8080/ws", "ws://example.com:1/ws"] {
            assert!(is_public_host(u), "{u}");
        }
        for u in ["ws://192.168.1.5:8080/ws", "ws://10.137.117.49:8080/ws", "ws://127.0.0.1:1/ws", "ws://100.64.1.2:80/ws", "ws://[fd00::1]:80/ws", "ws://localhost:80/ws"] {
            assert!(!is_public_host(u), "{u}");
        }
    }
}

/// Initial window size. `RCORD_WINDOW=390x800` opens a phone-sized window (handy to try the phone layout on a PC).
fn window_size() -> [f32; 2] {
    std::env::var("RCORD_WINDOW")
        .ok()
        .and_then(|v| {
            let (w, h) = v.split_once('x')?;
            Some([w.trim().parse().ok()?, h.trim().parse().ok()?])
        })
        .unwrap_or([1100.0, 700.0])
}
