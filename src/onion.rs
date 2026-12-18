//! Fallback tunnel through Tor (https://www.torproject.org, BSD-licensed, free and open source).
//!
//! When the bore relay stops answering, the server publishes itself as a Tor v3 onion service:
//!  * works behind any router / CGNAT, outbound connections only, no account, no cost;
//!  * traffic between client and server is encrypted end-to-end by Tor (and, on top of that, by
//!    rcord's own Noise session), and nobody in the middle sees your IP or the clients' IPs;
//!  * the `.onion` address is derived from a key kept in `rcord-data/tor-server/hs`, so it stays
//!    the same across restarts (back it up like `server.key`).
//!
//! The `tor` binary is bundled inside the AppImage (or found in PATH / `$RCORD_TOR`).
//! Clients that open a `.onion` address start their own private Tor client automatically
//! (or use the SOCKS5 proxy given in `$RCORD_SOCKS`, e.g. `127.0.0.1:9050`).
use std::{
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Mutex, OnceLock},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    time::{sleep, timeout},
};

fn bootstrap_timeout() -> Duration {
    // RCORD_TOR_TIMEOUT=seconds overrides the default (slow or filtered networks may need more).
    Duration::from_secs(std::env::var("RCORD_TOR_TIMEOUT").ok().and_then(|v| v.parse().ok()).unwrap_or(150))
}

/// Windows: tor.exe (Tor 0.4.9.11, built from the official source, statically linked) travels inside rcord.exe.
#[cfg(windows)]
static EMBEDDED_TOR: &[u8] = include_bytes!("../assets/windows/tor.exe");

/// Unpacks the embedded tor.exe to %LOCALAPPDATA%\Rcord\tor (private to the user) and returns its path.
/// The copy on disk is checked against the embedded bytes every time, so a replaced or damaged file is rewritten.
#[cfg(windows)]
fn embedded_tor() -> Option<PathBuf> {
    use sha2::{Digest, Sha256};
    let tag: String = Sha256::digest(EMBEDDED_TOR).iter().take(6).map(|b| format!("{b:02x}")).collect();
    let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    let dir = base.join("Rcord").join("tor");
    std::fs::create_dir_all(&dir).ok()?;
    let exe = dir.join(format!("tor-{tag}.exe"));
    let same = std::fs::read(&exe).map(|b| b.len() == EMBEDDED_TOR.len() && Sha256::digest(&b) == Sha256::digest(EMBEDDED_TOR)).unwrap_or(false);
    if !same {
        let part = dir.join(format!("tor-{tag}.part"));
        std::fs::write(&part, EMBEDDED_TOR).ok()?;
        let _ = std::fs::remove_file(&exe);
        std::fs::rename(&part, &exe).ok()?;
    }
    Some(exe)
}

/// What to tell the user when no tor program can be used.
#[cfg(windows)]
const TOR_MISSING: &str = "the bundled tor.exe could not be unpacked (check that %LOCALAPPDATA% is writable and that your antivirus did not block it), or set RCORD_TOR to the path of a tor.exe";
#[cfg(all(not(windows), not(target_os = "android")))]
const TOR_MISSING: &str = "install it with `sudo apt install tor`, or use the AppImage that bundles it";
#[cfg(target_os = "android")]
const TOR_MISSING: &str = "the Tor program bundled in this APK (libtor.so) is missing; reinstall the app, or install Orbot (the Tor app for Android) and start it";

/// Android: Tor travels in the APK as `libtor.so`, next to our own library in the app's native library folder
/// (the only place where an app may run a program from). We find that folder through /proc/self/maps.
#[cfg(target_os = "android")]
fn android_tor() -> Option<PathBuf> {
    let maps = std::fs::read_to_string("/proc/self/maps").ok()?;
    maps.lines()
        .filter_map(|l| l.split_whitespace().last())
        .find(|p| p.ends_with("/librcord_app.so"))
        .map(|p| Path::new(p).with_file_name("libtor.so"))
        .filter(|p| p.is_file())
}

/// Looks for the tor binary: $RCORD_TOR, bundled in the AppImage, next to rcord, in PATH, or (Windows) the one inside rcord.exe.
pub fn find_tor() -> Option<PathBuf> {
    let mut cands: Vec<PathBuf> = Vec::new();
    if let Some(p) = std::env::var_os("RCORD_TOR") {
        cands.push(PathBuf::from(p));
    }
    if let Some(d) = std::env::var_os("APPDIR") {
        cands.push(Path::new(&d).join("usr/bin/tor"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(d) = exe.parent() {
            cands.push(d.join("tor"));
            cands.push(d.join("tor.exe"));
            cands.push(d.join("tor").join("tor.exe"));
        }
    }
    for p in ["/usr/bin/tor", "/usr/sbin/tor", "/usr/local/bin/tor"] {
        cands.push(PathBuf::from(p));
    }
    if let Some(path) = std::env::var_os("PATH") {
        for d in std::env::split_paths(&path) {
            cands.push(d.join("tor"));
            cands.push(d.join("tor.exe"));
        }
    }
    let found = cands.into_iter().find(|p| p.is_file());
    #[cfg(windows)]
    let found = found.or_else(embedded_tor);
    #[cfg(target_os = "android")]
    let found = android_tor().or(found);
    found
}

/// Last "Bootstrapped 45% (tag): Summary" line of a tor log -> (45, "Summary").
pub fn parse_bootstrap(log: &str) -> Option<(u8, String)> {
    let l = log.lines().rev().find(|l| l.contains("Bootstrapped "))?;
    let rest = l.split("Bootstrapped ").nth(1)?;
    let pct: u8 = rest.split('%').next()?.trim().parse().ok()?;
    let text = rest.split("): ").nth(1).unwrap_or("").trim().to_string();
    Some((pct.min(100), text))
}

#[cfg(not(unix))]
fn private_dir(p: &Path) -> Result<(), String> {
    // Windows: the per-user profile folder is already private to the user.
    std::fs::create_dir_all(p).map_err(|e| format!("cannot create {}: {e}", p.display()))
}

#[cfg(unix)]
fn private_dir(p: &Path) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(p).map_err(|e| format!("cannot create {}: {e}", p.display()))?;
    // `mode` only applies to directories that did not exist yet: tighten old ones (created by earlier versions or by hand).
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).map_err(|e| format!("cannot restrict {}: {e}", p.display()))
}

/// "Tor version 0.4.9.11." -> (0, 4, 9, 11)
fn parse_version(text: &str) -> Option<(u32, u32, u32, u32)> {
    let v = text.split("Tor version ").nth(1)?.split_whitespace().next()?.trim_end_matches('.');
    let mut it = v.split('.').map(|x| x.chars().take_while(|c| c.is_ascii_digit()).collect::<String>().parse::<u32>().ok());
    Some((it.next()??, it.next()??, it.next()??, it.next().flatten().unwrap_or(0)))
}

/// Runs `tor <arg>` and returns its stdout, giving up (and killing it) after 3 seconds.
fn tor_output(tor: &Path, arg: &str) -> Option<String> {
    let mut child = Command::new(tor).arg(arg).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
    let start = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() < Duration::from_secs(3) => std::thread::sleep(Duration::from_millis(30)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let mut text = String::new();
    std::io::Read::read_to_string(&mut child.stdout.take()?, &mut text).ok()?;
    Some(text)
}

/// Tor's version from `tor --version`.
fn tor_version(tor: &Path) -> Option<(u32, u32, u32, u32)> {
    parse_version(&tor_output(tor, "--version")?)
}

/// Does this tor build have proof-of-work defenses for onion services (0.4.8+, compiled in)?
fn tor_has_pow(tor: &Path) -> bool {
    if tor_version(tor).map(|v| v >= (0, 4, 8, 0)) != Some(true) {
        return false;
    }
    tor_output(tor, "--list-modules").map(|o| o.lines().any(|l| l.trim() == "pow: yes")).unwrap_or(false)
}

/// Path of the `.onion` hostname file written by tor.
pub fn hostname_path(dir: &Path) -> PathBuf {
    dir.join("tor-server").join("hs").join("hostname")
}

/// Settings shared by the client and the server tor.
/// * `ConnectionPadding 1`: tor's own padding on its links is always on, not just when the network asks for it.
/// * Optional bridges, to hide from your ISP / network (and from the first relay) that you use Tor at all:
///     RCORD_TOR_BRIDGES="obfs4 1.2.3.4:443 FINGERPRINT cert=... iat-mode=0;obfs4 5.6.7.8:443 ..."   (';' between bridges)
///     RCORD_TOR_PT="obfs4 exec /usr/bin/obfs4proxy"   (the pluggable transport program, `sudo apt install obfs4proxy`)
fn privacy_conf() -> Result<String, String> {
    privacy_conf_from(std::env::var("RCORD_TOR_BRIDGES").ok(), std::env::var("RCORD_TOR_PT").ok())
}

fn privacy_conf_from(bridges: Option<String>, pt: Option<String>) -> Result<String, String> {
    // SafeSocks: refuse SOCKS requests that carry a raw IP (possible DNS leak). NoExec is added below
    // unless bridges need an external pluggable-transport program.
    let mut c = String::from("ConnectionPadding 1\nReducedConnectionPadding 0\nSafeSocks 1\n");
    let clean = |s: &str| -> Result<String, String> {
        let s = s.trim();
        if s.is_empty() || s.chars().any(|ch| ch.is_control()) {
            return Err("RCORD_TOR_BRIDGES / RCORD_TOR_PT: empty entry or control characters".into());
        }
        Ok(s.to_string())
    };
    if let Some(b) = bridges {
        let lines: Vec<String> = b.split(';').filter(|x| !x.trim().is_empty()).map(clean).collect::<Result<_, _>>()?;
        if !lines.is_empty() {
            if let Some(pt) = pt {
                c.push_str(&format!("ClientTransportPlugin {}\n", clean(&pt)?));
            }
            c.push_str("UseBridges 1\n");
            for l in lines {
                c.push_str(&format!("Bridge {l}\n"));
            }
            return Ok(c);
        }
    }
    // No bridges: tor never needs to launch another program, so forbid it.
    c.push_str("NoExec 1\n");
    Ok(c)
}

fn torrc_quote(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "\\\\").replace('"', "\\\"")
}

fn base_command(tor: &Path, torrc: &Path) -> Command {
    let mut c = Command::new(tor);
    // If rcord dies (even by kill -9), tor shuts itself down instead of lingering.
    c.arg("-f").arg(torrc).arg("--__OwningControllerProcess").arg(std::process::id().to_string());
    // The bundled tor needs its bundled libraries; harmless when running a system tor.
    if let Some(appdir) = std::env::var_os("APPDIR") {
        let lib = Path::new(&appdir).join("usr/lib");
        let old = std::env::var("LD_LIBRARY_PATH").unwrap_or_default();
        c.env("LD_LIBRARY_PATH", format!("{}:{old}", lib.display()));
    }
    c
}

// ------------------------------------------------------------------------------------------
// Server side: onion service
// ------------------------------------------------------------------------------------------

/// DoS defenses for the onion service, only the ones this tor understands (an unknown option would stop tor):
/// rate limit on introduction requests (0.4.2+) and client proof-of-work when under load (0.4.8+).
fn service_defenses(tor: &Path) -> String {
    let mut c = String::new();
    if tor_version(tor).map(|v| v >= (0, 4, 2, 0)) == Some(true) {
        c.push_str("HiddenServiceEnableIntroDoSDefense 1\n");
    }
    if tor_has_pow(tor) {
        c.push_str("HiddenServicePoWDefensesEnabled 1\n");
    }
    c
}

/// Starts tor as an onion service that forwards to 127.0.0.1:`local_port`, waits until it is
/// reachable and returns `(child, "xxxx.onion:80")`. The caller must keep `child` alive.
pub async fn start_service(dir: &Path, local_port: u16) -> Result<(tokio::process::Child, String), String> {
    let tor = find_tor().ok_or_else(|| format!("the `tor` program was not found ({TOR_MISSING})"))?;
    let base = dir.join("tor-server");
    let data = base.join("data");
    let hs = base.join("hs");
    private_dir(&base)?;
    private_dir(&data)?;
    private_dir(&hs)?;
    let torrc = base.join("torrc");
    let conf = format!(
        "DataDirectory \"{}\"\nSocksPort 0\nClientOnly 1\nAvoidDiskWrites 1\nSafeLogging 1\nLog notice stdout\n\
         HiddenServiceDir \"{}\"\nHiddenServiceVersion 3\nHiddenServicePort 80 127.0.0.1:{}\n{}{}",
        torrc_quote(&data),
        torrc_quote(&hs),
        local_port,
        service_defenses(&tor),
        privacy_conf()?
    );
    std::fs::write(&torrc, conf).map_err(|e| format!("cannot write torrc: {e}"))?;

    let mut cmd = tokio::process::Command::from(base_command(&tor, &torrc));
    cmd.stdout(Stdio::piped()).stderr(Stdio::null()).stdin(Stdio::null()).kill_on_drop(true);
    let mut child = cmd.spawn().map_err(|e| format!("cannot start tor ({}): {e}", tor.display()))?;
    let out = child.stdout.take().ok_or("no tor output")?;
    let mut lines = BufReader::new(out).lines();

    let wait = async {
        let mut last = 255u8;
        while let Ok(Some(l)) = lines.next_line().await {
            if let Some((pct, text)) = parse_bootstrap(&l) {
                if pct != last {
                    last = pct;
                    println!("  tor          : {pct:>3}%  {text}");
                }
            }
            if l.contains("Bootstrapped 100%") {
                return Ok(());
            }
            if l.contains("[err]") {
                return Err(format!("tor: {}", l.split("[err]").nth(1).unwrap_or(&l).trim()));
            }
        }
        Err("tor exited before it was ready".to_string())
    };
    timeout(bootstrap_timeout(), wait).await.map_err(|_| "tor could not connect to the Tor network in time".to_string())??;

    let host = std::fs::read_to_string(hostname_path(dir)).map_err(|e| format!("tor did not create the onion address: {e}"))?;
    let host = host.trim().to_string();
    if !host.ends_with(".onion") {
        return Err("tor produced an unexpected onion address".into());
    }
    // Keep draining tor's output so it never blocks on a full pipe.
    tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
    Ok((child, format!("{host}:80")))
}

// ------------------------------------------------------------------------------------------
// Client side: private Tor client + SOCKS5
// ------------------------------------------------------------------------------------------

static CLIENT_TOR: OnceLock<Mutex<Option<(Child, String)>>> = OnceLock::new();

fn free_port() -> Option<u16> {
    std::net::TcpListener::bind(("127.0.0.1", 0)).ok().and_then(|l| l.local_addr().ok()).map(|a| a.port())
}

/// Returns the address of a SOCKS5 proxy that can reach `.onion` services. Uses `$RCORD_SOCKS`
/// if set, otherwise starts (once) a private tor client bundled with rcord.
pub async fn client_proxy(dir: &Path, progress: &(dyn Fn(u8, String) + Send + Sync)) -> Result<String, String> {
    if let Ok(p) = std::env::var("RCORD_SOCKS") {
        if !p.trim().is_empty() {
            return Ok(p.trim().to_string());
        }
    }
    {
        let mut g = CLIENT_TOR.get_or_init(|| Mutex::new(None)).lock().unwrap();
        if let Some((child, addr)) = g.as_mut() {
            if matches!(child.try_wait(), Ok(None)) {
                progress(100, "Tor is ready".into());
                return Ok(addr.clone());
            }
            *g = None;
        }
    }
    let tor = find_tor().ok_or_else(|| format!("this server uses a Tor (.onion) address but the `tor` program was not found ({TOR_MISSING}; or set RCORD_SOCKS=127.0.0.1:9050)"))?;
    let base = dir.join("tor-client");
    let data = base.join("data");
    private_dir(&base)?;
    private_dir(&data)?;
    let port = free_port().ok_or("no free local port for tor")?;
    let addr = format!("127.0.0.1:{port}");
    let log = base.join("tor.log");
    let torrc = base.join("torrc");
    // The log goes to stdout, which we redirect to a file (a quoted path in a `Log` line is not accepted by tor).
    let conf = format!(
        "DataDirectory \"{}\"\nSocksPort 127.0.0.1:{port}\nSocksPolicy accept 127.0.0.1\nSocksPolicy reject *\nClientOnly 1\nAvoidDiskWrites 1\nSafeLogging 1\nLog notice stdout\n{}",
        torrc_quote(&data),
        privacy_conf()?
    );
    std::fs::write(&torrc, conf).map_err(|e| format!("cannot write torrc: {e}"))?;
    let logf = {
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        o.open(&log)
    }
    .map_err(|e| format!("cannot create {}: {e}", log.display()))?;
    let logf2 = logf.try_clone().map_err(|e| e.to_string())?;
    let child = base_command(&tor, &torrc)
        .stdin(Stdio::null())
        .stdout(Stdio::from(logf))
        .stderr(Stdio::from(logf2))
        .spawn()
        .map_err(|e| format!("cannot start tor ({}): {e}", tor.display()))?;
    *CLIENT_TOR.get_or_init(|| Mutex::new(None)).lock().unwrap() = Some((child, addr.clone()));

    let kill_client = || {
        if let Some((mut c, _)) = CLIENT_TOR.get().and_then(|m| m.lock().unwrap().take()) {
            let _ = c.kill();
            let _ = c.wait();
        }
    };
    let tail = |log: &Path| -> String {
        let t = std::fs::read_to_string(log).unwrap_or_default();
        let lines: Vec<&str> = t.lines().filter(|l| l.contains("[warn]") || l.contains("[err]") || l.contains("Bootstrapped")).collect();
        lines.iter().rev().take(3).rev().cloned().collect::<Vec<_>>().join(" | ")
    };
    let started = std::time::Instant::now();
    progress(0, "Starting Tor".into());
    let mut shown: Option<(u8, String)> = None;
    let result: Result<(), String> = loop {
        let t = std::fs::read_to_string(&log).unwrap_or_default();
        if let Some(p) = parse_bootstrap(&t) {
            if shown.as_ref() != Some(&p) {
                progress(p.0, p.1.clone());
                shown = Some(p);
            }
        }
        if t.contains("Bootstrapped 100%") {
            break Ok(());
        }
        let exited = {
            let mut g = CLIENT_TOR.get().unwrap().lock().unwrap();
            match g.as_mut().map(|(c, _)| c.try_wait()) {
                Some(Ok(None)) => false,
                _ => true,
            }
        };
        if exited {
            break Err(format!("tor stopped unexpectedly: {}", tail(&log)));
        }
        if started.elapsed() > bootstrap_timeout() {
            break Err(format!("tor could not connect to the Tor network in time ({})", tail(&log)));
        }
        sleep(Duration::from_millis(300)).await;
    };
    match result {
        Ok(()) => Ok(addr),
        Err(e) => {
            kill_client();
            // A Tor already running on this machine (system service or Tor Browser) is used only if the user
            // asks for it with RCORD_TOR_SYSTEM=1: otherwise any local process listening on 9050/9150 could
            // pose as Tor and see where this client connects and when.
            if std::env::var("RCORD_TOR_SYSTEM").map(|v| v == "1").unwrap_or(false) {
                for p in ["127.0.0.1:9050", "127.0.0.1:9150"] {
                    if matches!(timeout(Duration::from_secs(1), TcpStream::connect(p)).await, Ok(Ok(_))) {
                        progress(100, "Using the Tor already running on this computer".into());
                        return Ok(p.to_string());
                    }
                }
            }
            Err(e)
        }
    }
}

/// Minimal SOCKS5 (no auth) CONNECT with the destination sent as a domain name, so the name is
/// resolved by Tor and never by the local DNS.
pub async fn socks5_connect(proxy: &str, host: &str, port: u16) -> Result<TcpStream, String> {
    let es = |e: std::io::Error| e.to_string();
    if host.len() > 255 {
        return Err("host name too long".into());
    }
    let mut s = TcpStream::connect(proxy).await.map_err(|e| format!("cannot reach the Tor proxy {proxy}: {e}"))?;
    s.write_all(&[5, 1, 0]).await.map_err(es)?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await.map_err(es)?;
    if r != [5, 0] {
        return Err("the proxy does not accept unauthenticated SOCKS5".into());
    }
    let mut req = vec![5, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await.map_err(es)?;
    let mut h = [0u8; 4];
    s.read_exact(&mut h).await.map_err(es)?;
    if h[0] != 5 || h[1] != 0 {
        let why = match h[1] {
            4 => "host unreachable (is the server running and connected to Tor?)",
            5 => "connection refused by the onion service",
            6 => "TTL expired (could not reach the onion service in time)",
            0xF0..=0xF7 => "onion service not found or unreachable",
            _ => "SOCKS error",
        };
        return Err(format!("Tor could not connect: {why} (code {})", h[1]));
    }
    let skip = match h[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await.map_err(es)?;
            l[0] as usize + 2
        }
        _ => return Err("bad SOCKS5 reply".into()),
    };
    let mut junk = vec![0u8; skip];
    s.read_exact(&mut junk).await.map_err(es)?;
    let _ = s.set_nodelay(true);
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::privacy_conf_from;
    #[test]
    fn privacy_conf_pads_links_and_validates_bridges() {
        let base = privacy_conf_from(None, None).unwrap();
        assert!(base.contains("ConnectionPadding 1") && !base.contains("UseBridges"));
        assert!(base.contains("NoExec 1\n") && base.contains("SafeSocks 1\n"));
        let c = privacy_conf_from(Some("obfs4 1.2.3.4:443 AAAA cert=x iat-mode=0; obfs4 5.6.7.8:443 BBBB".into()), Some("obfs4 exec /usr/bin/obfs4proxy".into())).unwrap();
        assert!(c.contains("UseBridges 1\n") && c.contains("Bridge obfs4 1.2.3.4:443 AAAA cert=x iat-mode=0\n") && c.contains("Bridge obfs4 5.6.7.8:443 BBBB\n"));
        assert!(c.contains("ClientTransportPlugin obfs4 exec /usr/bin/obfs4proxy\n"));
        // bridges need the pluggable-transport program, so NoExec must not be there
        assert!(!c.contains("NoExec"));
        // nobody can smuggle extra torrc directives through the environment
        assert!(privacy_conf_from(Some("obfs4 1.2.3.4:443 A\nSocksPort 0.0.0.0:9050".into()), None).is_err());
        assert!(privacy_conf_from(Some("obfs4 1.2.3.4:443 A".into()), Some("obfs4 exec x\nLog debug".into())).is_err());
    }

    use super::parse_bootstrap;
    #[test]
    fn parses_tor_version() {
        use super::parse_version;
        assert_eq!(parse_version("Tor version 0.4.9.11.\n"), Some((0, 4, 9, 11)));
        assert_eq!(parse_version("Tor version 0.4.8.12 (git-abc).\n"), Some((0, 4, 8, 12)));
        assert_eq!(parse_version("Tor version 0.4.7.16-dev.\n"), Some((0, 4, 7, 16)));
        assert!(parse_version("garbage").is_none());
        assert!(parse_version("Tor version 0.4.9.11.").unwrap() >= (0, 4, 8, 0));
        assert!(parse_version("Tor version 0.4.7.16.").unwrap() < (0, 4, 8, 0));
    }
    #[test]
    fn parses_tor_progress() {
        let log = "Dec 04 [notice] Opened Socks listener\nDec 04 [notice] Bootstrapped 5% (conn): Connecting to a relay\nDec 04 [notice] Bootstrapped 45% (loading_descriptors): Loading relay descriptors\n";
        assert_eq!(parse_bootstrap(log), Some((45, "Loading relay descriptors".into())));
        assert_eq!(parse_bootstrap("Bootstrapped 100% (done): Done"), Some((100, "Done".into())));
        assert_eq!(parse_bootstrap("nothing here"), None);
    }
}
