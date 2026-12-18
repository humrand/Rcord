mod audio;
mod client;
mod e2e;
mod netinfo;
mod onion;
mod pq;
mod proto;
mod secure;
mod server;
mod theme;
mod tunnel;
mod voice;

use std::path::PathBuf;

/// Android: the app's private data folder, handed over by `android_main`.
#[cfg(target_os = "android")]
static ANDROID_DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// Android: the native activity, needed by the window system (set once by `android_main`).
#[cfg(target_os = "android")]
pub static ANDROID_APP: std::sync::OnceLock<winit::platform::android::activity::AndroidApp> = std::sync::OnceLock::new();

/// Android entry point (called by the NativeActivity glue): the app is always the GUI client.
#[cfg(target_os = "android")]
#[no_mangle]
fn android_main(app: winit::platform::android::activity::AndroidApp) {
    if let Some(p) = app.internal_data_path() {
        let _ = ANDROID_DIR.set(p);
    }
    // Tor is bundled in the APK (libtor.so). Only if it is missing, fall back to Orbot (the Tor app for Android).
    if onion::find_tor().is_none() && std::env::var_os("RCORD_SOCKS").is_none() {
        std::env::set_var("RCORD_SOCKS", "127.0.0.1:9050");
    }
    let _ = ANDROID_APP.set(app);
    client::run(data_dir());
}

#[cfg(target_os = "android")]
fn data_dir() -> PathBuf {
    let d = ANDROID_DIR.get().cloned().unwrap_or_else(|| PathBuf::from("/data/local/tmp")).join("rcord-data");
    let _ = std::fs::create_dir_all(&d);
    d
}

/// Data lives next to the AppImage (or the binary), never in hidden folders.
#[cfg(not(target_os = "android"))]
fn data_dir() -> PathBuf {
    let base = std::env::var_os("APPIMAGE")
        .map(PathBuf::from)
        .and_then(|p| p.parent().map(|x| x.to_path_buf()))
        .or_else(|| std::env::current_exe().ok().and_then(|p| p.parent().map(|x| x.to_path_buf())))
        .unwrap_or_else(|| PathBuf::from("."));
    let d = base.join("rcord-data");
    std::fs::create_dir_all(&d).expect("cannot create rcord-data next to the executable");
    d
}

const USAGE: &str = "rcord - self-hosted encrypted chat

  rcord                      start the client (GUI)
  rcord server [options]     run a server on this machine

server options:
  --port N          TCP port to listen on (default 8080)
  --reg-code CODE   require this code to create accounts (recommended; otherwise one is generated)
  --no-upnp         do not ask the router to forward the port automatically

By default the server is published as a Tor onion service (free, open source, end-to-end encrypted,
works behind any router/CGNAT). Its .onion address and key fingerprint never change as long as you keep
rcord-data/tor-server/hs/ and rcord-data/server.key, and the client has them built in.
  --bore            (disabled unless RCORD_ALLOW_BORE=1) use the bore relay instead. A bore relay sees the IP
                    address of the server AND of every client, and when they connect. Tor does not.
  --tunnel-server H, --tunnel-port N, --tunnel-secret S   bore options (same restriction)
  --no-fallback     with --bore: do not switch to Tor when the relay stops answering 2 pings
  --no-tunnel       do not use any tunnel: LAN/IPv6 + UPnP only
  --open-registration  do not auto-generate a registration code
";

/// Windows: when the GUI is started by double click, Windows opens a console window that nobody needs: close it.
/// Started from a terminal (more than one process on the console) it is left alone, so logs stay visible.
#[cfg(windows)]
fn hide_console_if_ours() {
    extern "system" {
        fn GetConsoleProcessList(list: *mut u32, count: u32) -> u32;
        fn FreeConsole() -> i32;
    }
    let mut pids = [0u32; 2];
    // SAFETY: plain kernel32 calls with a valid buffer of the length we pass.
    unsafe {
        if GetConsoleProcessList(pids.as_mut_ptr(), 2) == 1 {
            FreeConsole();
        }
    }
}
#[cfg(not(windows))]
fn hide_console_if_ours() {}

pub fn desktop_main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{USAGE}");
        return;
    }
    if args.first().map(|s| s == "server").unwrap_or(false) {
        let mut opts = server::Opts { port: 8080, reg_code: None, upnp: true, tunnel: None, open_registration: false };
        let mut tun = server::TunnelCfg { server: "bore.pub".into(), port: 0, secret: None, fallback: true, tor_only: true };
        let mut want_tunnel = true; // Tor by default, always
        let bore_ok = std::env::var_os("RCORD_ALLOW_BORE").map(|v| v == "1").unwrap_or(false);
        let no_bore = |flag: &str| {
            eprintln!(
                "{flag} is disabled: a bore relay learns the IP address of the server and of every client and when they\n\
                 connect (Tor hides all of that). If you accept that, run again with RCORD_ALLOW_BORE=1."
            );
            std::process::exit(2)
        };
        let mut i = 1;
        while i < args.len() {
            match args[i].as_str() {
                "--port" => {
                    opts.port = args.get(i + 1).and_then(|p| p.parse().ok()).unwrap_or_else(|| {
                        eprintln!("--port needs a number");
                        std::process::exit(2)
                    });
                    i += 1;
                }
                "--reg-code" => {
                    opts.reg_code = args.get(i + 1).cloned();
                    i += 1;
                }
                "--no-upnp" => opts.upnp = false,
                "--tunnel" | "--tor" => {} // Tor is already the default (kept so old command lines still work)
                "--bore" => {
                    if !bore_ok { no_bore("--bore"); }
                    eprintln!("WARNING: bore relay in use: it sees the IP of the server and of every client, and their connection times.");
                    tun.tor_only = false
                }
                "--no-tunnel" => want_tunnel = false,
                "--no-fallback" => tun.fallback = false,
                "--open-registration" => opts.open_registration = true,
                "--tunnel-server" => {
                    if !bore_ok { no_bore("--tunnel-server"); }
                    tun.tor_only = false;
                    tun.server = args.get(i + 1).cloned().unwrap_or_else(|| {
                        eprintln!("--tunnel-server needs a host");
                        std::process::exit(2)
                    });
                    i += 1;
                }
                "--tunnel-port" => {
                    if !bore_ok { no_bore("--tunnel-port"); }
                    tun.tor_only = false;
                    tun.port = args.get(i + 1).and_then(|p| p.parse().ok()).unwrap_or_else(|| {
                        eprintln!("--tunnel-port needs a number");
                        std::process::exit(2)
                    });
                    i += 1;
                }
                "--tunnel-secret" => {
                    if !bore_ok { no_bore("--tunnel-secret"); }
                    tun.tor_only = false;
                    tun.secret = args.get(i + 1).cloned();
                    i += 1;
                }
                other => {
                    eprintln!("unknown option {other}\n\n{USAGE}");
                    std::process::exit(2)
                }
            }
            i += 1;
        }
        if want_tunnel {
            opts.tunnel = Some(tun);
        }
        let dir = data_dir();
        tokio::runtime::Runtime::new().unwrap().block_on(server::run(opts, dir));
    } else {
        hide_console_if_ours();
        client::run(data_dir());
    }
}

#[cfg(test)]
mod tests;
