//! Self-hosting helpers: find our addresses and ask the router (UPnP) to forward the port.
//! No third-party service is contacted. The UDP "connect" trick only asks the OS which local
//! address it would use; no packet is sent.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::Duration;

pub fn local_ipv4() -> Option<Ipv4Addr> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:9").ok()?;
    match s.local_addr().ok()?.ip() {
        IpAddr::V4(v) if !v.is_unspecified() => Some(v),
        _ => None,
    }
}

pub fn global_ipv6() -> Option<Ipv6Addr> {
    let s = UdpSocket::bind("[::]:0").ok()?;
    s.connect("[2001:db8::1]:9").ok()?;
    match s.local_addr().ok()?.ip() {
        IpAddr::V6(v) if (v.segments()[0] & 0xe000) == 0x2000 => Some(v),
        _ => None,
    }
}

/// Private, loopback, link-local or carrier-grade-NAT (100.64.0.0/10) = not reachable from the internet.
pub fn is_unroutable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_private() || v.is_loopback() || v.is_link_local() || (v.octets()[0] == 100 && (v.octets()[1] & 0xc0) == 64),
        IpAddr::V6(v) => {
            let s = v.segments();
            v.is_loopback() || v.is_unspecified() || (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80
        }
    }
}

pub enum Upnp {
    Mapped(IpAddr),
    NoRouter(String),
}

/// Asks the router to forward TCP `port` to this machine (lease 1h; the caller renews it).
pub fn upnp_map(port: u16, local: Ipv4Addr) -> Upnp {
    let opts = igd_next::SearchOptions { timeout: Some(Duration::from_secs(4)), ..Default::default() };
    let gw = match igd_next::search_gateway(opts) {
        Ok(g) => g,
        Err(e) => return Upnp::NoRouter(format!("no UPnP router found ({e})")),
    };
    if let Err(e) = gw.add_port(igd_next::PortMappingProtocol::TCP, port, SocketAddr::new(IpAddr::V4(local), port), 3600, "rcord") {
        return Upnp::NoRouter(format!("router refused the port mapping ({e})"));
    }
    match gw.get_external_ip() {
        Ok(ip) => Upnp::Mapped(ip),
        Err(e) => Upnp::NoRouter(format!("port opened but external address unknown ({e})")),
    }
}
