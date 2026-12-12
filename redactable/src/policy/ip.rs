use super::{IpAddress, RedactionPolicy};
use std::{
    borrow::Cow,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

fn redact_ipv4(addr: Ipv4Addr) -> Ipv4Addr {
    let octets = addr.octets();
    Ipv4Addr::new(0, 0, 0, octets[3])
}

fn redact_ipv6(addr: Ipv6Addr) -> Ipv6Addr {
    // Dual-stack listeners commonly observe IPv4 clients as IPv4-mapped IPv6
    // addresses (::ffff:a.b.c.d). The last 16-bit segment of those holds the
    // last TWO octets of the embedded IPv4, so redact the embedded address
    // with the IPv4 rule (keep only the final octet) instead.
    if let Some(v4) = addr.to_ipv4_mapped() {
        return redact_ipv4(v4).to_ipv6_mapped();
    }
    let segments = addr.segments();
    Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, segments[7])
}

impl RedactionPolicy<Ipv4Addr> for IpAddress {
    fn redact(value: &Ipv4Addr) -> Cow<'_, str> {
        Cow::Owned(redact_ipv4(*value).to_string())
    }
}

impl RedactionPolicy<Ipv6Addr> for IpAddress {
    fn redact(value: &Ipv6Addr) -> Cow<'_, str> {
        Cow::Owned(redact_ipv6(*value).to_string())
    }
}

fn masked(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v) => redact_ipv4(v).into(),
        IpAddr::V6(v) => redact_ipv6(v).into(),
    }
}

impl RedactionPolicy<IpAddr> for IpAddress {
    fn redact(value: &IpAddr) -> Cow<'_, str> {
        Cow::Owned(masked(*value).to_string())
    }
}

impl RedactionPolicy<SocketAddr> for IpAddress {
    fn redact(value: &SocketAddr) -> Cow<'_, str> {
        let mut socket = *value;
        socket.set_ip(masked(value.ip()));
        Cow::Owned(socket.to_string())
    }
}
