//! IP address filtering utilities for SSRF protection.

use std::net::{Ipv4Addr, Ipv6Addr};

pub fn is_private_ipv4(ip: &Ipv4Addr) -> bool {
    let octets = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || octets[0] == 0
        || (octets[0] == 100 && (octets[1] & 0xC0) == 64)
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        || ip.is_broadcast()
        || ip.is_multicast()
}

/// An IPv4-mapped address (`::ffff:a.b.c.d`) is judged as the IPv4 address
/// it reaches; `::` reaches the host itself. Multicast is refused as for
/// IPv4 (UDP-over-TCP could otherwise reach every host of a group).
pub fn is_private_ipv6(ip: &Ipv6Addr) -> bool {
    if let Some(ipv4) = ip.to_ipv4_mapped() {
        return is_private_ipv4(&ipv4);
    }
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || is_ipv6_ula(ip)
        || is_ipv6_link_local(ip)
}

fn is_ipv6_ula(ip: &Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xfe00) == 0xfc00
}

fn is_ipv6_link_local(ip: &Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_private_ipv4() {
        assert!(is_private_ipv4(&Ipv4Addr::new(127, 0, 0, 1)));
        assert!(is_private_ipv4(&Ipv4Addr::new(10, 0, 0, 1)));
        assert!(is_private_ipv4(&Ipv4Addr::new(192, 168, 1, 1)));
        assert!(!is_private_ipv4(&Ipv4Addr::new(8, 8, 8, 8)));
    }

    #[test]
    fn test_private_ipv6() {
        assert!(is_private_ipv6(&Ipv6Addr::LOCALHOST));
        assert!(is_private_ipv6(&"fc00::1".parse().unwrap()));
        assert!(is_private_ipv6(&"fe80::1".parse().unwrap()));
        assert!(!is_private_ipv6(&"2001:4860:4860::8888".parse().unwrap()));
    }

    /// Linux sends to `::ffff:a.b.c.d` as to `a.b.c.d`, and to `::` as to
    /// the host itself, so neither may pass for a public IPv6 address; nor
    /// may multicast, refused for IPv4 too.
    #[test]
    fn test_private_ipv6_covers_ipv4_mapped_and_unspecified() {
        for private in [
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "::",
            "ff02::1",
            "ff05::2",
        ] {
            assert!(is_private_ipv6(&private.parse().unwrap()), "{private}");
        }
        assert!(!is_private_ipv6(&"::ffff:8.8.8.8".parse().unwrap()));
    }
}
