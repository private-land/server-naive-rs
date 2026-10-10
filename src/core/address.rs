//! Network address type used throughout the Naive proxy.

use std::borrow::Cow;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Network address (IPv4, IPv6, or domain)
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Address {
    IPv4([u8; 4], u16),
    IPv6([u8; 16], u16),
    Domain(String, u16),
}

/// Log-safe: only logs (`target = %target`) display an `Address`; dialing
/// and routing use `host()`. A domain is client-chosen text, so control
/// and bidirectional-control characters print as `\u{..}` and a backslash
/// as `\\`: the name can neither end the line nor reorder it.
impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use std::fmt::Write;
        match self {
            Address::IPv4(ip, port) => write!(f, "{}:{}", Ipv4Addr::from(*ip), port),
            Address::IPv6(ip, port) => write!(f, "[{}]:{}", Ipv6Addr::from(*ip), port),
            Address::Domain(domain, port) => {
                for c in domain.chars() {
                    match c {
                        '\\' => f.write_str("\\\\")?,
                        c if c.is_control()
                            || matches!(
                                c,
                                '\u{2028}'
                                    | '\u{2029}'
                                    | '\u{200e}'
                                    | '\u{200f}'
                                    | '\u{202a}'..='\u{202e}'
                                    | '\u{2066}'..='\u{2069}'
                            ) =>
                        {
                            write!(f, "\\u{{{:x}}}", c as u32)?
                        }
                        c => f.write_char(c)?,
                    }
                }
                write!(f, ":{port}")
            }
        }
    }
}

impl Address {
    /// Parse an authority string (host:port) into an Address.
    pub fn from_authority(authority: &str) -> Option<Self> {
        // Handle IPv6: "[::1]:443"
        if authority.starts_with('[') {
            let close = authority.find(']')?;
            let host = &authority[1..close];
            let rest = &authority[close + 1..];
            let port_str = rest.strip_prefix(':')?.trim();
            let port: u16 = port_str.parse().ok()?;
            let ipv6: Ipv6Addr = host.parse().ok()?;
            let octets = ipv6.octets();
            return Some(Address::IPv6(octets, port));
        }

        let colon = authority.rfind(':')?;
        let host = &authority[..colon];
        let port_str = &authority[colon + 1..];
        let port: u16 = port_str.parse().ok()?;

        // Try IPv4
        if let Ok(ipv4) = host.parse::<Ipv4Addr>() {
            return Some(Address::IPv4(ipv4.octets(), port));
        }

        // Domain
        Some(Address::Domain(host.to_string(), port))
    }

    pub fn port(&self) -> u16 {
        match self {
            Address::IPv4(_, port) => *port,
            Address::IPv6(_, port) => *port,
            Address::Domain(_, port) => *port,
        }
    }

    pub fn host(&self) -> Cow<'_, str> {
        match self {
            Address::IPv4(ip, _) => Cow::Owned(Ipv4Addr::from(*ip).to_string()),
            Address::IPv6(ip, _) => Cow::Owned(Ipv6Addr::from(*ip).to_string()),
            Address::Domain(domain, _) => Cow::Borrowed(domain),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_from_authority_domain() {
        let addr = Address::from_authority("example.com:443").unwrap();
        assert!(matches!(addr, Address::Domain(ref d, 443) if d == "example.com"));
    }

    #[test]
    fn test_from_authority_ipv4() {
        let addr = Address::from_authority("1.2.3.4:80").unwrap();
        assert!(matches!(addr, Address::IPv4([1, 2, 3, 4], 80)));
    }

    #[test]
    fn test_from_authority_ipv6() {
        let addr = Address::from_authority("[::1]:443").unwrap();
        assert!(matches!(addr, Address::IPv6(_, 443)));
    }

    #[test]
    fn test_display_domain() {
        let addr = Address::Domain("example.com".into(), 443);
        assert_eq!(addr.to_string(), "example.com:443");
    }

    #[test]
    fn test_display_ipv4() {
        let addr = Address::IPv4([8, 8, 8, 8], 53);
        assert_eq!(addr.to_string(), "8.8.8.8:53");
    }

    /// `Display` feeds DEBUG/WARN log fields (`target = %target`); the
    /// client-chosen name must not break or reorder the line there.
    #[test]
    fn test_display_escapes_domain_for_logs() {
        let forged = "a.example\n26-10-03 00:00:00 INFO forged\r\u{2028}\u{202e}\\";
        let shown = Address::Domain(forged.into(), 443).to_string();
        assert_eq!(
            shown,
            "a.example\\u{a}26-10-03 00:00:00 INFO forged\\u{d}\\u{2028}\\u{202e}\\\\:443"
        );
        assert!(!shown.contains(['\n', '\r']));
        // Dialing still uses the raw name; ordinary names display unchanged.
        assert_eq!(Address::Domain(forged.into(), 443).host(), forged);
        assert_eq!(
            Address::Domain("例子.example".into(), 53).to_string(),
            "例子.example:53"
        );
        assert_eq!(
            Address::IPv4([192, 0, 2, 1], 80).to_string(),
            "192.0.2.1:80"
        );
        let ipv6: Ipv6Addr = "2001:db8::1".parse().unwrap();
        assert_eq!(
            Address::IPv6(ipv6.octets(), 443).to_string(),
            "[2001:db8::1]:443"
        );
    }

    #[test]
    fn test_from_authority_invalid_port() {
        assert!(Address::from_authority("example.com:99999").is_none());
        assert!(Address::from_authority("example.com").is_none());
    }

    #[test]
    fn test_host_domain_borrows() {
        let addr = Address::Domain("example.com".into(), 80);
        assert!(matches!(addr.host(), Cow::Borrowed(_)));
    }

    #[test]
    fn test_host_ipv4_owns() {
        let addr = Address::IPv4([1, 2, 3, 4], 80);
        assert!(matches!(addr.host(), Cow::Owned(_)));
    }
}
