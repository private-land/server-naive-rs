//! Hook traits for extensibility

use super::address::Address;
use async_trait::async_trait;
use dns_cache_rs::DnsCache;
use std::net::IpAddr;
use std::sync::Arc;

pub type UserId = i64;

/// What a credential authenticated as: the user, and the generation of that
/// user's credential when it did.
///
/// A tunnel keeps the grant it authenticated with. The generation changes
/// whenever the user's credential is revoked (the user removed, its UUID
/// changed, or removed and added back, even with the same UUID): a tunnel
/// whose grant is no longer [current](Authenticator::is_current) belongs to
/// a revoked credential and ends, while tunnels that authenticated after the
/// revocation hold the new generation and stay. The generation is only
/// compared, never reported: stats, logs and panel reports use the user ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Grant {
    pub user_id: UserId,
    pub generation: u64,
}

/// Authenticator trait — synchronous for lock-free lookup on the hot path.
///
/// For Naive, the credential is the password from HTTP Basic Auth (UUID string).
pub trait Authenticator: Send + Sync {
    fn authenticate(&self, credential: &str) -> Option<UserId>;

    /// Authenticates `credential` and returns the grant its tunnel keeps.
    ///
    /// The default is for an authenticator that does not track revocations:
    /// the user [`authenticate`](Self::authenticate) finds, at generation 0.
    fn authenticate_grant(&self, credential: &str) -> Option<Grant> {
        self.authenticate(credential).map(|user_id| Grant {
            user_id,
            generation: 0,
        })
    }

    /// Whether `grant` is still its user's current credential: false once
    /// the credential it came from was revoked.
    ///
    /// The default (no revocation tracking) keeps every grant current; an
    /// authenticator whose users can be revoked must override it, or its
    /// tunnels outlive their credential.
    fn is_current(&self, grant: Grant) -> bool {
        let _ = grant;
        true
    }
}

pub trait StatsCollector: Send + Sync {
    fn record_request(&self, user_id: UserId);
    fn record_upload(&self, user_id: UserId, bytes: u64);
    fn record_download(&self, user_id: UserId, bytes: u64);
}

// `async_trait` marks the boxed future it returns `#[must_use]`, which the
// future already is; clippy 1.99 reports that as `double_must_use`.
#[allow(clippy::double_must_use)]
#[async_trait]
pub trait OutboundRouter: Send + Sync {
    async fn route(&self, addr: &Address) -> OutboundType;

    /// Route the target of a UDP datagram (UDP-over-TCP). Defaults to
    /// [`route`](Self::route); a router with protocol-specific rules, such as
    /// `reject(all, udp/443)`, overrides it.
    async fn route_udp(&self, addr: &Address) -> OutboundType {
        self.route(addr).await
    }
}

#[derive(Clone)]
pub enum OutboundType {
    /// Direct connection, optionally carrying the router's already-SSRF-checked
    /// resolved IPs (both families when available) so the connect path does not
    /// re-resolve to an unchecked address.
    ///
    /// `dialer` is set for a `direct` outbound with custom dialing options
    /// (bind/mode/fastOpen/nodelay/keepalive/connectTimeout) that the bare
    /// connect path cannot apply: the connect path dials through it, feeding it
    /// `resolved` via `ResolveInfo` so the handler binds and applies mode/family
    /// fallback without re-resolving. `None` means a plain direct connection.
    Direct {
        resolved: Option<Arc<[IpAddr]>>,
        dialer: Option<Arc<crate::acl::OutboundHandler>>,
    },
    Reject,
    Proxy(Arc<crate::acl::OutboundHandler>),
}

impl std::fmt::Debug for OutboundType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OutboundType::Direct { dialer: None, .. } => write!(f, "Direct"),
            OutboundType::Direct {
                dialer: Some(h), ..
            } => write!(f, "Direct({:?})", h),
            OutboundType::Reject => write!(f, "Reject"),
            OutboundType::Proxy(h) => write!(f, "Proxy({:?})", h),
        }
    }
}

/// Direct router — routes all traffic directly with optional private IP blocking
pub struct DirectRouter {
    block_private_ip: bool,
    dns_cache: DnsCache,
}

impl DirectRouter {
    pub fn with_cache(block_private_ip: bool, dns_cache: DnsCache) -> Self {
        Self {
            block_private_ip,
            dns_cache,
        }
    }
}

#[async_trait]
impl OutboundRouter for DirectRouter {
    async fn route(&self, addr: &Address) -> OutboundType {
        if self.block_private_ip {
            let (is_private, resolved) =
                crate::core::dns::check_private_and_resolve(&self.dns_cache, addr).await;
            if is_private {
                return OutboundType::Reject;
            }
            // Fail closed: a domain we could not resolve (so could not private-IP
            // check) must not fall through to a connect path that re-resolves it
            // through an unchecked resolver. IP literals were already checked.
            if resolved.is_none() && matches!(addr, Address::Domain(..)) {
                return OutboundType::Reject;
            }
            return OutboundType::Direct {
                resolved,
                dialer: None,
            };
        }
        OutboundType::Direct {
            resolved: None,
            dialer: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;

    fn mock_cache_with(
        host: &str,
        result: Result<Vec<IpAddr>, dns_cache_rs::DnsError>,
    ) -> DnsCache {
        let mock = Arc::new(dns_cache_rs::MockResolver::new());
        mock.set(host, result);
        DnsCache::builder()
            .resolver_arc(mock as Arc<dyn dns_cache_rs::Resolver>)
            .build()
            .expect("DnsCache build")
    }

    #[tokio::test]
    async fn test_direct_router_blocks_loopback() {
        let router = DirectRouter::with_cache(true, DnsCache::new());
        let addr = Address::IPv4([127, 0, 0, 1], 80);
        assert!(matches!(router.route(&addr).await, OutboundType::Reject));
    }

    #[tokio::test]
    async fn test_direct_router_allows_public_ip() {
        let router = DirectRouter::with_cache(true, DnsCache::new());
        let addr = Address::IPv4([8, 8, 8, 8], 80);
        assert!(matches!(
            router.route(&addr).await,
            OutboundType::Direct {
                resolved: None,
                dialer: None
            }
        ));
    }

    #[tokio::test]
    async fn test_direct_router_allows_private_when_disabled() {
        let router = DirectRouter::with_cache(false, DnsCache::new());
        let addr = Address::IPv4([127, 0, 0, 1], 80);
        assert!(matches!(
            router.route(&addr).await,
            OutboundType::Direct {
                resolved: None,
                dialer: None
            }
        ));
    }

    #[tokio::test]
    async fn test_direct_router_blocks_domain_resolving_to_private() {
        let cache = mock_cache_with(
            "internal.example",
            Ok(vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))]),
        );
        let router = DirectRouter::with_cache(true, cache);
        let addr = Address::Domain("internal.example".to_string(), 80);
        assert!(matches!(router.route(&addr).await, OutboundType::Reject));
    }

    #[tokio::test]
    async fn test_direct_router_public_domain() {
        let cache = mock_cache_with(
            "example.com",
            Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]),
        );
        let router = DirectRouter::with_cache(true, cache);
        let addr = Address::Domain("example.com".to_string(), 80);
        assert!(matches!(
            router.route(&addr).await,
            OutboundType::Direct {
                resolved: Some(_),
                ..
            }
        ));
    }

    /// An IPv4-mapped IPv6 literal reaches the IPv4 address it carries, and
    /// `::` the host itself: both are private.
    #[tokio::test]
    async fn test_direct_router_blocks_ipv4_mapped_and_unspecified() {
        let router = DirectRouter::with_cache(true, DnsCache::new());
        for ip in ["::ffff:127.0.0.1", "::"] {
            let ip: std::net::Ipv6Addr = ip.parse().unwrap();
            let addr = Address::IPv6(ip.octets(), 80);
            assert!(
                matches!(router.route(&addr).await, OutboundType::Reject),
                "{ip}"
            );
            assert!(
                matches!(router.route_udp(&addr).await, OutboundType::Reject),
                "{ip}"
            );
        }
    }

    /// Fail-closed SSRF guard: an unresolvable domain must be rejected under
    /// `block_private_ip` rather than fall through to Direct (which re-resolves
    /// at dial time through an unchecked resolver).
    #[tokio::test]
    async fn test_direct_router_rejects_unresolvable_domain_under_block() {
        let cache = mock_cache_with(
            "flaky.example",
            Err(dns_cache_rs::DnsError::NotFound("flaky.example".into())),
        );
        let router = DirectRouter::with_cache(true, cache);
        let addr = Address::Domain("flaky.example".to_string(), 80);
        assert!(matches!(router.route(&addr).await, OutboundType::Reject));
    }
}
