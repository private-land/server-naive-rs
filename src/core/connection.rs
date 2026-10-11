//! Connection management module

use dashmap::DashMap;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio_util::sync::CancellationToken;

use super::hooks::{Grant, UserId};

pub type ConnectionId = u64;

#[derive(Debug, Clone)]
struct ConnectionInfo {
    /// The user and the generation of the credential the tunnel
    /// authenticated with.
    grant: Grant,
    #[allow(dead_code)]
    peer_addr: SocketAddr,
    #[allow(dead_code)]
    connected_at: Instant,
}

#[derive(Debug)]
struct ActiveConnection {
    info: ConnectionInfo,
    cancel_token: CancellationToken,
}

/// Process-wide, so connection IDs in logs stay unique even when several
/// managers (servers) share one log sink.
static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone)]
pub struct ConnectionManager {
    connections: Arc<DashMap<ConnectionId, ActiveConnection>>,
    user_connections: Arc<DashMap<UserId, HashSet<ConnectionId>>>,
}

impl Default for ConnectionManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ConnectionManager {
    pub fn new() -> Self {
        Self {
            connections: Arc::new(DashMap::new()),
            user_connections: Arc::new(DashMap::new()),
        }
    }

    /// Registers a tunnel that authenticated with `grant`; it stays
    /// registered until [`unregister`](Self::unregister).
    ///
    /// The tunnel goes into two maps, one after the other, so a kick that
    /// runs meanwhile can miss it: the caller checks its grant again once
    /// this returns (a kick follows the revocation it acts on, so either
    /// that check sees the revocation, or the kick sees the tunnel).
    pub fn register(
        &self,
        grant: Grant,
        peer_addr: SocketAddr,
    ) -> (ConnectionId, CancellationToken) {
        let conn_id = NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed);
        let cancel_token = CancellationToken::new();

        let info = ConnectionInfo {
            grant,
            peer_addr,
            connected_at: Instant::now(),
        };
        let conn = ActiveConnection {
            info,
            cancel_token: cancel_token.clone(),
        };

        self.connections.insert(conn_id, conn);
        self.user_connections
            .entry(grant.user_id)
            .or_default()
            .insert(conn_id);

        (conn_id, cancel_token)
    }

    /// Forgets a tunnel; a user with no tunnel left is forgotten too.
    /// Unregistering twice, or an unknown ID, does nothing.
    pub fn unregister(&self, conn_id: ConnectionId) {
        if let Some((_, conn)) = self.connections.remove(&conn_id) {
            let user_id = conn.info.grant.user_id;
            self.user_connections
                .remove_if_mut(&user_id, |_, conn_ids| {
                    conn_ids.remove(&conn_id);
                    conn_ids.is_empty()
                });
        }
    }

    /// Cancels the tunnels of `user_id` whose grant `is_current` no longer
    /// accepts, and returns how many this call cancelled.
    ///
    /// Tunnels whose grant is still current (they authenticated after the
    /// revocation, with the new generation) stay, however late this runs; a
    /// tunnel already cancelled is not counted again, also by concurrent
    /// calls. Cancelling only signals the tunnel: it unregisters itself as it
    /// ends.
    pub fn kick_stale(&self, user_id: UserId, is_current: impl Fn(Grant) -> bool) -> usize {
        let mut kicked = 0;
        if let Some(conn_ids) = self.user_connections.get(&user_id) {
            for &conn_id in conn_ids.iter() {
                // Held mutably, so that two calls cannot both find the token
                // live and both count it.
                if let Some(conn) = self.connections.get_mut(&conn_id) {
                    if !conn.cancel_token.is_cancelled() && !is_current(conn.info.grant) {
                        conn.cancel_token.cancel();
                        kicked += 1;
                    }
                }
            }
        }
        kicked
    }

    pub fn cancel_all(&self) -> usize {
        let mut cancelled = 0;
        for entry in self.connections.iter() {
            entry.value().cancel_token.cancel();
            cancelled += 1;
        }
        cancelled
    }

    pub fn connection_count(&self) -> usize {
        self.connections.len()
    }

    #[allow(dead_code)]
    pub fn user_count(&self) -> usize {
        self.user_connections.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant(user_id: UserId, generation: u64) -> Grant {
        Grant {
            user_id,
            generation,
        }
    }

    fn peer(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    #[test]
    fn test_register_and_unregister() {
        let manager = ConnectionManager::new();
        let (conn_id, _token) = manager.register(grant(1, 1), peer(1234));
        assert_eq!(manager.connection_count(), 1);
        manager.unregister(conn_id);
        assert_eq!(manager.connection_count(), 0);
        assert_eq!(manager.user_count(), 0);
    }

    /// Connection logs use these IDs to correlate events, so they must not
    /// repeat across managers (several servers, or a rebuilt one) in a process.
    #[test]
    fn test_ids_are_unique_across_managers() {
        let first = ConnectionManager::new();
        let second = ConnectionManager::new();
        let (a, _) = first.register(grant(1, 1), peer(1234));
        let (b, _) = second.register(grant(1, 1), peer(1234));
        let (c, _) = ConnectionManager::new().register(grant(1, 1), peer(1234));
        assert!(a != b && b != c && a != c, "{a} {b} {c}");
    }

    /// A kick ends the tunnels of the user whose grant is stale, and only
    /// those: not the user's tunnels of the current generation, not another
    /// user's.
    #[test]
    fn kick_stale_cancels_only_stale_grants() {
        let manager = ConnectionManager::new();
        let (_, old1) = manager.register(grant(1, 1), peer(1234));
        let (_, old2) = manager.register(grant(1, 1), peer(1235));
        let (_, renewed) = manager.register(grant(1, 3), peer(1236));
        let (_, other) = manager.register(grant(2, 2), peer(1237));
        // User 1's current generation is 3, user 2's is 2.
        let is_current = |g: Grant| g.generation == if g.user_id == 1 { 3 } else { 2 };

        assert_eq!(manager.kick_stale(1, is_current), 2);
        assert!(old1.is_cancelled());
        assert!(old2.is_cancelled());
        assert!(!renewed.is_cancelled());
        assert!(!other.is_cancelled());
        // Another user's kick (nothing of theirs is stale) and an unknown
        // user's change nothing.
        assert_eq!(manager.kick_stale(2, is_current), 0);
        assert_eq!(manager.kick_stale(9, |_| false), 0);
        assert!(!renewed.is_cancelled());
        assert!(!other.is_cancelled());
        assert_eq!(manager.connection_count(), 4);
    }

    /// A kick that runs late, after the user was renewed and a tunnel
    /// authenticated with the new generation, ends only the tunnel of the
    /// revoked generation; so does a kick of an even older revocation that
    /// runs after a second one.
    #[test]
    fn a_late_kick_spares_a_renewed_tunnel() {
        let manager = ConnectionManager::new();
        let current = AtomicU64::new(1);
        let is_current = |g: Grant| g.generation == current.load(Ordering::SeqCst);
        let (_, before) = manager.register(grant(1, 1), peer(1234));
        // Revoked (generation 2), then a tunnel authenticates again before
        // the revocation's kick runs.
        current.store(2, Ordering::SeqCst);
        let (_, renewed) = manager.register(grant(1, 2), peer(1235));
        assert_eq!(manager.kick_stale(1, is_current), 1);
        assert!(before.is_cancelled());
        assert!(!renewed.is_cancelled());

        // Revoked again (generation 3); a tunnel of generation 3 opens, and
        // the kicks of both revocations run, the older one last.
        current.store(3, Ordering::SeqCst);
        let (_, newest) = manager.register(grant(1, 3), peer(1236));
        assert_eq!(manager.kick_stale(1, is_current), 1);
        assert_eq!(manager.kick_stale(1, is_current), 0);
        assert!(renewed.is_cancelled());
        assert!(!newest.is_cancelled());
    }

    /// Kicking, cancelling and unregistering again, or an unknown tunnel,
    /// is harmless; once its tunnels are gone, nothing of a user is left.
    #[test]
    fn repeated_kicks_and_unregisters_are_harmless() {
        let manager = ConnectionManager::new();
        let (a, token_a) = manager.register(grant(1, 1), peer(1234));
        let (b, token_b) = manager.register(grant(1, 1), peer(1235));
        assert_eq!(manager.kick_stale(1, |_| false), 2);
        // Already cancelled: not counted again, still cancelled.
        assert_eq!(manager.kick_stale(1, |_| false), 0);
        assert_eq!(manager.cancel_all(), 2);
        assert!(token_a.is_cancelled() && token_b.is_cancelled());

        manager.unregister(a);
        manager.unregister(a);
        assert_eq!(manager.connection_count(), 1);
        assert_eq!(manager.user_count(), 1);
        manager.unregister(b);
        manager.unregister(b);
        manager.unregister(u64::MAX);
        assert_eq!(manager.kick_stale(1, |_| false), 0);
        assert_eq!(manager.connection_count(), 0);
        assert_eq!(manager.user_count(), 0);
    }

    /// Tunnels that end, kicked or not, while kicks run from another thread
    /// leave nothing behind.
    /// Kicks of the same user running at once count each tunnel once: the
    /// token is checked and cancelled while the tunnel's entry is held.
    /// `is_current` sleeps between the check and the cancel, which without
    /// that would let every kick find the same tokens live.
    #[test]
    fn concurrent_kicks_count_each_tunnel_once() {
        const TUNNELS: usize = 32;
        const KICKERS: usize = 4;
        let manager = ConnectionManager::new();
        let tokens: Vec<_> = (0..TUNNELS)
            .map(|_| manager.register(grant(1, 1), peer(1234)).1)
            .collect();
        let start = std::sync::Barrier::new(KICKERS);
        let kicked: usize = std::thread::scope(|scope| {
            let kickers: Vec<_> = (0..KICKERS)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        manager.kick_stale(1, |_| {
                            std::thread::sleep(std::time::Duration::from_millis(1));
                            false
                        })
                    })
                })
                .collect();
            kickers.into_iter().map(|k| k.join().unwrap()).sum()
        });
        assert_eq!(kicked, TUNNELS);
        assert!(tokens.iter().all(CancellationToken::is_cancelled));
    }

    #[test]
    fn registry_empties_when_tunnels_end_under_concurrent_kicks() {
        let manager = ConnectionManager::new();
        let kicking = std::sync::atomic::AtomicBool::new(true);
        std::thread::scope(|scope| {
            let kicker = scope.spawn(|| {
                while kicking.load(Ordering::SeqCst) {
                    for user in 0..4 {
                        manager.kick_stale(user, |g| g.generation == 0);
                    }
                }
            });
            let tunnels: Vec<_> = (0..4i64)
                .map(|user| {
                    let manager = &manager;
                    scope.spawn(move || {
                        for i in 0..2000u16 {
                            let (id, _token) =
                                manager.register(grant(user, u64::from(i % 3)), peer(i));
                            manager.unregister(id);
                        }
                    })
                })
                .collect();
            for tunnel in tunnels {
                tunnel.join().unwrap();
            }
            kicking.store(false, Ordering::SeqCst);
            kicker.join().unwrap();
        });
        assert_eq!(manager.connection_count(), 0);
        assert_eq!(manager.user_count(), 0);
    }

    /// The registration protocol `process_tunnel` follows (read the grant,
    /// register, check the grant again), racing a revocation (publish the
    /// new generation, then kick): every tunnel of the revoked generation
    /// either fails its check or is kicked, and no tunnel of the new one is.
    #[test]
    fn a_revocation_racing_registration_leaves_no_stale_tunnel() {
        for _ in 0..200 {
            let manager = ConnectionManager::new();
            let current = AtomicU64::new(1);
            let barrier = std::sync::Barrier::new(2);
            let tunnels = std::thread::scope(|scope| {
                let tunnels = scope.spawn(|| {
                    barrier.wait();
                    (0..20u16)
                        .map(|i| {
                            let grant = grant(1, current.load(Ordering::SeqCst));
                            let (_, token) = manager.register(grant, peer(i));
                            let kept = current.load(Ordering::SeqCst) == grant.generation;
                            (grant, token, kept)
                        })
                        .collect::<Vec<_>>()
                });
                barrier.wait();
                current.store(2, Ordering::SeqCst);
                manager.kick_stale(1, |g| g.generation == current.load(Ordering::SeqCst));
                tunnels.join().unwrap()
            });
            for (grant, token, kept) in tunnels {
                if grant.generation == 1 {
                    assert!(!kept || token.is_cancelled(), "a stale tunnel survived");
                } else {
                    assert!(kept && !token.is_cancelled(), "a current tunnel was ended");
                }
            }
        }
    }

    #[test]
    fn test_cancel_all() {
        let manager = ConnectionManager::new();
        let (_, token1) = manager.register(grant(1, 1), peer(1234));
        let (_, token2) = manager.register(grant(2, 1), peer(1235));

        let cancelled = manager.cancel_all();
        assert_eq!(cancelled, 2);
        assert!(token1.is_cancelled());
        assert!(token2.is_cancelled());
    }

    #[tokio::test(start_paused = true)]
    async fn test_shutdown_drain() {
        use std::time::Duration;

        let manager = ConnectionManager::new();

        for i in 0..10i64 {
            let m = manager.clone();
            let (conn_id, cancel_token) = manager.register(grant(i, 1), peer((1000 + i) as u16));
            tokio::spawn(async move {
                cancel_token.cancelled().await;
                tokio::time::sleep(Duration::from_millis(10)).await;
                m.unregister(conn_id);
            });
        }

        manager.cancel_all();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if manager.connection_count() == 0 {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(manager.connection_count(), 0);
    }
}
