//! Business logic implementations
//!
//! Thin wrappers bridging panel-core types to core::hooks traits.
//! The key difference from Trojan: Naive uses UUID strings as auth keys
//! (no SHA-224 hashing), so UserManager<String> with identity derive_key.

use std::sync::Arc;

use crate::core::hooks::{Authenticator, Grant, StatsCollector};
use crate::core::{ConnectionManager, UserId};
use crate::logger::log;

pub use panel_connect_rpc::{
    ConnectRpcApiManager as ApiManager, ConnectRpcPanelConfig as PanelConfig, IpVersion,
};
pub use panel_core::{
    BackgroundTasks, NodeConfigEnum, NodeType, PanelApi, StatsCollector as PanelStatsCollector,
    TaskConfig, UserDiff, UserManager,
};

/// Naive-specific UserManager using UUID strings as keys directly.
pub type NaiveUserManager = UserManager<String>;

/// Naive authenticator wrapping panel-core's UserManager.
///
/// Authenticates by matching the HTTP Basic Auth password (UUID) against the
/// user map. No hashing — the credential is the raw UUID string. Grants come
/// from the live user list, and a grant stops being current once panel-core
/// revoked its credential (see [`Grant`]).
pub struct NaiveAuthenticator(pub Arc<NaiveUserManager>);

impl Authenticator for NaiveAuthenticator {
    fn authenticate(&self, credential: &str) -> Option<UserId> {
        self.0.authenticate(&credential.to_string())
    }

    fn authenticate_grant(&self, credential: &str) -> Option<Grant> {
        let grant = self.0.authenticate_grant(&credential.to_string())?;
        Some(Grant {
            user_id: grant.user_id,
            generation: grant.generation,
        })
    }

    fn is_current(&self, grant: Grant) -> bool {
        self.0.is_current(panel_core::Grant {
            user_id: grant.user_id,
            generation: grant.generation,
        })
    }
}

/// The `on_user_diff` callback: ends the tunnels a user update revoked.
///
/// panel-core calls it once the update is installed, when the update revoked
/// a credential ([`UserDiff::revoked_ids`]: users removed, whose UUID
/// changed, or that the panel removed and added back, even with the same
/// UUID). For each such user it cancels the registered tunnels whose grant
/// `authenticator` no longer accepts, idle ones included. The user's tunnels
/// that authenticated after the update hold the new generation and stay,
/// however late this runs, and other users' tunnels are not looked at. A
/// tunnel that authenticated before the update but registers after this ran
/// fails its own check of its grant instead (`process_tunnel`).
///
/// It only cancels tokens, since it runs on panel-core's 2-thread runtime;
/// each tunnel unregisters itself as it ends.
pub fn revocation_kicker(
    connections: ConnectionManager,
    authenticator: Arc<dyn Authenticator>,
) -> Arc<dyn Fn(UserDiff) + Send + Sync> {
    Arc::new(move |diff: UserDiff| {
        let kicked: usize = diff
            .revoked_ids
            .iter()
            .map(|&user_id| {
                connections.kick_stale(user_id, |grant| authenticator.is_current(grant))
            })
            .sum();
        if kicked > 0 {
            log::info!(
                kicked = kicked,
                revoked = diff.revoked_ids.len(),
                "Kicked connections of revoked users"
            );
        }
    })
}

/// Naive stats collector wrapping panel-core's StatsCollector.
pub struct NaiveStatsCollector(pub Arc<PanelStatsCollector>);

impl StatsCollector for NaiveStatsCollector {
    fn record_request(&self, user_id: UserId) {
        self.0.record_request(user_id);
    }

    fn record_upload(&self, user_id: UserId, bytes: u64) {
        self.0.record_upload(user_id, bytes);
    }

    fn record_download(&self, user_id: UserId, bytes: u64) {
        self.0.record_download(user_id, bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_naive_authenticator_empty() {
        let user_manager = Arc::new(NaiveUserManager::new(|uuid: &str| uuid.to_string()));
        let auth = NaiveAuthenticator(user_manager);
        assert_eq!(auth.authenticate("some-uuid-that-doesnt-exist"), None);
    }

    #[test]
    fn test_naive_authenticator_with_users() -> anyhow::Result<()> {
        let user_manager = Arc::new(NaiveUserManager::new(|uuid: &str| uuid.to_string()));
        let users = vec![panel_core::User {
            id: 42,
            uuid: "test-uuid-123".to_string(),
        }];
        user_manager.init(&users)?;

        let auth = NaiveAuthenticator(Arc::clone(&user_manager));
        assert_eq!(auth.authenticate("test-uuid-123"), Some(42));
        assert_eq!(auth.authenticate("wrong-uuid"), None);
        let grant = auth.authenticate_grant("test-uuid-123").expect("a grant");
        assert_eq!(grant.user_id, 42);
        assert!(auth.is_current(grant));
        assert_eq!(auth.authenticate_grant("wrong-uuid"), None);
        Ok(())
    }

    fn user(id: i64, uuid: &str) -> panel_core::User {
        panel_core::User {
            id,
            uuid: uuid.to_string(),
        }
    }

    fn naive_auth() -> (Arc<NaiveUserManager>, NaiveAuthenticator) {
        let user_manager = Arc::new(NaiveUserManager::new(|uuid: &str| uuid.to_string()));
        let auth = NaiveAuthenticator(Arc::clone(&user_manager));
        (user_manager, auth)
    }

    /// A grant stops being current when its user is removed, its UUID
    /// changes, or the panel removes it and adds it back with the same UUID;
    /// the grant handed out afterwards is current. Another user's grant is
    /// untouched throughout.
    #[test]
    fn grants_follow_revocations() -> anyhow::Result<()> {
        let (users, auth) = naive_auth();
        users.init(&[user(1, "uuid-a"), user(2, "uuid-b")])?;
        let other = auth.authenticate_grant("uuid-b").expect("user 2");
        let first = auth.authenticate_grant("uuid-a").expect("user 1");
        // Authenticating again changes nothing.
        assert_eq!(auth.authenticate_grant("uuid-a"), Some(first));

        // The UUID changes: the old one no longer authenticates.
        let diff = users.update(&[user(1, "uuid-a2"), user(2, "uuid-b")])?;
        assert_eq!(diff.revoked_ids, [1]);
        assert!(!auth.is_current(first));
        assert_eq!(auth.authenticate_grant("uuid-a"), None);
        let changed = auth.authenticate_grant("uuid-a2").expect("user 1");
        assert_eq!(changed.user_id, 1);
        assert!(auth.is_current(changed));

        // Removed and added back with the same UUID, in one update.
        let diff = users.update_with_removals(&[user(1, "uuid-a2"), user(2, "uuid-b")], &[1])?;
        assert_eq!(diff.revoked_ids, [1]);
        assert!(!auth.is_current(changed));
        let readded = auth.authenticate_grant("uuid-a2").expect("user 1");
        assert_ne!(readded, changed);
        assert!(auth.is_current(readded));

        // Removed, then (another update) back with the same UUID.
        let diff = users.update(&[user(2, "uuid-b")])?;
        assert_eq!(diff.revoked_ids, [1]);
        assert!(!auth.is_current(readded));
        assert_eq!(auth.authenticate_grant("uuid-a2"), None);
        users.update(&[user(1, "uuid-a2"), user(2, "uuid-b")])?;
        assert!(!auth.is_current(readded));
        assert!(auth.is_current(auth.authenticate_grant("uuid-a2").expect("user 1")));

        assert!(auth.is_current(other));
        assert_eq!(auth.authenticate_grant("uuid-b"), Some(other));
        Ok(())
    }

    /// A list panel-core refuses is an error and changes nothing: the
    /// startup `init` fails rather than starting with it.
    #[test]
    fn an_invalid_user_list_is_refused() -> anyhow::Result<()> {
        let (users, auth) = naive_auth();
        assert!(users.init(&[user(1, "uuid-a"), user(1, "uuid-b")]).is_err());
        assert_eq!(auth.authenticate_grant("uuid-a"), None);
        users.init(&[user(1, "uuid-a")])?;
        let grant = auth.authenticate_grant("uuid-a").expect("user 1");
        assert!(users.update(&[user(-1, "uuid-a")]).is_err());
        assert!(auth.is_current(grant));
        Ok(())
    }

    /// The callback ends, of each revoked user, only the tunnels whose
    /// grant is stale: a tunnel that authenticated after the update stays,
    /// also when the callback runs again late, and so does another user's.
    #[test]
    fn revocation_kicker_ends_only_stale_tunnels() -> anyhow::Result<()> {
        let (users, auth) = naive_auth();
        let auth = Arc::new(auth);
        users.init(&[user(1, "uuid-a"), user(2, "uuid-b")])?;
        let connections = ConnectionManager::new();
        let kick = revocation_kicker(connections.clone(), auth.clone());
        let peer: std::net::SocketAddr = "127.0.0.1:1234".parse().unwrap();
        let grant_a = auth.authenticate_grant("uuid-a").expect("user 1");
        let grant_b = auth.authenticate_grant("uuid-b").expect("user 2");
        let (_, old) = connections.register(grant_a, peer);
        let (_, other) = connections.register(grant_b, peer);

        // Removed and added back with the same UUID; a tunnel authenticates
        // with the new grant before the kick runs.
        let diff = users.update_with_removals(&[user(1, "uuid-a"), user(2, "uuid-b")], &[1])?;
        let renewed_grant = auth.authenticate_grant("uuid-a").expect("user 1");
        let (_, renewed) = connections.register(renewed_grant, peer);
        kick(diff.clone());
        assert!(old.is_cancelled());
        assert!(!renewed.is_cancelled());
        assert!(!other.is_cancelled());

        // The same diff again, late: nothing more ends.
        kick(diff);
        assert!(!renewed.is_cancelled());
        assert!(!other.is_cancelled());
        Ok(())
    }

    #[test]
    fn test_naive_stats_collector() {
        let panel_stats = Arc::new(PanelStatsCollector::new());
        let stats = NaiveStatsCollector(Arc::clone(&panel_stats));

        stats.record_request(1);
        stats.record_upload(1, 100);
        stats.record_download(1, 200);

        let snapshot = panel_stats.get_stats(1).unwrap();
        assert_eq!(snapshot.request_count, 1);
        assert_eq!(snapshot.upload_bytes, 100);
        assert_eq!(snapshot.download_bytes, 200);
    }
}
