use crate::error::ClientError;
use crate::pacing::{PacingBudgetSnapshot, PacingPollBudget};
use slipstream_core::{normalize_dual_stack_addr, resolve_host_port};
use slipstream_ffi::{socket_addr_to_storage, ResolverMode, ResolverSpec};
use std::collections::HashMap;
use std::net::SocketAddr;
use tracing::warn;

use super::debug::DebugMetrics;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PeerAddrMode {
    Native,
    DualStack,
}

impl PeerAddrMode {
    pub(crate) fn from_local_addr(addr: SocketAddr) -> Self {
        if matches!(addr, SocketAddr::V6(_)) {
            Self::DualStack
        } else {
            Self::Native
        }
    }

    pub(crate) fn canonicalize(self, addr: SocketAddr) -> SocketAddr {
        match self {
            Self::Native => addr,
            Self::DualStack => normalize_dual_stack_addr(addr),
        }
    }
}

/// Lifecycle state driven by `resolver_policy::apply_policy`. `added`/`path_id`
/// (picoquic's view) and `health` (ours) are deliberately separate: a resolver
/// can be `added == true` (picoquic has a live path) while `health ==
/// Standby` (we've told picoquic via `picoquic_set_path_status` not to prefer
/// it). `Disabled` additionally stops `add_paths` from probing it at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ResolverHealth {
    Active,
    Standby,
    Disabled,
}

/// Rolling health/score inputs sampled once per tick from
/// `picoquic_path_quality_t` (see `fetch_path_quality`). EWMA smoothing avoids
/// flapping a resolver active/standby on a single bad sample.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ResolverScore {
    pub(crate) health: ResolverHealth,
    pub(crate) ewma_rtt_us: f64,
    pub(crate) ewma_loss_ratio: f64,
    pub(crate) last_sent: u64,
    pub(crate) last_lost: u64,
    pub(crate) consecutive_bad_ticks: u32,
    pub(crate) consecutive_good_ticks: u32,
}

impl Default for ResolverScore {
    fn default() -> Self {
        Self {
            health: ResolverHealth::Active,
            ewma_rtt_us: 0.0,
            ewma_loss_ratio: 0.0,
            last_sent: 0,
            last_lost: 0,
            consecutive_bad_ticks: 0,
            consecutive_good_ticks: 0,
        }
    }
}

impl ResolverScore {
    /// Composite score: lower is worse. Weighs loss far more heavily than
    /// RTT since on a DNS-tunnel path, loss (query dropped/rate-limited) costs
    /// a full retransmit, while RTT differences of a few tens of ms rarely
    /// matter at the query rates these tunnels sustain.
    pub(crate) fn composite_score(&self) -> f64 {
        let rtt_ms = (self.ewma_rtt_us / 1000.0).max(1.0);
        let loss_penalty = 1.0 + self.ewma_loss_ratio * 50.0;
        1000.0 / (rtt_ms * loss_penalty)
    }
}

pub(crate) struct ResolverState {
    pub(crate) addr: SocketAddr,
    pub(crate) storage: slipstream_ffi::SockaddrStorage,
    pub(crate) local_addr_storage: Option<slipstream_ffi::SockaddrStorage>,
    pub(crate) mode: ResolverMode,
    pub(crate) added: bool,
    pub(crate) path_id: libc::c_int,
    pub(crate) unique_path_id: Option<u64>,
    pub(crate) probe_attempts: u32,
    pub(crate) next_probe_at: u64,
    pub(crate) pending_polls: usize,
    pub(crate) inflight_poll_ids: HashMap<u16, u64>,
    pub(crate) pacing_budget: Option<PacingPollBudget>,
    pub(crate) last_pacing_snapshot: Option<PacingBudgetSnapshot>,
    pub(crate) debug: DebugMetrics,
    /// Per-resolver MTU used for this resolver's pacing math (feature #4).
    /// Defaults to the global `--mtu` value but can be overridden per
    /// resolver (see `ResolverSpec::mtu_override` / `--resolver host:port@mtu`).
    pub(crate) mtu: u32,
    /// Scoring/health state driven by `resolver_policy` (features #1 and #2).
    pub(crate) score: ResolverScore,
    /// True for setup-sensitive packets only; set by `resolver_policy` when a
    /// resolver's loss crosses the duplication threshold (feature #3).
    pub(crate) duplicate_setup_packets: bool,
    /// Address of the resolver to duplicate this resolver's setup packets to,
    /// chosen by `resolver_policy::apply_policy` as the best-scoring *other*
    /// `Active` resolver. `None` if no other healthy resolver exists yet (a
    /// single-resolver setup, or everything else is Standby/Disabled) — in
    /// that case duplication is a no-op, matching single-resolver behavior.
    pub(crate) duplicate_target: Option<SocketAddr>,
}

impl ResolverState {
    pub(crate) fn label(&self) -> String {
        format!(
            "path_id={} unique_id={:?} resolver={} mode={:?}",
            self.path_id, self.unique_path_id, self.addr, self.mode
        )
    }
}

pub(crate) fn resolve_resolvers(
    resolvers: &[ResolverSpec],
    mtu: u32,
    debug_poll: bool,
    peer_addr_mode: PeerAddrMode,
) -> Result<Vec<ResolverState>, ClientError> {
    let mut resolved = Vec::with_capacity(resolvers.len());
    let mut seen = HashMap::new();
    for (idx, resolver) in resolvers.iter().enumerate() {
        let addr = resolve_host_port(&resolver.resolver)
            .map_err(|err| ClientError::new(err.to_string()))?;
        let addr = peer_addr_mode.canonicalize(addr);
        if let Some(existing_mode) = seen.get(&addr) {
            return Err(ClientError::new(format!(
                "Duplicate resolver address {} (modes: {:?} and {:?})",
                addr, existing_mode, resolver.mode
            )));
        }
        seen.insert(addr, resolver.mode);
        let is_primary = idx == 0;
        // Per-resolver MTU (feature #4): use the CLI override for this
        // resolver if given, otherwise the global --mtu. The primary
        // resolver's override is intentionally ignored if it would make the
        // very first path's pacing math diverge before any path quality
        // exists to justify it — keep index 0 on the global default.
        let resolver_mtu = if is_primary {
            mtu
        } else {
            resolver.mtu_override.unwrap_or(mtu)
        };
        resolved.push(ResolverState {
            addr,
            storage: socket_addr_to_storage(addr),
            local_addr_storage: None,
            mode: resolver.mode,
            added: is_primary,
            path_id: if is_primary { 0 } else { -1 },
            unique_path_id: if is_primary { Some(0) } else { None },
            probe_attempts: 0,
            next_probe_at: 0,
            pending_polls: 0,
            inflight_poll_ids: HashMap::new(),
            pacing_budget: match resolver.mode {
                ResolverMode::Authoritative => Some(PacingPollBudget::new(resolver_mtu)),
                ResolverMode::Recursive => None,
            },
            last_pacing_snapshot: None,
            debug: DebugMetrics::new(debug_poll),
            mtu: resolver_mtu,
            score: Default::default(),
            duplicate_setup_packets: false,
            duplicate_target: None,
        });
    }
    Ok(resolved)
}

pub(crate) fn reset_resolver_path(resolver: &mut ResolverState) {
    warn!(
        "Path for resolver {} became unavailable; resetting state",
        resolver.addr
    );
    resolver.added = false;
    resolver.path_id = -1;
    resolver.unique_path_id = None;
    resolver.local_addr_storage = None;
    resolver.pending_polls = 0;
    resolver.inflight_poll_ids.clear();
    resolver.last_pacing_snapshot = None;
    resolver.probe_attempts = 0;
    resolver.next_probe_at = 0;
}

pub(crate) fn sockaddr_storage_to_socket_addr(
    storage: &slipstream_ffi::SockaddrStorage,
) -> Result<SocketAddr, ClientError> {
    slipstream_ffi::sockaddr_storage_to_socket_addr(storage).map_err(ClientError::new)
}

#[cfg(test)]
mod tests {
    use super::{resolve_resolvers, PeerAddrMode};
    use slipstream_core::{AddressFamily, HostPort};
    use slipstream_ffi::{ResolverMode, ResolverSpec};
    use std::net::SocketAddr;

    #[test]
    fn rejects_duplicate_resolver_addr() {
        let resolvers = vec![
            ResolverSpec {
                resolver: HostPort {
                    host: "127.0.0.1".to_string(),
                    port: 8853,
                    family: AddressFamily::V4,
                },
                mode: ResolverMode::Recursive,
                mtu_override: None,
            },
            ResolverSpec {
                resolver: HostPort {
                    host: "127.0.0.1".to_string(),
                    port: 8853,
                    family: AddressFamily::V4,
                },
                mode: ResolverMode::Authoritative,
                mtu_override: None,
            },
        ];

        match resolve_resolvers(&resolvers, 900, false, PeerAddrMode::DualStack) {
            Ok(_) => panic!("expected duplicate resolver error"),
            Err(err) => assert!(err.to_string().contains("Duplicate resolver address")),
        }
    }

    #[test]
    fn keeps_ipv4_resolver_family_without_dual_stack_mapping() {
        let resolvers = vec![ResolverSpec {
            resolver: HostPort {
                host: "127.0.0.1".to_string(),
                port: 8853,
                family: AddressFamily::V4,
            },
            mode: ResolverMode::Recursive,
            mtu_override: None,
        }];

        let resolved = resolve_resolvers(&resolvers, 900, false, PeerAddrMode::Native)
            .expect("resolve resolver");
        assert!(matches!(resolved[0].addr, SocketAddr::V4(_)));
    }
}
