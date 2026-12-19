//! Resolver scoring, health, and selective-duplication policy.
//!
//! This module is the "which resolvers get used, and how" layer sitting on
//! top of picoquic's existing multipath machinery. It does not touch
//! congestion control, loss recovery, or framing — picoquic still owns all
//! of that per path. What it owns:
//!
//! - Feature #1 (scoring/balancing): a composite score per resolver computed
//!   from the same `picoquic_path_quality_t` the pacing loop already fetches
//!   each tick, used to rank resolvers and to decide active/standby.
//! - Feature #2 (health + auto-disable/re-enable): consecutive bad ticks past
//!   a threshold demote a resolver to `Standby` via `picoquic_set_path_status`
//!   (picoquic will route around it unless no other path is available) rather
//!   than hard-disabling it, so it keeps getting scored and can recover. A
//!   resolver that also keeps failing `add_paths` probing (network-level,
//!   never got a path at all) is marked `Disabled` instead, which stops
//!   `add_paths` from retrying it; this is a distinct, more severe failure
//!   mode from "path exists but is unhealthy".
//! - Feature #3 (selective duplication): flips `duplicate_setup_packets` on
//!   a resolver when its loss crosses a threshold, consumed by
//!   `send_poll_queries` to double-send setup/handshake-sensitive packets to
//!   a second, healthy resolver.
//!
//! Feature #4 (per-resolver MTU) has no runtime policy component — it's a
//! static per-resolver config value threaded in at `resolve_resolvers` time
//! (see dns/resolver.rs) since picoquic does not expose per-path MTU through
//! a public API to probe against at runtime.

use slipstream_ffi::picoquic::{
    picoquic_cnx_t, picoquic_path_quality_t, picoquic_path_status_enum, picoquic_set_path_status,
};
use std::net::SocketAddr;
use tracing::{info, warn};

use super::resolver::{ResolverHealth, ResolverState};

/// EWMA smoothing factor for RTT/loss. Lower = smoother/slower to react.
const SCORE_EWMA_ALPHA: f64 = 0.2;
/// Consecutive bad ticks before a resolver is demoted Active -> Standby.
const DEMOTE_AFTER_BAD_TICKS: u32 = 3;
/// Consecutive good ticks before a Standby resolver is promoted back.
const PROMOTE_AFTER_GOOD_TICKS: u32 = 5;
/// A tick counts as "bad" at or above this instantaneous loss ratio.
const BAD_TICK_LOSS_THRESHOLD: f64 = 0.10;
/// Smoothed loss ratio at/above which a resolver's setup packets get
/// duplicated to a second resolver.
const DUPLICATE_LOSS_THRESHOLD: f64 = 0.05;
/// Hard failure count (add_paths probe failures, not in-session loss) after
/// which a resolver is fully disabled rather than merely stood by.
const DISABLE_AFTER_PROBE_FAILURES: u32 = 8;

/// Call once per resolver per tick, right after `fetch_path_quality`, before
/// `apply_policy`. Updates the resolver's rolling score from the latest
/// `picoquic_path_quality_t` sample. Pure bookkeeping — never touches
/// picoquic state; `apply_policy` is what acts on it.
pub(crate) fn record_sample(resolver: &mut ResolverState, quality: &picoquic_path_quality_t) {
    if resolver.unique_path_id.is_none() {
        // fetch_path_quality falls back to picoquic_get_default_path_quality
        // (the primary path's numbers) when this resolver has no path of its
        // own yet. Recording that here would attribute the primary
        // resolver's RTT/loss to a resolver that isn't even connected,
        // corrupting its score before it ever gets a real sample. Nothing to
        // score yet — apply_policy already skips resolvers in this state too.
        return;
    }
    if resolver.score.last_sent == 0 && resolver.score.last_lost == 0 {
        // First sample: seed EWMA directly instead of blending from zero,
        // otherwise a perfectly healthy resolver looks artificially lossy
        // for the first few ticks.
        resolver.score.ewma_rtt_us = quality.rtt.max(1) as f64;
        resolver.score.last_sent = quality.sent;
        resolver.score.last_lost = quality.lost;
        return;
    }

    let rtt_us = quality.rtt.max(1) as f64;
    resolver.score.ewma_rtt_us =
        SCORE_EWMA_ALPHA * rtt_us + (1.0 - SCORE_EWMA_ALPHA) * resolver.score.ewma_rtt_us;

    // picoquic's `sent`/`lost` counters are cumulative for the path's
    // lifetime, so delta them to get this tick's instantaneous loss ratio.
    let sent_delta = quality.sent.saturating_sub(resolver.score.last_sent);
    let lost_delta = quality.lost.saturating_sub(resolver.score.last_lost);
    resolver.score.last_sent = quality.sent;
    resolver.score.last_lost = quality.lost;

    if sent_delta > 0 {
        let instant_loss = lost_delta as f64 / sent_delta as f64;
        resolver.score.ewma_loss_ratio = SCORE_EWMA_ALPHA * instant_loss
            + (1.0 - SCORE_EWMA_ALPHA) * resolver.score.ewma_loss_ratio;

        if instant_loss >= BAD_TICK_LOSS_THRESHOLD {
            resolver.score.consecutive_bad_ticks =
                resolver.score.consecutive_bad_ticks.saturating_add(1);
            resolver.score.consecutive_good_ticks = 0;
        } else {
            resolver.score.consecutive_good_ticks =
                resolver.score.consecutive_good_ticks.saturating_add(1);
            resolver.score.consecutive_bad_ticks = 0;
        }
    }
    // sent_delta == 0 means no new queries went out on this path this tick
    // (idle path) — leave the streak counters alone rather than counting it
    // as either good or bad.
}

/// Call once per tick, after `record_sample` has run for every resolver with
/// an active path. Applies demotion/promotion/duplication decisions.
/// `primary_addr` is excluded from demotion/disable: the first configured
/// resolver is the fallback of last resort and is never taken out of
/// rotation by policy, only by picoquic itself (`drain_path_events`).
pub(crate) fn apply_policy(cnx: *mut picoquic_cnx_t, resolvers: &mut [ResolverState]) {
    let primary_addr = resolvers.first().map(|r| r.addr);

    // Snapshot of every currently-Active, live-pathed resolver's (addr,
    // score), used below to pick a duplication target for any resolver that
    // crosses the loss threshold. Collected up front since we can't hold
    // this immutable view alongside the `&mut` loop that follows.
    let active_candidates: Vec<(SocketAddr, f64)> = resolvers
        .iter()
        .filter(|r| r.unique_path_id.is_some() && r.score.health == ResolverHealth::Active)
        .map(|r| (r.addr, r.score.composite_score()))
        .collect();

    for resolver in resolvers.iter_mut() {
        if resolver.unique_path_id.is_none() {
            // No live path yet (never added, or path was torn down) —
            // nothing for path-status policy to do; add_paths/Disabled
            // handles the probing side separately.
            resolver.duplicate_target = None;
            continue;
        }
        let is_primary = Some(resolver.addr) == primary_addr;

        resolver.duplicate_setup_packets =
            resolver.score.ewma_loss_ratio >= DUPLICATE_LOSS_THRESHOLD;
        resolver.duplicate_target = if resolver.duplicate_setup_packets {
            active_candidates
                .iter()
                .filter(|(addr, _)| *addr != resolver.addr)
                .max_by(|(_, a), (_, b)| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal))
                .map(|(addr, _)| *addr)
        } else {
            None
        };

        if is_primary {
            continue;
        }

        match resolver.score.health {
            ResolverHealth::Active | ResolverHealth::Standby => {
                if resolver.score.consecutive_bad_ticks >= DEMOTE_AFTER_BAD_TICKS
                    && resolver.score.health != ResolverHealth::Standby
                {
                    demote(cnx, resolver);
                } else if resolver.score.consecutive_good_ticks >= PROMOTE_AFTER_GOOD_TICKS
                    && resolver.score.health == ResolverHealth::Standby
                {
                    promote(cnx, resolver);
                }
            }
            ResolverHealth::Disabled => {
                // Disabled resolvers are left alone here; only add_paths'
                // probe-failure counter (a network-reachability signal, not
                // an in-session quality signal) can move a resolver into or
                // out of Disabled. See `note_probe_failure` /
                // `note_probe_success` below, called from dns/path.rs.
            }
        }
    }
}

/// Called from `add_paths` (dns/path.rs) each time a path probe for this
/// resolver fails. Distinct from the in-session loss tracked by
/// `record_sample`: this is "we can't even reach it", which `Standby`
/// doesn't help with since there's no path at all to stand by.
pub(crate) fn note_probe_failure(resolver: &mut ResolverState) {
    if resolver.probe_attempts >= DISABLE_AFTER_PROBE_FAILURES
        && resolver.score.health != ResolverHealth::Disabled
    {
        resolver.score.health = ResolverHealth::Disabled;
        warn!(
            "Resolver {} disabled after {} failed path probes; will stop being probed. \
             Remove it from the resolver list or fix its reachability to re-include it \
             (resolvers are not currently re-enabled automatically after Disabled — \
             probe-level failure means we never got a route to it at all).",
            resolver.addr, resolver.probe_attempts
        );
    }
}

fn demote(cnx: *mut picoquic_cnx_t, resolver: &mut ResolverState) {
    let Some(unique_path_id) = resolver.unique_path_id else {
        return;
    };
    let ret = unsafe {
        picoquic_set_path_status(
            cnx,
            unique_path_id,
            picoquic_path_status_enum::picoquic_path_status_standby,
        )
    };
    if ret == 0 {
        resolver.score.health = ResolverHealth::Standby;
        resolver.score.consecutive_bad_ticks = 0;
        info!(
            "Demoted resolver {} to standby (loss={:.1}%, rtt={:.0}ms)",
            resolver.addr,
            resolver.score.ewma_loss_ratio * 100.0,
            resolver.score.ewma_rtt_us / 1000.0
        );
    } else {
        warn!(
            "picoquic_set_path_status(standby) failed for resolver {} (ret={})",
            resolver.addr, ret
        );
    }
}

fn promote(cnx: *mut picoquic_cnx_t, resolver: &mut ResolverState) {
    let Some(unique_path_id) = resolver.unique_path_id else {
        return;
    };
    let ret = unsafe {
        picoquic_set_path_status(
            cnx,
            unique_path_id,
            picoquic_path_status_enum::picoquic_path_status_available,
        )
    };
    if ret == 0 {
        resolver.score.health = ResolverHealth::Active;
        resolver.score.consecutive_good_ticks = 0;
        info!(
            "Promoted resolver {} back to active (loss={:.1}%, rtt={:.0}ms)",
            resolver.addr,
            resolver.score.ewma_loss_ratio * 100.0,
            resolver.score.ewma_rtt_us / 1000.0
        );
    } else {
        warn!(
            "picoquic_set_path_status(available) failed for resolver {} (ret={})",
            resolver.addr, ret
        );
    }
}
