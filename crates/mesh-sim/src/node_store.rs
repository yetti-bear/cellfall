//! `E11`: capability-enforced type-level isolation of simulated node state.
//!
//! Invariant: scenario code never holds a `MeshRouter`, and private-key or local-outbox operations
//! cannot be invoked by raw `usize` node index. `NodeStore::spawn_node` mints a single non-`Clone`,
//! non-`Copy` [`NodeOwnerCap`] capability token with private `(store_id, node_idx)` fields that only
//! that simulated endpoint's slot owns. No method returns another node's private key, identity
//! object, route table or mailbox, and unsigned DM helpers (`seal_as` / `open_as`) and arbitrary
//! `Announce` minting (`sign_announce_payload_as`) are absent (`NEW-SIM-1`, `NEW-SIM-2`, `E11`).
//!
//! The two `evidence_*` probes are the only read paths into a node's route state. They return a
//! single scalar for post-hoc assertions (attack-rejection evidence) and must never feed routing,
//! scheduling or key selection.

use std::sync::atomic::{AtomicU64, Ordering};

use mesh_core::crypto::{open_signed_message, seal_signed_message, CryptoError, IdentityKeypair};
use mesh_core::dtn::{CustodyKey, CustodySyncRequest};
use mesh_core::router::{InterfaceId, MeshRouter, RouterAction};
use mesh_core::wire::{DestinationId, Millis, TriageCheckIn, TriageCode, WireFrame};
use mesh_core::TransportClass;

static NEXT_STORE_ID: AtomicU64 = AtomicU64::new(1);

/// Unforgeable, non-`Clone`, non-`Copy` capability token minted strictly once per simulated node
/// by [`NodeStore::spawn_node`] (`E11`). Private fields prevent scenario code from constructing or
/// duplicating a handle for another node's identity or outbox.
#[derive(Debug)]
pub struct NodeOwnerCap {
    store_id: u64,
    node_idx: usize,
}

impl NodeOwnerCap {
    #[cfg(test)]
    pub const fn node_index(&self) -> usize {
        self.node_idx
    }
}

/// Provisioning data needed to re-create a node from its own identity after a power cycle.
struct NodeBootConfig {
    alias: String,
    capabilities: u8,
    dtn_bytes: usize,
    max_routes: usize,
    interfaces: Vec<(InterfaceId, TransportClass)>,
}

/// Owns every simulated `MeshRouter`; fields are private to this module (`E11`).
pub struct NodeStore {
    store_id: u64,
    routers: Vec<MeshRouter>,
    boot: Vec<NodeBootConfig>,
}

impl NodeStore {
    pub fn with_capacity(n: usize) -> Self {
        Self {
            store_id: NEXT_STORE_ID.fetch_add(1, Ordering::Relaxed),
            routers: Vec::with_capacity(n),
            boot: Vec::with_capacity(n),
        }
    }

    #[inline]
    fn verify_cap(&self, cap: &NodeOwnerCap) -> usize {
        assert_eq!(
            cap.store_id, self.store_id,
            "E11: NodeOwnerCap belongs to a different NodeStore instance"
        );
        assert!(
            cap.node_idx < self.routers.len(),
            "E11: NodeOwnerCap index out of range"
        );
        cap.node_idx
    }

    fn provision(identity: IdentityKeypair, cfg: &NodeBootConfig) -> MeshRouter {
        let mut router = MeshRouter::new(
            identity,
            &cfg.alias,
            cfg.capabilities,
            cfg.dtn_bytes,
            cfg.max_routes,
        );
        for &(iface, transport) in &cfg.interfaces {
            router.add_interface(iface, transport);
        }
        router
    }

    /// Provisions a new node from its own identity and returns `(node_idx, unique_owner_cap)` (`E11`).
    pub fn spawn_node(
        &mut self,
        identity: IdentityKeypair,
        alias: &str,
        capabilities: u8,
        dtn_bytes: usize,
        max_routes: usize,
        interfaces: &[(InterfaceId, TransportClass)],
    ) -> (usize, NodeOwnerCap) {
        let cfg = NodeBootConfig {
            alias: alias.to_string(),
            capabilities,
            dtn_bytes,
            max_routes,
            interfaces: interfaces.to_vec(),
        };
        let router = Self::provision(identity, &cfg);
        self.routers.push(router);
        self.boot.push(cfg);
        let idx = self.routers.len() - 1;
        let cap = NodeOwnerCap {
            store_id: self.store_id,
            node_idx: idx,
        };
        (idx, cap)
    }

    pub fn len(&self) -> usize {
        self.routers.len()
    }

    /// Public routing address of node `i` (what the node itself advertises on the air).
    pub fn local_id(&self, i: usize) -> DestinationId {
        self.routers[i].local_id()
    }

    pub fn pow_difficulty_bits(&self, i: usize) -> u8 {
        self.routers[i].pow_difficulty_bits
    }

    pub fn originate_announce(&mut self, i: usize, now_s: u64) -> Vec<RouterAction> {
        self.routers[i].originate_announce(now_s)
    }

    /// Notifies node `i`'s router that `frame` physically finished transmitting on the radio (`C-1`).
    pub fn notify_tx_done(&mut self, i: usize, frame: &WireFrame, tx_done: Millis) {
        self.routers[i].notify_tx_done(frame, tx_done);
    }

    pub fn handle_incoming(
        &mut self,
        i: usize,
        iface: InterfaceId,
        prev_hop_override: Option<DestinationId>,
        rx_snr_db: i8,
        frame: WireFrame,
        now: Millis,
    ) -> Vec<RouterAction> {
        self.routers[i].handle_incoming(iface, prev_hop_override, rx_snr_db, frame, now)
    }

    pub fn poll_timers(&mut self, i: usize, now: Millis) -> Vec<RouterAction> {
        self.routers[i].poll_timers(now)
    }

    pub fn has_pending_timers(&self, i: usize) -> bool {
        self.routers[i].has_pending_timers()
    }

    pub fn should_suppress_scheduled_rebroadcast(
        &mut self,
        i: usize,
        frame: &WireFrame,
        now_s: u64,
    ) -> bool {
        self.routers[i].should_suppress_scheduled_rebroadcast(frame, now_s)
    }

    /// Node `i`'s own rolling 60 s airtime meter.
    pub fn channel_utilization_pct(&self, i: usize, now_s: u64) -> u8 {
        self.routers[i].airtime.channel_utilization_pct(now_s)
    }

    /// X25519 key that the capability-holding node itself learned for `dst` from a verified `Announce` (`E11`).
    pub fn own_route_x25519(
        &self,
        cap: &NodeOwnerCap,
        dst: &DestinationId,
        now_s: u64,
    ) -> Option<[u8; 32]> {
        let i = self.verify_cap(cap);
        self.routers[i]
            .lookup_route(dst, now_s)
            .map(|r| r.x25519_pub)
    }

    /// Seals a KCI-resistant inner-`Ed25519`-signed Dual-X25519 envelope (`116 B` overhead, `H-10`,
    /// `NEW-SIM-1`) strictly using the capability-holding node's own identity (`E11`).
    pub fn seal_signed_as(
        &self,
        cap: &NodeOwnerCap,
        recipient_x25519_pub: &[u8; 32],
        entropy: [u8; 32],
        aad: &[u8],
        timestamp_s: u32,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let i = self.verify_cap(cap);
        seal_signed_message(
            self.routers[i].identity(),
            recipient_x25519_pub,
            entropy,
            aad,
            timestamp_s,
            plaintext,
        )
    }

    /// Opens a KCI-signed (`H-10` source-bound) envelope strictly as the capability-holding recipient (`E11`).
    pub fn open_signed_as(
        &self,
        cap: &NodeOwnerCap,
        sender_ed25519_pub: &[u8; 32],
        sender_x25519_pub: &[u8; 32],
        aad: &[u8],
        now_unix_s: Option<u32>,
        envelope: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let i = self.verify_cap(cap);
        open_signed_message(
            self.routers[i].identity(),
            sender_ed25519_pub,
            sender_x25519_pub,
            aad,
            now_unix_s,
            envelope,
        )
    }

    /// Capability-holding node signs its own `CustodySync` pull request (`E11`).
    pub fn sign_custody_pull_as(
        &self,
        cap: &NodeOwnerCap,
        request_id: u32,
        timestamp_s: u32,
        already_have: &[u32],
        max_ids: usize,
    ) -> CustodySyncRequest {
        let i = self.verify_cap(cap);
        CustodySyncRequest::sign_pull_with_id(
            self.routers[i].identity(),
            request_id,
            timestamp_s,
            already_have,
            max_ids,
        )
    }

    /// Capability-holding node signs its own `TriageCheckIn` (`E11`).
    #[allow(clippy::too_many_arguments)]
    pub fn sign_triage_checkin_as(
        &self,
        cap: &NodeOwnerCap,
        code: TriageCode,
        lat_e6: i32,
        lon_e6: i32,
        timestamp_s: u32,
        battery_pct: u8,
        note: &str,
        max_note_bytes: usize,
    ) -> TriageCheckIn {
        let i = self.verify_cap(cap);
        TriageCheckIn::new_signed(
            self.routers[i].identity(),
            code,
            lat_e6,
            lon_e6,
            timestamp_s,
            battery_pct,
            note,
            max_note_bytes,
        )
    }

    /// Persists a frame in the capability-holding node's own outbox (`F-08`, `E11`).
    pub fn store_own_outbox(
        &mut self,
        cap: &NodeOwnerCap,
        frame: WireFrame,
        now_s: u64,
        ttl_s: u64,
    ) -> bool {
        let i = self.verify_cap(cap);
        self.routers[i].dtn.store(frame, now_s, ttl_s)
    }

    /// The capability-holding node's own outbox entries that are due for a local retry (`E11`).
    pub fn peek_due_own_retries(
        &self,
        cap: &NodeOwnerCap,
        now_s: u64,
        min_age_s: u64,
        limit: usize,
    ) -> Vec<(CustodyKey, WireFrame)> {
        let i = self.verify_cap(cap);
        let own = self.routers[i].local_id();
        self.routers[i]
            .dtn
            .peek_due_local_retries(own, now_s, min_age_s, limit)
    }

    pub fn mark_own_retried(&mut self, cap: &NodeOwnerCap, key: &CustodyKey, now_s: u64) {
        let i = self.verify_cap(cap);
        self.routers[i].dtn.mark_local_retried(key, now_s);
    }

    /// `E8`: power-cycles the capability-holding node (`E11`). Volatile router state (routes, neighbor
    /// tables, dedup rings, timers, `announce_seq`, nonce counter) is lost; the identity and the
    /// persisted outbox (`F-08`) survive. `set_announce_seq_floor(floor)` lifts `announce_seq` above
    /// every pre-reboot value and re-salts `packet_id`s (`P2-02`).
    pub fn power_cycle_with_seq_floor(&mut self, cap: &NodeOwnerCap, floor: u32) {
        let i = self.verify_cap(cap);
        let identity = self.routers[i].identity().clone();
        let mut fresh = Self::provision(identity, &self.boot[i]);
        std::mem::swap(&mut fresh.dtn, &mut self.routers[i].dtn);
        fresh.set_announce_seq_floor(floor);
        self.routers[i] = fresh;
    }

    /// Evidence only (never feeds routing): `last_announce_seq` of node `i`'s live route to `dst`.
    pub fn evidence_route_announce_seq(
        &self,
        i: usize,
        dst: &DestinationId,
        now_s: u64,
    ) -> Option<u32> {
        self.routers[i]
            .lookup_route(dst, now_s)
            .map(|r| r.last_announce_seq)
    }

    /// Evidence only (never feeds routing): whether node `i` holds a live 1-hop route to `dst`.
    pub fn evidence_has_live_1hop_route(&self, i: usize, dst: &DestinationId, now_s: u64) -> bool {
        self.routers[i]
            .lookup_route(dst, now_s)
            .map_or(false, |r| r.hops == 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn e11_node_owner_cap_seals_and_opens_strictly_for_owning_identity() {
        let mut store = NodeStore::with_capacity(2);
        let id_a = IdentityKeypair::from_seed([0xA1; 32]);
        let id_b = IdentityKeypair::from_seed([0xB2; 32]);
        let ed_a = id_a.ed25519_public_bytes();
        let x_a = id_a.x25519_public_bytes();
        let x_b = id_b.x25519_public_bytes();

        let (idx_a, cap_a) = store.spawn_node(
            id_a,
            "node-a",
            0,
            4096,
            32,
            &[(InterfaceId(1), TransportClass::LocalPersonal)],
        );
        let (idx_b, cap_b) = store.spawn_node(
            id_b,
            "node-b",
            0,
            4096,
            32,
            &[(InterfaceId(1), TransportClass::LocalPersonal)],
        );
        assert_eq!((idx_a, cap_a.node_index()), (0, 0));
        assert_eq!((idx_b, cap_b.node_index()), (1, 1));

        let env = store
            .seal_signed_as(&cap_a, &x_b, [0x33; 32], b"e11", 1_800_000_000, b"hello")
            .expect("cap_a seals as node A");
        let pt = store
            .open_signed_as(&cap_b, &ed_a, &x_a, b"e11", Some(1_800_000_010), &env)
            .expect("cap_b opens as node B");
        assert_eq!(pt, b"hello");

        // `cap_a` cannot open an envelope addressed to node B:
        assert!(store
            .open_signed_as(&cap_a, &ed_a, &x_a, b"e11", Some(1_800_000_010), &env)
            .is_err());
    }

    #[test]
    #[should_panic(expected = "E11: NodeOwnerCap belongs to a different NodeStore instance")]
    fn e11_cross_store_capability_token_is_rejected() {
        let mut store_1 = NodeStore::with_capacity(1);
        let mut store_2 = NodeStore::with_capacity(1);
        let (_i1, cap_1) = store_1.spawn_node(
            IdentityKeypair::from_seed([0x11; 32]),
            "s1",
            0,
            4096,
            32,
            &[],
        );
        let _ = store_2.spawn_node(
            IdentityKeypair::from_seed([0x22; 32]),
            "s2",
            0,
            4096,
            32,
            &[],
        );
        // Presenting `cap_1` to `store_2` must panic immediately (`E11`):
        let _ = store_2.own_route_x25519(&cap_1, &DestinationId([0; 16]), 0);
    }
}
