use std::{
    collections::{BTreeMap, VecDeque},
    mem,
    ops::{Bound, Index, IndexMut, Range},
};

use rand::{Rng, RngExt};
use rustc_hash::FxHashSet;
use tracing::trace;

use super::assembler::Assembler;
use crate::{
    Dir, Duration, Instant, SocketAddr, StreamId, TransportError, VarInt, cid_queue::CidQueue,
    connection::StreamsState, crypto::Keys, frame, packet::SpaceId, range_set::ArrayRangeSet,
    shared::IssuedCid,
};

pub(super) struct PacketSpace {
    pub(super) crypto: Option<Keys>,
    pub(super) dedup: Dedup,
    /// Highest received packet number
    pub(super) rx_packet: u64,

    /// Data to send
    pub(super) pending: Retransmits,
    /// Packet numbers to acknowledge
    pub(super) pending_acks: PendingAcks,

    /// The packet number of the next packet that will be sent, if any. In the Data space, the
    /// packet number stored here is sometimes skipped by [`PacketNumberFilter`] logic.
    pub(super) next_packet_number: u64,
    /// The largest packet number the remote peer acknowledged in an ACK frame.
    pub(super) largest_acked_packet: Option<u64>,
    pub(super) largest_acked_packet_sent: Instant,
    /// The highest-numbered ACK-eliciting packet we've sent
    pub(super) largest_ack_eliciting_sent: u64,
    /// Number of packets in `sent_packets` with numbers above `largest_ack_eliciting_sent`
    pub(super) unacked_non_ack_eliciting_tail: u64,
    /// Transmitted but not acked
    // We use a BTreeMap here so we can efficiently query by range on ACK and for loss detection
    pub(super) sent_packets: BTreeMap<u64, SentPacket>,
    /// Number of explicit congestion notification codepoints seen on incoming packets
    pub(super) ecn_counters: frame::EcnCounts,
    /// Recent ECN counters sent by the peer in ACK frames
    ///
    /// Updated (and inspected) whenever we receive an ACK with a new highest acked packet
    /// number. Stored per-space to simplify verification, which would otherwise have difficulty
    /// distinguishing between ECN bleaching and counts having been updated by a near-simultaneous
    /// ACK already processed in another space.
    pub(super) ecn_feedback: frame::EcnCounts,

    /// Incoming cryptographic handshake stream
    pub(super) crypto_stream: Assembler,
    /// Current offset of outgoing cryptographic handshake stream
    pub(super) crypto_offset: u64,
    /// Frames to interleave with a scattered ClientHello, one per queued CRYPTO frame
    pub(super) chaos: VecDeque<super::chaos::Filler>,

    /// The time the most recently sent retransmittable packet was sent.
    pub(super) time_of_last_ack_eliciting_packet: Option<Instant>,
    /// The time at which the earliest sent packet in this space will be considered lost based on
    /// exceeding the reordering window in time. Only set for packets numbered prior to a packet
    /// that has been acknowledged.
    pub(super) loss_time: Option<Instant>,
    /// Number of tail loss probes to send
    pub(super) loss_probes: u32,
    pub(super) ping_pending: bool,
    pub(super) immediate_ack_pending: bool,
    /// Number of packets sent in the current key phase
    pub(super) sent_with_keys: u64,

    /// Adaptive packet-number reordering threshold learned from out-of-order ACKs and spurious
    /// losses (0 when inactive, falling back to `TransportConfig::packet_threshold`).
    pub(super) reordering_threshold: u64,
    /// Recent RTT observed on genuinely reordered or spuriously lost packets.
    pub(super) reordering_rtt: Duration,
    /// Consecutive non-reordered acknowledgements since the last observed reordering event.
    pub(super) in_order_packets_since_reorder: u64,
    /// Bounded history of recently declared-lost packets keyed by packet number for spurious loss
    /// detection.
    pub(super) recent_lost: BTreeMap<u64, LostPacket>,
    /// Monotonic counter identifying the active recovery-epoch loss group.
    pub(super) loss_epoch: u64,
    /// Start timestamp of the active congestion-recovery epoch, matching controller recovery
    /// gating (`sent <= recovery_start_time`).
    pub(super) undo_recovery_start: Option<Instant>,
    /// Remaining unacknowledged ack-eliciting packets across all loss batches in `loss_epoch`;
    /// reaching zero proves every loss since the last window reduction was spurious.
    pub(super) spurious_epoch_remaining: Option<u64>,
}

impl PacketSpace {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            crypto: None,
            dedup: Dedup::new(),
            rx_packet: 0,

            pending: Retransmits::default(),
            pending_acks: PendingAcks::new(),

            next_packet_number: 0,
            largest_acked_packet: None,
            largest_acked_packet_sent: now,
            largest_ack_eliciting_sent: 0,
            unacked_non_ack_eliciting_tail: 0,
            sent_packets: BTreeMap::new(),
            ecn_counters: frame::EcnCounts::ZERO,
            ecn_feedback: frame::EcnCounts::ZERO,

            crypto_stream: Assembler::new(),
            crypto_offset: 0,
            chaos: VecDeque::new(),

            time_of_last_ack_eliciting_packet: None,
            loss_time: None,
            loss_probes: 0,
            ping_pending: false,
            immediate_ack_pending: false,
            sent_with_keys: 0,

            reordering_threshold: 0,
            reordering_rtt: Duration::ZERO,
            in_order_packets_since_reorder: 0,
            recent_lost: BTreeMap::new(),
            loss_epoch: 0,
            undo_recovery_start: None,
            spurious_epoch_remaining: None,
        }
    }

    /// Queue data for a tail loss probe (or anti-amplification deadlock prevention) packet
    ///
    /// Probes are sent similarly to normal packets when an expected ACK has not arrived. We never
    /// deem a packet lost until we receive an ACK that should have included it, but if a trailing
    /// run of packets (or their ACKs) are lost, this might not happen in a timely fashion. We send
    /// probe packets to force an ACK, and exempt them from congestion control to prevent a deadlock
    /// when the congestion window is filled with lost tail packets.
    ///
    /// We prefer to send new data, to make the most efficient use of bandwidth. If there's no data
    /// waiting to be sent, then we retransmit in-flight data to reduce odds of loss. If there's no
    /// in-flight data either, we're probably a client guarding against a handshake
    /// anti-amplification deadlock and we just make something up.
    pub(super) fn maybe_queue_probe(
        &mut self,
        request_immediate_ack: bool,
        streams: &StreamsState,
    ) {
        if self.loss_probes == 0 {
            return;
        }

        if request_immediate_ack {
            // The probe should be ACKed without delay (should only be used in the Data space and
            // when the peer supports the acknowledgement frequency extension)
            self.immediate_ack_pending = true;
        }

        if !self.pending.is_empty(streams) {
            // There's real data to send here, no need to make something up
            return;
        }

        // Retransmit the data of the oldest in-flight packet
        for packet in self.sent_packets.values_mut() {
            if !packet.retransmits.is_empty(streams) {
                // Remove retransmitted data from the old packet so we don't end up retransmitting
                // it *again* even if the copy we're sending now gets acknowledged.
                self.pending |= mem::take(&mut packet.retransmits);
                return;
            }
        }

        // Nothing new to send and nothing to retransmit, so fall back on a ping. This should only
        // happen in rare cases during the handshake when the server becomes blocked by
        // anti-amplification.
        if !self.immediate_ack_pending {
            self.ping_pending = true;
        }
    }

    /// Get the next outgoing packet number in this space
    ///
    /// In the Data space, the connection's [`PacketNumberFilter`] must be used rather than calling
    /// this directly.
    pub(super) fn get_tx_number(&mut self) -> u64 {
        // TODO: Handle packet number overflow gracefully
        assert!(self.next_packet_number < 2u64.pow(62));
        let x = self.next_packet_number;
        self.next_packet_number += 1;
        self.sent_with_keys += 1;
        x
    }

    pub(super) fn can_send(&self, streams: &StreamsState) -> SendableFrames {
        let acks = self.pending_acks.can_send();
        let other =
            !self.pending.is_empty(streams) || self.ping_pending || self.immediate_ack_pending;

        SendableFrames { acks, other }
    }

    /// Verifies sanity of an ECN block and returns whether congestion was encountered.
    pub(super) fn detect_ecn(
        &mut self,
        newly_acked: u64,
        ecn: frame::EcnCounts,
    ) -> Result<bool, &'static str> {
        let ect0_increase = ecn
            .ect0
            .checked_sub(self.ecn_feedback.ect0)
            .ok_or("peer ECT(0) count regression")?;
        let ect1_increase = ecn
            .ect1
            .checked_sub(self.ecn_feedback.ect1)
            .ok_or("peer ECT(1) count regression")?;
        let ce_increase = ecn
            .ce
            .checked_sub(self.ecn_feedback.ce)
            .ok_or("peer CE count regression")?;
        let total_increase = ect0_increase + ect1_increase + ce_increase;
        if total_increase < newly_acked {
            return Err("ECN bleaching");
        }
        if (ect0_increase + ce_increase) < newly_acked || ect1_increase != 0 {
            return Err("ECN corruption");
        }
        // If total_increase > newly_acked (which happens when ACKs are lost), this is required by
        // the draft so that long-term drift does not occur. If =, then the only question is whether
        // to count CE packets as CE or ECT0. Recording them as CE is more consistent and keeps the
        // congestion check obvious.
        self.ecn_feedback = ecn;
        Ok(ce_increase != 0)
    }

    /// Stop tracking sent packet `number`, and return what we knew about it
    pub(super) fn take(&mut self, number: u64) -> Option<SentPacket> {
        let packet = self.sent_packets.remove(&number)?;
        if !packet.ack_eliciting && number > self.largest_ack_eliciting_sent {
            self.unacked_non_ack_eliciting_tail =
                self.unacked_non_ack_eliciting_tail.checked_sub(1).unwrap();
        }
        Some(packet)
    }

    /// May return a packet that should be forgotten
    pub(super) fn sent(&mut self, number: u64, packet: SentPacket) -> Option<SentPacket> {
        // Retain state for at most this many non-ACK-eliciting packets sent after the most recently
        // sent ACK-eliciting packet. We're never guaranteed to receive an ACK for those, and we
        // can't judge them as lost without an ACK, so to limit memory in applications which receive
        // packets but don't send ACK-eliciting data for long periods use we must eventually start
        // forgetting about them, although it might also be reasonable to just kill the connection
        // due to weird peer behavior.
        const MAX_UNACKED_NON_ACK_ELICTING_TAIL: u64 = 1_000;

        let mut forgotten = None;
        if packet.ack_eliciting {
            self.unacked_non_ack_eliciting_tail = 0;
            self.largest_ack_eliciting_sent = number;
        } else if self.unacked_non_ack_eliciting_tail > MAX_UNACKED_NON_ACK_ELICTING_TAIL {
            let oldest_after_ack_eliciting = *self
                .sent_packets
                .range((
                    Bound::Excluded(self.largest_ack_eliciting_sent),
                    Bound::Unbounded,
                ))
                .next()
                .unwrap()
                .0;
            // Per https://www.rfc-editor.org/rfc/rfc9000.html#name-frames-and-frame-types,
            // non-ACK-eliciting packets must only contain PADDING, ACK, and CONNECTION_CLOSE
            // frames, which require no special handling on ACK or loss beyond removal from
            // in-flight counters if padded.
            let packet = self
                .sent_packets
                .remove(&oldest_after_ack_eliciting)
                .unwrap();
            debug_assert!(!packet.ack_eliciting);
            forgotten = Some(packet);
        } else {
            self.unacked_non_ack_eliciting_tail += 1;
        }

        self.sent_packets.insert(number, packet);
        forgotten
    }

    /// Whether any congestion-controlled packets in this space are not yet acknowledged or lost
    pub(super) fn has_in_flight(&self) -> bool {
        // The number of non-congestion-controlled (i.e. size == 0) packets in flight at a time
        // should be small, since otherwise congestion control wouldn't be effective. Therefore,
        // this shouldn't need to visit many packets before finishing one way or another.
        self.sent_packets.values().any(|x| x.size != 0)
    }

    pub(super) fn reset_reordering(&mut self) {
        self.reordering_threshold = 0;
        self.reordering_rtt = Duration::ZERO;
        self.in_order_packets_since_reorder = 0;
        self.recent_lost.clear();
        self.undo_recovery_start = None;
        self.spurious_epoch_remaining = None;
    }

    pub(super) fn effective_packet_threshold(&self, configured: u32) -> u64 {
        u64::from(configured).max(self.reordering_threshold)
    }

    pub(super) fn reordering_rtt(&self) -> Duration {
        self.reordering_rtt
    }

    pub(super) fn has_reordering(&self) -> bool {
        self.reordering_threshold > 0
    }

    /// Reference packet number for RFC 9000 §17.1 truncated packet-number encoding.
    ///
    /// Anchors at the older of `largest_acked_packet` and the earliest still-unacknowledged
    /// packet so out-of-order fast ACKs do not narrow the encoded range while earlier slow-path
    /// packets remain in transit.
    pub(super) fn packet_number_base(&self) -> u64 {
        let largest_acked = self.largest_acked_packet.unwrap_or(0);
        match self.sent_packets.first_key_value() {
            Some((&oldest_unacked, _)) => largest_acked.min(oldest_unacked),
            None => largest_acked,
        }
    }

    pub(super) fn record_reordering(
        &mut self,
        gap: u64,
        rtt: Duration,
        configured_threshold: u32,
        spurious: bool,
    ) {
        let base = u64::from(configured_threshold);
        if !spurious && gap < base {
            return;
        }
        let cap = base.max(MAX_ADAPTIVE_PACKET_THRESHOLD);
        let margin = (gap / 2).max(8);
        let target = gap.saturating_add(margin).min(cap);
        self.reordering_threshold = self.reordering_threshold.max(target);
        self.reordering_rtt = self.reordering_rtt.max(rtt);
        self.in_order_packets_since_reorder = 0;
    }

    pub(super) fn on_in_order_acks(
        &mut self,
        count: u64,
        current_srtt: Duration,
        configured_threshold: u32,
    ) {
        if self.reordering_threshold == 0 && self.reordering_rtt.is_zero() {
            return;
        }
        self.in_order_packets_since_reorder =
            self.in_order_packets_since_reorder.saturating_add(count);
        if !current_srtt.is_zero()
            && self.reordering_rtt > 4 * current_srtt
            && self.reordering_rtt > current_srtt + Duration::from_millis(20)
            && self.in_order_packets_since_reorder >= REORDER_DECAY_MIN_PACKETS
        {
            self.reordering_threshold /= 2;
            self.reordering_rtt /= 2;
            self.in_order_packets_since_reorder = 0;
            if self.reordering_threshold <= u64::from(configured_threshold) {
                self.reordering_threshold = 0;
                self.reordering_rtt = Duration::ZERO;
            }
            return;
        }
        let interval = (self.reordering_threshold * 2).max(REORDER_DECAY_MIN_PACKETS);
        if self.in_order_packets_since_reorder >= interval {
            self.in_order_packets_since_reorder = 0;
            self.reordering_threshold = self.reordering_threshold * 3 / 4;
            self.reordering_rtt = self.reordering_rtt * 3 / 4;
            if self.reordering_threshold <= u64::from(configured_threshold) {
                self.reordering_threshold = 0;
                self.reordering_rtt = Duration::ZERO;
            }
        }
    }

    pub(super) fn record_lost_batch(
        &mut self,
        now: Instant,
        largest_lost_sent: Instant,
        max_age: Duration,
        lost: &[(u64, Instant, bool)],
        triggered_congestion_event: bool,
    ) {
        while self
            .recent_lost
            .first_key_value()
            .is_some_and(|(_, entry)| now.saturating_duration_since(entry.time_sent) > max_age)
        {
            if let Some((_, evicted)) = self.recent_lost.pop_first() {
                if evicted.ack_eliciting && evicted.epoch == self.loss_epoch {
                    self.spurious_epoch_remaining = None;
                }
            }
        }

        if triggered_congestion_event {
            let ack_eliciting_count = lost.iter().filter(|x| x.2).count() as u64;
            let is_new_recovery = self
                .undo_recovery_start
                .is_none_or(|recovery_start| largest_lost_sent > recovery_start);
            if is_new_recovery {
                self.loss_epoch = self.loss_epoch.wrapping_add(1);
                self.undo_recovery_start = Some(now);
                self.spurious_epoch_remaining = (ack_eliciting_count > 0
                    && ack_eliciting_count <= MAX_RECENT_LOST as u64)
                    .then_some(ack_eliciting_count);
            } else if let Some(rem) = self.spurious_epoch_remaining.as_mut() {
                let total = rem.saturating_add(ack_eliciting_count);
                if total <= MAX_RECENT_LOST as u64 {
                    *rem = total;
                } else {
                    self.spurious_epoch_remaining = None;
                }
            }
        }

        let epoch = self.loss_epoch;
        for &(number, time_sent, ack_eliciting) in lost {
            if self.recent_lost.len() >= MAX_RECENT_LOST && !self.recent_lost.contains_key(&number)
            {
                if let Some((_, evicted)) = self.recent_lost.pop_first() {
                    if evicted.ack_eliciting && evicted.epoch == self.loss_epoch {
                        self.spurious_epoch_remaining = None;
                    }
                }
            }
            self.recent_lost.insert(
                number,
                LostPacket {
                    time_sent,
                    epoch,
                    ack_eliciting,
                },
            );
        }
    }

    pub(super) fn check_spurious_acks(
        &mut self,
        now: Instant,
        ack: &frame::Ack,
        prev_largest_acked: Option<u64>,
        configured_threshold: u32,
    ) -> SpuriousAckOutcome {
        let mut outcome = SpuriousAckOutcome::default();
        if self
            .recent_lost
            .first_key_value()
            .is_none_or(|(&first_pn, _)| first_pn > ack.largest)
        {
            return outcome;
        }

        let mut matched_pns = Vec::new();
        for range in ack.iter() {
            for (&pn, _) in self.recent_lost.range(range) {
                matched_pns.push(pn);
            }
        }
        if matched_pns.is_empty() {
            return outcome;
        }

        let ref_largest = prev_largest_acked.unwrap_or(ack.largest).max(ack.largest);
        for pn in matched_pns {
            let Some(entry) = self.recent_lost.remove(&pn) else {
                continue;
            };
            let gap = ref_largest.saturating_sub(pn);
            let rtt = now.saturating_duration_since(entry.time_sent);
            self.record_reordering(gap, rtt, configured_threshold, true);
            outcome.count += 1;
            outcome.max_rtt = Some(outcome.max_rtt.map_or(rtt, |m| m.max(rtt)));
            if entry.ack_eliciting && entry.epoch == self.loss_epoch {
                if let Some(rem) = self.spurious_epoch_remaining.as_mut() {
                    *rem = rem.saturating_sub(1);
                    if *rem == 0 {
                        self.spurious_epoch_remaining = None;
                        self.undo_recovery_start = None;
                        outcome.undo_congestion = true;
                    }
                }
            }
        }

        outcome
    }
}

const MAX_ADAPTIVE_PACKET_THRESHOLD: u64 = 512;
const MAX_RECENT_LOST: usize = 512;
const REORDER_DECAY_MIN_PACKETS: u64 = 256;

#[derive(Copy, Clone, Debug)]
pub(super) struct LostPacket {
    time_sent: Instant,
    epoch: u64,
    ack_eliciting: bool,
}

#[derive(Copy, Clone, Debug, Default)]
pub(super) struct SpuriousAckOutcome {
    pub(super) count: u64,
    pub(super) max_rtt: Option<Duration>,
    pub(super) undo_congestion: bool,
}

impl Index<SpaceId> for [PacketSpace; 3] {
    type Output = PacketSpace;
    fn index(&self, space: SpaceId) -> &PacketSpace {
        &self.as_ref()[space as usize]
    }
}

impl IndexMut<SpaceId> for [PacketSpace; 3] {
    fn index_mut(&mut self, space: SpaceId) -> &mut PacketSpace {
        &mut self.as_mut()[space as usize]
    }
}

/// Represents one or more packets subject to retransmission
#[derive(Debug, Clone)]
pub(super) struct SentPacket {
    /// [`PathData::generation`](super::PathData::generation) of the path on which this packet was sent
    pub(super) path_generation: u64,
    /// The time the packet was sent.
    pub(super) time_sent: Instant,
    /// The number of bytes sent in the packet, not including UDP or IP overhead, but including QUIC
    /// framing overhead. Zero if this packet is not counted towards congestion control, i.e. not an
    /// "in flight" packet.
    pub(super) size: u16,
    /// Whether an acknowledgement is expected directly in response to this packet.
    pub(super) ack_eliciting: bool,
    /// The largest packet number acknowledged by this packet
    pub(super) largest_acked: Option<u64>,
    /// Data which needs to be retransmitted in case the packet is lost.
    /// The data is boxed to minimize `SentPacket` size for the typical case of
    /// packets only containing ACKs and STREAM frames.
    pub(super) retransmits: ThinRetransmits,
    /// Metadata for stream frames in a packet
    ///
    /// The actual application data is stored with the stream state.
    pub(super) stream_frames: frame::StreamMetaVec,
}

/// Retransmittable data queue
#[allow(unreachable_pub)] // fuzzing only
#[derive(Debug, Default, Clone)]
pub struct Retransmits {
    pub(super) max_data: bool,
    pub(super) data_blocked: bool,
    pub(super) max_stream_id: [bool; 2],
    pub(super) reset_stream: Vec<(StreamId, VarInt)>,
    pub(super) stop_sending: Vec<frame::StopSending>,
    pub(super) max_stream_data: FxHashSet<StreamId>,
    pub(super) stream_data_blocked: FxHashSet<StreamId>,
    pub(super) crypto: VecDeque<frame::Crypto>,
    pub(super) new_cids: Vec<IssuedCid>,
    pub(super) retire_cids: Vec<u64>,
    pub(super) ack_frequency: bool,
    pub(super) handshake_done: bool,
    /// For each enqueued NEW_TOKEN frame, a copy of the path's remote address
    ///
    /// There are 2 reasons this is unusual:
    ///
    /// - If the path changes, NEW_TOKEN frames bound for the old path are not retransmitted on the
    ///   new path. That is why this field stores the remote address: so that ones for old paths
    ///   can be filtered out.
    /// - If a token is lost, a new randomly generated token is re-transmitted, rather than the
    ///   original. This is so that if both transmissions are received, the client won't risk
    ///   sending the same token twice. That is why this field does _not_ store any actual token.
    ///
    /// It is true that a QUIC endpoint will only want to effectively have NEW_TOKEN frames
    /// enqueued for its current path at a given point in time. Based on that, we could conceivably
    /// change this from a vector to an `Option<(SocketAddr, usize)>` or just a `usize` or
    /// something. However, due to the architecture of Quinn, it is considerably simpler to not do
    /// that; consider what such a change would mean for implementing `BitOrAssign` on Self.
    pub(super) new_tokens: Vec<SocketAddr>,
}

impl Retransmits {
    pub(super) fn retire_cids(&mut self, cids: Range<u64>) -> Result<(), TransportError> {
        // We don't bother counting in-flight frames because those are bounded by congestion control.
        let num = cids.end.saturating_sub(cids.start);
        if (self.retire_cids.len() as u64).saturating_add(num) > Self::MAX_PENDING_RETIRED_CIDS {
            return Err(TransportError::CONNECTION_ID_LIMIT_ERROR(
                "queued too many retired CIDs",
            ));
        }

        self.retire_cids.extend(cids);
        Ok(())
    }

    pub(super) fn is_empty(&self, streams: &StreamsState) -> bool {
        !self.max_data
            && !(self.data_blocked && streams.can_send_data_blocked())
            && !self.max_stream_id.into_iter().any(|x| x)
            && self.reset_stream.is_empty()
            && self.stop_sending.is_empty()
            && self
                .max_stream_data
                .iter()
                .all(|&id| !streams.can_send_flow_control(id))
            && self
                .stream_data_blocked
                .iter()
                .all(|&id| streams.stream_data_blocked_limit(id).is_none())
            && self.crypto.is_empty()
            && self.new_cids.is_empty()
            && self.retire_cids.is_empty()
            && !self.ack_frequency
            && !self.handshake_done
            && self.new_tokens.is_empty()
    }

    /// Ensure `pending_retired` cannot grow without bound
    ///
    /// Limit is somewhat arbitrary but very permissive.
    const MAX_PENDING_RETIRED_CIDS: u64 = CidQueue::LEN as u64 * 10;
}

impl ::std::ops::BitOrAssign for Retransmits {
    fn bitor_assign(&mut self, rhs: Self) {
        // We reduce in-stream head-of-line blocking by queueing retransmits before other data for
        // STREAM and CRYPTO frames.
        self.max_data |= rhs.max_data;
        self.data_blocked |= rhs.data_blocked;
        for dir in Dir::iter() {
            self.max_stream_id[dir as usize] |= rhs.max_stream_id[dir as usize];
        }
        self.reset_stream.extend_from_slice(&rhs.reset_stream);
        self.stop_sending.extend_from_slice(&rhs.stop_sending);
        self.max_stream_data.extend(&rhs.max_stream_data);
        self.stream_data_blocked.extend(&rhs.stream_data_blocked);
        for crypto in rhs.crypto.into_iter().rev() {
            self.crypto.push_front(crypto);
        }
        self.new_cids.extend(&rhs.new_cids);
        self.retire_cids.extend(rhs.retire_cids);
        self.ack_frequency |= rhs.ack_frequency;
        self.handshake_done |= rhs.handshake_done;
        self.new_tokens.extend_from_slice(&rhs.new_tokens);
    }
}

impl ::std::ops::BitOrAssign<ThinRetransmits> for Retransmits {
    fn bitor_assign(&mut self, rhs: ThinRetransmits) {
        if let Some(retransmits) = rhs.retransmits {
            self.bitor_assign(*retransmits)
        }
    }
}

impl ::std::iter::FromIterator<Self> for Retransmits {
    fn from_iter<T>(iter: T) -> Self
    where
        T: IntoIterator<Item = Self>,
    {
        let mut result = Self::default();
        for packet in iter {
            result |= packet;
        }
        result
    }
}

/// A variant of `Retransmits` which only allocates storage when required
#[derive(Debug, Default, Clone)]
pub(super) struct ThinRetransmits {
    retransmits: Option<Box<Retransmits>>,
}

impl ThinRetransmits {
    /// Returns `true` if no retransmits are necessary
    pub(super) fn is_empty(&self, streams: &StreamsState) -> bool {
        match &self.retransmits {
            Some(retransmits) => retransmits.is_empty(streams),
            None => true,
        }
    }

    /// Returns a reference to the retransmits stored in this box
    pub(super) fn get(&self) -> Option<&Retransmits> {
        self.retransmits.as_deref()
    }

    /// Returns a mutable reference to the stored retransmits
    ///
    /// This function will allocate a backing storage if required.
    pub(super) fn get_or_create(&mut self) -> &mut Retransmits {
        if self.retransmits.is_none() {
            self.retransmits = Some(Box::default());
        }
        self.retransmits.as_deref_mut().unwrap()
    }
}

/// RFC4303-style sliding window packet number deduplicator.
///
/// A contiguous bitfield, where each bit corresponds to a packet number and the rightmost bit is
/// always set. A set bit represents a packet that has been successfully authenticated. Bits left of
/// the window are assumed to be set.
///
/// ```text
/// ...xxxxxxxxx 1 0
///     ^        ^ ^
/// window highest next
/// ```
pub(super) struct Dedup {
    window: Window,
    /// Lowest packet number higher than all yet authenticated.
    next: u64,
}

/// Inner bitfield word count (`8 * 128 = 1024` bits).
///
/// Sized to tolerate asymmetric dual-path reordering of hundreds of packets in flight without
/// falsely discarding delayed primary-path packets as duplicates.
const WINDOW_WORDS: usize = 8;
type Window = [u128; WINDOW_WORDS];

/// Number of bits in `Dedup::window`.
const BITFIELD_SIZE: u64 = (WINDOW_WORDS * 128) as u64;

/// Number of packets tracked by `Dedup`.
const WINDOW_SIZE: u64 = 1 + BITFIELD_SIZE;

fn shl_window(words: &mut Window, shift: u64) {
    if shift == 0 {
        return;
    }
    if shift >= BITFIELD_SIZE {
        *words = [0; WINDOW_WORDS];
        return;
    }
    let word_shift = (shift / 128) as usize;
    let bit_shift = (shift % 128) as u32;
    for i in (0..WINDOW_WORDS).rev() {
        if i < word_shift {
            words[i] = 0;
        } else if bit_shift == 0 {
            words[i] = words[i - word_shift];
        } else {
            let hi = words[i - word_shift] << bit_shift;
            let lo = if i > word_shift {
                words[i - word_shift - 1] >> (128 - bit_shift)
            } else {
                0
            };
            words[i] = hi | lo;
        }
    }
}

impl Dedup {
    /// Construct an empty window positioned at the start.
    pub(super) fn new() -> Self {
        Self {
            window: [0; WINDOW_WORDS],
            next: 0,
        }
    }

    /// Highest packet number authenticated.
    fn highest(&self) -> u64 {
        self.next - 1
    }

    /// Record a newly authenticated packet number.
    ///
    /// Returns whether the packet might be a duplicate.
    pub(super) fn insert(&mut self, packet: u64) -> bool {
        if let Some(diff) = packet.checked_sub(self.next) {
            // Right of window
            shl_window(&mut self.window, 1);
            self.window[0] |= 1;
            shl_window(&mut self.window, diff);
            self.next = packet + 1;
            false
        } else if self.highest() - packet < WINDOW_SIZE {
            // Within window
            if let Some(bit) = (self.highest() - packet).checked_sub(1) {
                // < highest
                let word = (bit / 128) as usize;
                let mask = 1u128 << (bit % 128);
                let duplicate = self.window[word] & mask != 0;
                self.window[word] |= mask;
                duplicate
            } else {
                // == highest
                true
            }
        } else {
            // Left of window
            true
        }
    }

    /// Returns the packet number of the smallest packet missing between the provided interval
    ///
    /// If there are no missing packets, returns `None`
    fn smallest_missing_in_interval(&self, lower_bound: u64, upper_bound: u64) -> Option<u64> {
        debug_assert!(lower_bound <= upper_bound);
        debug_assert!(upper_bound <= self.highest());

        // Since we already know the packets at the boundaries have been received, we only need to
        // check those in between them (this removes the necessity of extra logic to deal with the
        // highest packet, which is stored outside the bitfield)
        let lower_bound = lower_bound + 1;
        let upper_bound = upper_bound.saturating_sub(1);

        // Note: the offsets are counted from the right
        // The highest packet is not included in the bitfield, so we subtract 1 to account for that
        let start_offset = (self.highest() - upper_bound).max(1) - 1;
        if start_offset >= BITFIELD_SIZE {
            // The start offset is outside of the window. All packets outside of the window are
            // considered to be received.
            return None;
        }

        // The range is clamped at the edge of the window, because any earlier packets are
        // considered to be received
        let end_offset_exclusive = self
            .highest()
            .saturating_sub(lower_bound)
            .min(BITFIELD_SIZE);
        if end_offset_exclusive <= start_offset {
            return None;
        }

        let top_word = ((end_offset_exclusive - 1) / 128) as usize;
        let bot_word = (start_offset / 128) as usize;
        for w in (bot_word..=top_word).rev() {
            let word_lo = if w == bot_word {
                (start_offset % 128) as u32
            } else {
                0
            };
            let word_hi_excl = if w == top_word {
                let rem = (end_offset_exclusive % 128) as u32;
                if rem == 0 { 128 } else { rem }
            } else {
                128
            };
            let len = word_hi_excl - word_lo;
            let mask = if len == 128 {
                u128::MAX
            } else {
                ((1u128 << len) - 1) << word_lo
            };
            let gaps = !self.window[w] & mask;
            if gaps != 0 {
                let bit_in_word = 127 - u64::from(gaps.leading_zeros());
                let bit = (w as u64) * 128 + bit_in_word;
                let smallest_missing_packet = self.highest() - 1 - bit;
                return (smallest_missing_packet <= upper_bound).then_some(smallest_missing_packet);
            }
        }
        None
    }

    /// Returns true if there are any missing packets between the provided interval
    ///
    /// The provided packet numbers must have been received before calling this function
    fn missing_in_interval(&self, lower_bound: u64, upper_bound: u64) -> bool {
        self.smallest_missing_in_interval(lower_bound, upper_bound)
            .is_some()
    }
}

/// Indicates which data is available for sending
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct SendableFrames {
    pub(super) acks: bool,
    pub(super) other: bool,
}

impl SendableFrames {
    /// Returns that no data is available for sending
    pub(super) fn empty() -> Self {
        Self {
            acks: false,
            other: false,
        }
    }

    /// Whether no data is sendable
    pub(super) fn is_empty(&self) -> bool {
        !self.acks && !self.other
    }
}

#[derive(Debug)]
pub(super) struct PendingAcks {
    /// Whether we should send an ACK immediately, even if that means sending an ACK-only packet
    ///
    /// When `immediate_ack_required` is false, the normal behavior is to send ACK frames only when
    /// there is other data to send, or when the `MaxAckDelay` timer expires.
    immediate_ack_required: bool,
    /// The number of ack-eliciting packets received since the last ACK frame was sent
    ///
    /// Once the count _exceeds_ `ack_eliciting_threshold`, an immediate ACK is required
    ack_eliciting_since_last_ack_sent: u64,
    non_ack_eliciting_since_last_ack_sent: u64,
    ack_eliciting_threshold: u64,
    /// The reordering threshold, controlling how we respond to out-of-order ack-eliciting packets
    ///
    /// Different values enable different behavior:
    ///
    /// * `0`: no special action is taken
    /// * `1`: an ACK is immediately sent if it is out-of-order according to RFC 9000
    /// * `>1`: an ACK is immediately sent if it is out-of-order according to the ACK frequency draft
    reordering_threshold: u64,
    /// The earliest ack-eliciting packet since the last ACK was sent, used to calculate the moment
    /// upon which `max_ack_delay` elapses
    earliest_ack_eliciting_since_last_ack_sent: Option<Instant>,
    /// The packet number ranges of ack-eliciting packets the peer hasn't confirmed receipt of ACKs
    /// for
    ranges: ArrayRangeSet,
    /// The packet with the largest packet number, and the time upon which it was received (used to
    /// calculate ACK delay in [`PendingAcks::ack_delay`])
    largest_packet: Option<(u64, Instant)>,
    /// The ack-eliciting packet we have received with the largest packet number
    largest_ack_eliciting_packet: Option<u64>,
    /// The largest acknowledged packet number sent in an ACK frame
    largest_acked: Option<u64>,
}

impl PendingAcks {
    fn new() -> Self {
        Self {
            immediate_ack_required: false,
            ack_eliciting_since_last_ack_sent: 0,
            non_ack_eliciting_since_last_ack_sent: 0,
            ack_eliciting_threshold: 1,
            reordering_threshold: 1,
            earliest_ack_eliciting_since_last_ack_sent: None,
            ranges: ArrayRangeSet::default(),
            largest_packet: None,
            largest_ack_eliciting_packet: None,
            largest_acked: None,
        }
    }

    pub(super) fn set_ack_frequency_params(&mut self, frame: &frame::AckFrequency) {
        self.ack_eliciting_threshold = frame.ack_eliciting_threshold.into_inner();
        self.reordering_threshold = frame.reordering_threshold.into_inner();
    }

    pub(super) fn set_immediate_ack_required(&mut self) {
        self.immediate_ack_required = true;
    }

    pub(super) fn on_max_ack_delay_timeout(&mut self) {
        self.immediate_ack_required = self.ack_eliciting_since_last_ack_sent > 0;
    }

    pub(super) fn max_ack_delay_timeout(&self, max_ack_delay: Duration) -> Option<Instant> {
        self.earliest_ack_eliciting_since_last_ack_sent
            .map(|earliest_unacked| earliest_unacked + max_ack_delay)
    }

    /// Whether any ACK frames can be sent even if doing so requires a dedicated packet
    pub(super) fn can_send(&self) -> bool {
        self.immediate_ack_required && !self.ranges.is_empty()
    }

    /// Whether any ACK frames can be sent in data-initiated packets
    pub(super) fn can_send_with_other_frames(&self) -> bool {
        !self.ranges.is_empty()
    }

    /// Returns the delay since the packet with the largest packet number was received
    pub(super) fn ack_delay(&self, now: Instant) -> Duration {
        self.largest_packet
            .map_or(Duration::default(), |(_, received)| now - received)
    }

    /// Handle receipt of a new packet
    ///
    /// Returns true if the max ack delay timer should be armed
    pub(super) fn packet_received(
        &mut self,
        now: Instant,
        packet_number: u64,
        ack_eliciting: bool,
        dedup: &Dedup,
    ) -> bool {
        if !ack_eliciting {
            self.non_ack_eliciting_since_last_ack_sent += 1;
            return false;
        }

        let prev_largest_ack_eliciting = self.largest_ack_eliciting_packet.unwrap_or(0);

        // Track largest ack-eliciting packet
        self.largest_ack_eliciting_packet = self
            .largest_ack_eliciting_packet
            .map(|pn| pn.max(packet_number))
            .or(Some(packet_number));

        // Handle ack_eliciting_threshold
        self.ack_eliciting_since_last_ack_sent += 1;
        self.immediate_ack_required |=
            self.ack_eliciting_since_last_ack_sent > self.ack_eliciting_threshold;

        // Handle out-of-order packets
        self.immediate_ack_required |=
            self.is_out_of_order(packet_number, prev_largest_ack_eliciting, dedup);

        // Arm max_ack_delay timer if necessary
        if self.earliest_ack_eliciting_since_last_ack_sent.is_none() && !self.can_send() {
            self.earliest_ack_eliciting_since_last_ack_sent = Some(now);
            return true;
        }

        false
    }

    fn is_out_of_order(
        &self,
        packet_number: u64,
        prev_largest_ack_eliciting: u64,
        dedup: &Dedup,
    ) -> bool {
        match self.reordering_threshold {
            0 => false,
            1 => {
                // From https://www.rfc-editor.org/rfc/rfc9000#section-13.2.1-7
                packet_number < prev_largest_ack_eliciting
                    || dedup.missing_in_interval(prev_largest_ack_eliciting, packet_number)
            }
            _ => {
                // From acknowledgement frequency draft, section 6.1: send an ACK immediately if
                // doing so would cause the sender to detect a new packet loss
                let Some((largest_acked, largest_unacked)) =
                    self.largest_acked.zip(self.largest_ack_eliciting_packet)
                else {
                    return false;
                };
                if self.reordering_threshold > largest_acked {
                    return false;
                }
                // The largest packet number that could be declared lost without a new ACK being
                // sent
                let largest_reported = largest_acked - self.reordering_threshold + 1;
                let Some(smallest_missing_unreported) =
                    dedup.smallest_missing_in_interval(largest_reported, largest_unacked)
                else {
                    return false;
                };
                largest_unacked - smallest_missing_unreported >= self.reordering_threshold
            }
        }
    }

    /// Should be called whenever ACKs have been sent
    ///
    /// This will suppress sending further ACKs until additional ACK eliciting frames arrive
    pub(super) fn acks_sent(&mut self) {
        // It is possible (though unlikely) that the ACKs we just sent do not cover all the
        // ACK-eliciting packets we have received (e.g. if there is not enough room in the packet to
        // fit all the ranges). To keep things simple, however, we assume they do. If there are
        // indeed some ACKs that weren't covered, the packets might be ACKed later anyway, because
        // they are still contained in `self.ranges`. If we somehow fail to send the ACKs at a later
        // moment, the peer will assume the packets got lost and will retransmit their frames in a
        // new packet, which is suboptimal, because we already received them. Our assumption here is
        // that simplicity results in code that is more performant, even in the presence of
        // occasional redundant retransmits.
        self.immediate_ack_required = false;
        self.ack_eliciting_since_last_ack_sent = 0;
        self.non_ack_eliciting_since_last_ack_sent = 0;
        self.earliest_ack_eliciting_since_last_ack_sent = None;
        self.largest_acked = self.largest_ack_eliciting_packet;
    }

    /// Insert one packet that needs to be acknowledged
    pub(super) fn insert_one(&mut self, packet: u64, now: Instant) {
        self.ranges.insert_one(packet);

        if self.largest_packet.is_none_or(|(pn, _)| packet > pn) {
            self.largest_packet = Some((packet, now));
        }

        if self.ranges.len() > MAX_ACK_BLOCKS {
            self.ranges.pop_min();
        }
    }

    /// Remove ACKs of packets numbered at or below `max` from the set of pending ACKs
    pub(super) fn subtract_below(&mut self, max: u64) {
        self.ranges.remove(0..(max + 1));
    }

    /// Returns the set of currently pending ACK ranges
    pub(super) fn ranges(&self) -> &ArrayRangeSet {
        &self.ranges
    }

    /// Queue an ACK if a significant number of non-ACK-eliciting packets have not yet been
    /// acknowledged
    ///
    /// Should be called immediately before a non-probing packet is composed, when we've already
    /// committed to sending a packet regardless.
    pub(super) fn maybe_ack_non_eliciting(&mut self) {
        // If we're going to send a packet anyway, and we've received a significant number of
        // non-ACK-eliciting packets, then include an ACK to help the peer perform timely loss
        // detection even if they're not sending any ACK-eliciting packets themselves. Exact
        // threshold chosen somewhat arbitrarily.
        const LAZY_ACK_THRESHOLD: u64 = 10;
        if self.non_ack_eliciting_since_last_ack_sent > LAZY_ACK_THRESHOLD {
            self.immediate_ack_required = true;
        }
    }
}

/// Helper for mitigating [optimistic ACK attacks]
///
/// A malicious peer could prompt the local application to begin a large data transfer, and then
/// send ACKs without first waiting for data to be received. This could defeat congestion control,
/// allowing the connection to consume disproportionate resources. We therefore occasionally skip
/// packet numbers, and classify any ACK referencing a skipped packet number as a transport error.
///
/// Skipped packet numbers occur only in the application data space (where costly transfers might
/// take place) and are distributed exponentially to reflect the reduced likelihood and impact of
/// bad behavior from a peer that has been well-behaved for an extended period.
///
/// ACKs for packet numbers that have not yet been allocated are also a transport error, but an
/// attacker with knowledge of the congestion control algorithm in use could time falsified ACKs to
/// arrive after the packets they reference are sent.
///
/// [optimistic ACK attacks]: https://www.rfc-editor.org/rfc/rfc9000.html#name-optimistic-ack-attack
pub(super) struct PacketNumberFilter {
    /// Next outgoing packet number to skip
    next_skipped_packet_number: u64,
    /// Most recently skipped packet number
    prev_skipped_packet_number: Option<u64>,
    /// Next packet number to skip is randomly selected from 2^n..2^n+1
    exponent: u32,
}

impl PacketNumberFilter {
    pub(super) fn new(rng: &mut (impl Rng + ?Sized)) -> Self {
        // First skipped PN is in 0..64
        let exponent = 6;
        Self {
            next_skipped_packet_number: rng.random_range(0..2u64.saturating_pow(exponent)),
            prev_skipped_packet_number: None,
            exponent,
        }
    }

    #[cfg(test)]
    pub(super) fn disabled() -> Self {
        Self {
            next_skipped_packet_number: u64::MAX,
            prev_skipped_packet_number: None,
            exponent: u32::MAX,
        }
    }

    pub(super) fn peek(&self, space: &PacketSpace) -> u64 {
        let n = space.next_packet_number;
        if n != self.next_skipped_packet_number {
            return n;
        }
        n + 1
    }

    pub(super) fn allocate(
        &mut self,
        rng: &mut (impl Rng + ?Sized),
        space: &mut PacketSpace,
    ) -> u64 {
        let n = space.get_tx_number();
        if n != self.next_skipped_packet_number {
            return n;
        }

        trace!("skipping pn {n}");
        // Skip this packet number, and choose the next one to skip
        self.prev_skipped_packet_number = Some(self.next_skipped_packet_number);
        let next_exponent = self.exponent.saturating_add(1);
        self.next_skipped_packet_number = rng
            .random_range(2u64.saturating_pow(self.exponent)..2u64.saturating_pow(next_exponent));
        self.exponent = next_exponent;

        space.get_tx_number()
    }

    pub(super) fn check_ack(
        &self,
        space_id: SpaceId,
        range: std::ops::RangeInclusive<u64>,
    ) -> Result<(), TransportError> {
        if space_id == SpaceId::Data
            && self
                .prev_skipped_packet_number
                .is_some_and(|x| range.contains(&x))
        {
            return Err(TransportError::PROTOCOL_VIOLATION("unsent packet acked"));
        }
        Ok(())
    }
}

/// Ensures we can always fit all our ACKs in a single minimum-MTU packet with room to spare
const MAX_ACK_BLOCKS: usize = 64;

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn sanity() {
        let mut dedup = Dedup::new();
        assert!(!dedup.insert(0));
        assert_eq!(dedup.next, 1);
        assert_eq!(dedup.window[0], 0b1);
        assert!(dedup.insert(0));
        assert_eq!(dedup.next, 1);
        assert_eq!(dedup.window[0], 0b1);
        assert!(!dedup.insert(1));
        assert_eq!(dedup.next, 2);
        assert_eq!(dedup.window[0], 0b11);
        assert!(!dedup.insert(2));
        assert_eq!(dedup.next, 3);
        assert_eq!(dedup.window[0], 0b111);
        assert!(!dedup.insert(4));
        assert_eq!(dedup.next, 5);
        assert_eq!(dedup.window[0], 0b11110);
        assert!(!dedup.insert(7));
        assert_eq!(dedup.next, 8);
        assert_eq!(dedup.window[0], 0b1111_0100);
        assert!(dedup.insert(4));
        assert!(!dedup.insert(3));
        assert_eq!(dedup.next, 8);
        assert_eq!(dedup.window[0], 0b1111_1100);
        assert!(!dedup.insert(6));
        assert_eq!(dedup.next, 8);
        assert_eq!(dedup.window[0], 0b1111_1101);
        assert!(!dedup.insert(5));
        assert_eq!(dedup.next, 8);
        assert_eq!(dedup.window[0], 0b1111_1111);
    }

    #[test]
    fn happypath() {
        let mut dedup = Dedup::new();
        for i in 0..(2 * WINDOW_SIZE) {
            assert!(!dedup.insert(i));
            for j in 0..=i {
                assert!(dedup.insert(j));
            }
        }
    }

    #[test]
    fn jump() {
        let mut dedup = Dedup::new();
        dedup.insert(2 * WINDOW_SIZE);
        assert!(dedup.insert(WINDOW_SIZE));
        assert_eq!(dedup.next, 2 * WINDOW_SIZE + 1);
        assert_eq!(dedup.window, [0; WINDOW_WORDS]);
        assert!(!dedup.insert(WINDOW_SIZE + 1));
        assert_eq!(dedup.next, 2 * WINDOW_SIZE + 1);
        assert_eq!(dedup.window[WINDOW_WORDS - 1], 1 << 127);
    }

    #[test]
    fn dedup_has_missing() {
        let mut dedup = Dedup::new();

        dedup.insert(0);
        assert!(!dedup.missing_in_interval(0, 0));

        dedup.insert(1);
        assert!(!dedup.missing_in_interval(0, 1));

        dedup.insert(3);
        assert!(dedup.missing_in_interval(1, 3));

        dedup.insert(4);
        assert!(!dedup.missing_in_interval(3, 4));
        assert!(dedup.missing_in_interval(0, 4));

        dedup.insert(2);
        assert!(!dedup.missing_in_interval(0, 4));
    }

    #[test]
    fn dedup_outside_of_window_has_missing() {
        let mut dedup = Dedup::new();
        let past_window = BITFIELD_SIZE + 12;
        let jump_to = past_window + 20;

        for i in 0..past_window {
            dedup.insert(i);
        }

        // 0 and 4 are outside of the window
        assert!(!dedup.missing_in_interval(0, 4));
        dedup.insert(jump_to);
        assert!(!dedup.missing_in_interval(0, 4));
        assert!(!dedup.missing_in_interval(0, past_window));
        assert!(dedup.missing_in_interval(0, jump_to));
    }

    #[test]
    fn dedup_smallest_missing() {
        let mut dedup = Dedup::new();

        dedup.insert(0);
        assert_eq!(dedup.smallest_missing_in_interval(0, 0), None);

        dedup.insert(1);
        assert_eq!(dedup.smallest_missing_in_interval(0, 1), None);

        dedup.insert(5);
        dedup.insert(7);
        assert_eq!(dedup.smallest_missing_in_interval(0, 7), Some(2));
        assert_eq!(dedup.smallest_missing_in_interval(5, 7), Some(6));

        dedup.insert(2);
        assert_eq!(dedup.smallest_missing_in_interval(1, 7), Some(3));

        dedup.insert(170);
        dedup.insert(172);
        dedup.insert(300);
        assert_eq!(dedup.smallest_missing_in_interval(170, 172), Some(171));
        assert_eq!(dedup.smallest_missing_in_interval(1, 300), Some(3));

        let high = BITFIELD_SIZE + 372;
        dedup.insert(high);
        assert_eq!(dedup.smallest_missing_in_interval(170, 172), None);
        assert_eq!(dedup.smallest_missing_in_interval(0, high), Some(372));
        assert_eq!(dedup.smallest_missing_in_interval(0, 373), Some(372));
        assert_eq!(dedup.smallest_missing_in_interval(0, 372), None);
    }

    #[test]
    fn dedup_accepts_high_reordering_within_window() {
        let mut dedup = Dedup::new();
        assert!(!dedup.insert(0));
        // A fast-path packet arrives 600 packet numbers ahead of slow-path packets in flight.
        assert!(!dedup.insert(600));
        for pn in 1..600 {
            assert!(!dedup.insert(pn), "pn {pn} falsely marked duplicate");
            assert!(dedup.insert(pn), "replay of pn {pn} not detected");
        }
    }

    #[test]
    fn pending_acks_first_packet_is_not_considered_reordered() {
        let mut acks = PendingAcks::new();
        let mut dedup = Dedup::new();
        dedup.insert(0);
        acks.packet_received(Instant::now(), 0, true, &dedup);
        assert!(!acks.immediate_ack_required);
    }

    #[test]
    fn pending_acks_after_immediate_ack_set() {
        let mut acks = PendingAcks::new();
        let mut dedup = Dedup::new();

        // Receive ack-eliciting packet
        dedup.insert(0);
        let now = Instant::now();
        acks.insert_one(0, now);
        acks.packet_received(now, 0, true, &dedup);

        // Sanity check
        assert!(!acks.ranges.is_empty());
        assert!(!acks.can_send());

        // Can send ACK after max_ack_delay exceeded
        acks.set_immediate_ack_required();
        assert!(acks.can_send());
    }

    #[test]
    fn pending_acks_ack_delay() {
        let mut acks = PendingAcks::new();
        let mut dedup = Dedup::new();

        let t1 = Instant::now();
        let t2 = t1 + Duration::from_millis(2);
        let t3 = t2 + Duration::from_millis(5);
        assert_eq!(acks.ack_delay(t1), Duration::from_millis(0));
        assert_eq!(acks.ack_delay(t2), Duration::from_millis(0));
        assert_eq!(acks.ack_delay(t3), Duration::from_millis(0));

        // In-order packet
        dedup.insert(0);
        acks.insert_one(0, t1);
        acks.packet_received(t1, 0, true, &dedup);
        assert_eq!(acks.ack_delay(t1), Duration::from_millis(0));
        assert_eq!(acks.ack_delay(t2), Duration::from_millis(2));
        assert_eq!(acks.ack_delay(t3), Duration::from_millis(7));

        // Out of order (higher than expected)
        dedup.insert(3);
        acks.insert_one(3, t2);
        acks.packet_received(t2, 3, true, &dedup);
        assert_eq!(acks.ack_delay(t2), Duration::from_millis(0));
        assert_eq!(acks.ack_delay(t3), Duration::from_millis(5));

        // Out of order (lower than expected, so previous instant is kept)
        dedup.insert(2);
        acks.insert_one(2, t3);
        acks.packet_received(t3, 2, true, &dedup);
        assert_eq!(acks.ack_delay(t3), Duration::from_millis(5));
    }

    #[test]
    fn sent_packet_size() {
        // The tracking state of sent packets should be minimal, and not grow
        // over time.
        assert!(std::mem::size_of::<SentPacket>() <= 128);
    }

    fn encode_ack(range: std::ops::Range<u64>) -> frame::Ack {
        let mut set = ArrayRangeSet::new();
        set.insert(range);
        let mut buf = Vec::new();
        frame::Ack::encode(0, &set, None, &mut buf);
        match frame::Iter::new(bytes::Bytes::from(buf))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
        {
            frame::Frame::Ack(ack) => ack,
            other => panic!("expected Ack frame, got {other:?}"),
        }
    }

    #[test]
    fn spurious_ack_of_later_batch_in_same_recovery_does_not_undo_real_loss() {
        let t0 = Instant::now();
        let mut space = PacketSpace::new(t0);
        let max_age = Duration::from_secs(2);

        // Batch A (pn 10..=12, sent at t0 + 10 ms) is genuinely lost and triggers recovery at
        // t0 + 50 ms.
        let batch_a = [
            (10, t0 + Duration::from_millis(10), true),
            (11, t0 + Duration::from_millis(11), true),
            (12, t0 + Duration::from_millis(12), true),
        ];
        space.record_lost_batch(
            t0 + Duration::from_millis(50),
            t0 + Duration::from_millis(12),
            max_age,
            &batch_a,
            true,
        );

        // Batch B (pn 13..=15, sent at t0 + 20 ms <= recovery start t0 + 50 ms) is declared lost
        // while still in the same recovery epoch.
        let batch_b = [
            (13, t0 + Duration::from_millis(18), true),
            (14, t0 + Duration::from_millis(19), true),
            (15, t0 + Duration::from_millis(20), true),
        ];
        space.record_lost_batch(
            t0 + Duration::from_millis(55),
            t0 + Duration::from_millis(20),
            max_age,
            &batch_b,
            true,
        );

        // Batch B is acknowledged in full while Batch A remains unacknowledged: must NOT undo the
        // congestion window reduction caused by Batch A.
        let ack_b = encode_ack(13..16);
        let out_b = space.check_spurious_acks(t0 + Duration::from_millis(65), &ack_b, Some(20), 3);
        assert_eq!(out_b.count, 3);
        assert!(
            !out_b.undo_congestion,
            "spurious ACK of Batch B must not undo real loss of Batch A in the same recovery"
        );

        // If Batch A also turns out to have been delayed rather than lost, all 6 packets of the
        // recovery epoch are now accounted for and undo is permitted.
        let ack_a = encode_ack(10..16);
        let out_a = space.check_spurious_acks(t0 + Duration::from_millis(75), &ack_a, Some(20), 3);
        assert_eq!(out_a.count, 3);
        assert!(out_a.undo_congestion);

        // Eviction poisoning check: Batch C (real loss) expires before Batch D (spurious in same
        // recovery) is acknowledged; Batch D must still not trigger undo.
        let t1 = t0 + Duration::from_secs(5);
        space.record_lost_batch(
            t1 + Duration::from_millis(50),
            t1 + Duration::from_millis(10),
            Duration::from_millis(100),
            &[(30, t1 + Duration::from_millis(10), true)],
            true,
        );
        space.record_lost_batch(
            t1 + Duration::from_millis(200),
            t1 + Duration::from_millis(20),
            Duration::from_millis(100),
            &[(31, t1 + Duration::from_millis(20), true)],
            true,
        );
        let ack_d = encode_ack(31..32);
        let out_d = space.check_spurious_acks(t1 + Duration::from_millis(210), &ack_d, Some(35), 3);
        assert_eq!(out_d.count, 1);
        assert!(
            !out_d.undo_congestion,
            "evicted unacknowledged packet in the same recovery must poison spurious undo"
        );
    }

    #[test]
    fn low_rtt_3_percent_reordering_retains_adaptive_threshold() {
        let mut space = PacketSpace::new(Instant::now());
        let srtt = Duration::from_micros(1160); // 1.16 ms cross-DC link
        let reorder_rtt = Duration::from_millis(12); // > 4 * srtt (4.64 ms), within queue jitter

        // Simulate 2,000 packets with ~3.13% reordering (1 out-of-order packet every 32 packets).
        for round in 0..64 {
            space.record_reordering(24, reorder_rtt, 3, false);
            // 32..48 consecutive in-order packets arrive before the next reordered packet.
            let in_order = if round % 2 == 0 { 32 } else { 48 };
            space.on_in_order_acks(in_order, srtt, 3);
            assert!(
                space.effective_packet_threshold(3) >= 32,
                "round {round}: low-RTT link must not clear adaptive reordering threshold every 32 packets, got {}",
                space.effective_packet_threshold(3)
            );
        }

        // Once reordering genuinely stops for sustained in-order windows, threshold decays cleanly.
        for _ in 0..32 {
            space.on_in_order_acks(REORDER_DECAY_MIN_PACKETS, srtt, 3);
        }
        assert_eq!(space.effective_packet_threshold(3), 3);
        assert!(!space.has_reordering());

        // A dual-path switch from 52 ms back to 0.85 ms (> srtt + 20 ms) still fast-decays after
        // 256 consecutive in-order packets per step.
        let short_srtt = Duration::from_micros(850);
        space.record_reordering(96, Duration::from_millis(52), 3, false);
        let initial = space.effective_packet_threshold(3);
        assert!(initial >= 144);
        space.on_in_order_acks(REORDER_DECAY_MIN_PACKETS, short_srtt, 3);
        assert_eq!(space.effective_packet_threshold(3), initial / 2);
    }
}
