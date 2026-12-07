use std::any::Any;
use std::fmt::Debug;
use std::sync::Arc;

use rand::{RngExt, SeedableRng};
use rand_pcg::Pcg32;

use crate::congestion::ControllerMetrics;
use crate::congestion::bbr::bw_estimation::BandwidthEstimation;
use crate::congestion::bbr::min_max::MinMax;
use crate::connection::RttEstimator;
use crate::{Duration, Instant};

use super::{BASE_DATAGRAM_SIZE, Controller, ControllerFactory, SpaceId};

mod bw_estimation;
mod min_max;

/// Experimental! Use at your own risk.
///
/// Aims for reduced buffer bloat and improved performance over high bandwidth-delay product networks.
/// Based on google's quiche implementation <https://source.chromium.org/chromium/chromium/src/+/master:net/third_party/quiche/src/quic/core/congestion_control/bbr_sender.cc>
/// of BBR <https://datatracker.ietf.org/doc/html/draft-cardwell-iccrg-bbr-congestion-control>.
/// More discussion and links at <https://groups.google.com/g/bbr-dev>.
#[derive(Debug, Clone)]
pub struct Bbr {
    config: Arc<BbrConfig>,
    current_mtu: u64,
    max_bandwidth: BandwidthEstimation,
    acked_bytes: u64,
    mode: Mode,
    loss_state: LossState,
    is_at_full_bandwidth: bool,
    pacing_gain: f32,
    high_gain: f32,
    drain_gain: f32,
    cwnd_gain: f32,
    high_cwnd_gain: f32,
    last_cycle_start: Option<Instant>,
    current_cycle_offset: u8,
    init_cwnd: u64,
    min_cwnd: u64,
    prev_in_flight_count: u64,
    exit_probe_rtt_at: Option<Instant>,
    min_rtt: Duration,
    /// When `min_rtt` was last set: it expires `MIN_RTT_EXPIRY` later.
    min_rtt_timestamp: Option<Instant>,
    /// The lowest RTT sample of the ACKs being processed.
    ack_min_rtt: Option<Duration>,
    /// Packet-weighted EWMA RTT in the Data space, used to detect bimodal dual-path routing.
    smoothed_rtt: Option<Duration>,
    /// Windowed minimum RTT of packets acknowledged out of order behind faster packets, paired
    /// with the timestamp when it was set.
    reordered_min_rtt: Option<(Duration, Instant)>,
    /// Lowest RTT among out-of-order packets in the ACK batch currently being processed.
    ack_reordered_min_rtt: Option<Duration>,
    /// Consecutive non-reordered Data packets acknowledged since the last out-of-order packet.
    in_order_packets_since_reorder: u64,
    /// Consecutive in-order Data packets whose RTT is less than half of `reordered_min_rtt`,
    /// detecting an immediate route switch to a shorter path before pacing can overfill queues.
    short_in_order_streak: u8,
    /// Packets and timestamp since the most recent bimodal path sample (either a near-`min_rtt`
    /// packet or an overtaken packet whose RTT is at least `4/3` of the in-order packet that
    /// overtook it). Distinguishes asymmetric dual-path routing (even under shared bottleneck
    /// queueing) from single-path bufferbloat with minor reordering.
    fast_outlier_age: Option<(u64, Instant)>,
    /// RTT of the most recent packet that advanced `max_acked_packet_number`, compared against
    /// subsequently acknowledged overtaken packets so shared upstream queueing cancels out.
    last_in_order_rtt: Option<Duration>,
    exiting_quiescence: bool,
    pacing_rate: u64,
    max_acked_packet_number: u64,
    max_sent_packet_number: u64,
    cwnd: u64,
    prior_recovery: Option<PriorRecovery>,
    ecn_recovery_start: Option<Instant>,
    has_persistent_congestion_reset: bool,
    current_round_trip_end_packet_number: u64,
    round_start_acked: u64,
    round_start_in_flight: u64,
    round_count: u64,
    bw_at_last_round: u64,
    round_wo_bw_gain: u64,
    ack_aggregation: AckAggregationState,
    random_number_generator: Pcg32,
}

impl Bbr {
    /// Construct a state using the given `config` and current time `now`
    pub fn new(config: Arc<BbrConfig>, current_mtu: u16) -> Self {
        let min_cwnd = calculate_min_window(current_mtu as u64);
        let initial_window = config.initial_window.max(min_cwnd);
        Self {
            config,
            current_mtu: current_mtu as u64,
            max_bandwidth: BandwidthEstimation::default(),
            acked_bytes: 0,
            mode: Mode::Startup,
            loss_state: Default::default(),
            is_at_full_bandwidth: false,
            pacing_gain: K_DEFAULT_HIGH_GAIN,
            high_gain: K_DEFAULT_HIGH_GAIN,
            drain_gain: 1.0 / K_DEFAULT_HIGH_GAIN,
            cwnd_gain: K_DEFAULT_HIGH_GAIN,
            high_cwnd_gain: K_DEFAULT_HIGH_GAIN,
            last_cycle_start: None,
            current_cycle_offset: 0,
            init_cwnd: initial_window,
            min_cwnd,
            prev_in_flight_count: 0,
            exit_probe_rtt_at: None,
            min_rtt: Default::default(),
            min_rtt_timestamp: None,
            ack_min_rtt: None,
            smoothed_rtt: None,
            reordered_min_rtt: None,
            ack_reordered_min_rtt: None,
            in_order_packets_since_reorder: 0,
            short_in_order_streak: 0,
            fast_outlier_age: None,
            last_in_order_rtt: None,
            exiting_quiescence: false,
            pacing_rate: 0,
            max_acked_packet_number: 0,
            max_sent_packet_number: 0,
            cwnd: initial_window,
            prior_recovery: None,
            ecn_recovery_start: None,
            has_persistent_congestion_reset: false,
            current_round_trip_end_packet_number: 0,
            round_start_acked: 0,
            round_start_in_flight: 0,
            round_count: 0,
            bw_at_last_round: 0,
            round_wo_bw_gain: 0,
            ack_aggregation: AckAggregationState::default(),
            random_number_generator: Pcg32::from_rng(&mut rand::rng()),
        }
    }

    fn enter_startup_mode(&mut self) {
        self.mode = Mode::Startup;
        self.pacing_gain = self.high_gain;
        self.cwnd_gain = self.high_cwnd_gain;
    }

    fn enter_probe_bandwidth_mode(&mut self, now: Instant) {
        self.mode = Mode::ProbeBw;
        self.cwnd_gain = K_DERIVED_HIGH_CWNDGAIN;
        self.last_cycle_start = Some(now);
        // Pick a random offset for the gain cycle out of {0, 2..7} range. 1 is
        // excluded because in that case increased gain and decreased gain would not
        // follow each other.
        let mut rand_index = self
            .random_number_generator
            .random_range(0..K_PACING_GAIN.len() as u8 - 1);
        if rand_index >= 1 {
            rand_index += 1;
        }
        self.current_cycle_offset = rand_index;
        self.pacing_gain = K_PACING_GAIN[rand_index as usize];
    }

    fn update_gain_cycle_phase(&mut self, now: Instant, in_flight: u64, app_limited: bool) {
        // In most cases, the cycle is advanced after an RTT passes.
        let effective_rtt = self.effective_min_rtt();
        let cycle_elapsed = self
            .last_cycle_start
            .map(|last_cycle_start| now.saturating_duration_since(last_cycle_start));
        let mut should_advance_gain_cycling =
            cycle_elapsed.is_some_and(|elapsed| elapsed > effective_rtt);
        // If the pacing gain is above 1.0, the connection is trying to probe the
        // bandwidth by increasing the number of bytes in flight to at least
        // pacing_gain * BDP.  Make sure that it actually reaches the target, as
        // long as there are no losses suggesting that the buffers are not able to
        // hold that much, and the sender is neither app-limited nor stalled past
        // two RTTs without reaching `probe_target`. Cap at `cwnd - current_mtu`
        // because `poll_transmit` blocks once `in_flight + segment_size >= window`.
        let probe_target = self
            .bdp_cwnd(self.pacing_gain)
            .min(self.cwnd.saturating_sub(self.current_mtu));
        if self.pacing_gain > 1.0
            && !app_limited
            && !self.loss_state.has_losses()
            && self.prev_in_flight_count < probe_target
            && cycle_elapsed.is_none_or(|elapsed| elapsed <= 2 * effective_rtt)
        {
            should_advance_gain_cycling = false;
        }

        // If pacing gain is below 1.0, the connection is trying to drain the extra
        // queue which could have been incurred by probing prior to it.  If the
        // number of bytes in flight falls down to the estimated BDP value earlier,
        // conclude that the queue has been successfully drained and exit this cycle
        // early.
        if self.pacing_gain < 1.0 && in_flight <= self.get_target_cwnd(1.0) {
            should_advance_gain_cycling = true;
        }

        if should_advance_gain_cycling {
            self.current_cycle_offset = (self.current_cycle_offset + 1) % K_PACING_GAIN.len() as u8;
            self.last_cycle_start = Some(now);
            // Stay in low gain mode until the target BDP is hit.  Low gain mode
            // will be exited immediately when the target BDP is achieved.
            if DRAIN_TO_TARGET
                && self.pacing_gain < 1.0
                && (K_PACING_GAIN[self.current_cycle_offset as usize] - 1.0).abs() < f32::EPSILON
                && in_flight > self.get_target_cwnd(1.0)
            {
                return;
            }
            self.pacing_gain = K_PACING_GAIN[self.current_cycle_offset as usize];
        }
    }

    fn maybe_exit_startup_or_drain(&mut self, now: Instant, in_flight: u64) {
        if self.mode == Mode::Startup && self.is_at_full_bandwidth {
            self.mode = Mode::Drain;
            self.pacing_gain = self.drain_gain;
            self.cwnd_gain = self.high_cwnd_gain;
        }
        if self.mode == Mode::Drain && in_flight <= self.get_target_cwnd(1.0) {
            self.enter_probe_bandwidth_mode(now);
        }
    }

    fn is_min_rtt_expired(&self, now: Instant) -> bool {
        self.min_rtt_timestamp
            .is_some_and(|stamp| now.saturating_duration_since(stamp) > MIN_RTT_EXPIRY)
    }

    fn maybe_enter_or_exit_probe_rtt(
        &mut self,
        now: Instant,
        is_round_start: bool,
        bytes_in_flight: u64,
        min_rtt_expired: bool,
    ) {
        if min_rtt_expired && !self.exiting_quiescence && self.mode != Mode::ProbeRtt {
            self.mode = Mode::ProbeRtt;
            self.pacing_gain = 1.0;
            // Do not decide on the time to exit ProbeRtt until the
            // |bytes_in_flight| is at the target small value.
            self.exit_probe_rtt_at = None;
        }

        if self.mode == Mode::ProbeRtt {
            match self.exit_probe_rtt_at {
                None => {
                    // If the window has reached the appropriate size, schedule exiting
                    // ProbeRtt.  The CWND during ProbeRtt is
                    // kMinimumCongestionWindow, but we allow an extra packet since QUIC
                    // checks CWND before sending a packet.
                    if bytes_in_flight < self.get_probe_rtt_cwnd() + self.current_mtu {
                        const K_PROBE_RTT_TIME: Duration = Duration::from_millis(200);
                        self.exit_probe_rtt_at = Some(now + K_PROBE_RTT_TIME);
                    }
                }
                Some(exit_time) if is_round_start && now >= exit_time => {
                    // ProbeRtt measured the minimum afresh.
                    self.min_rtt_timestamp = Some(now);
                    if !self.is_at_full_bandwidth {
                        self.enter_startup_mode();
                    } else {
                        self.enter_probe_bandwidth_mode(now);
                    }
                }
                Some(_) => {}
            }
        }

        self.exiting_quiescence = false;
    }

    /// Propagation RTT used to size the BDP target and gain cycles.
    ///
    /// On asymmetric dual-path routes where a small fraction of packets traverse a much shorter
    /// path than the primary path, `min_rtt` tracks the fast outlier while most packets experience
    /// the slower path's delay and arrive reordered. When active packet reordering is observed and
    /// `smoothed_rtt` exceeds `DUAL_PATH_RTT_RATIO * min_rtt`, use the windowed minimum RTT of
    /// overtaken packets (capped by `smoothed_rtt` so rare slow stragglers cannot inflate the
    /// window, and cleared as soon as reordering stops or `smoothed_rtt` converges to a shorter
    /// route).
    fn effective_min_rtt(&self) -> Duration {
        if self.fast_outlier_age.is_some() {
            if let (Some((reordered_min, _)), Some(srtt)) =
                (self.reordered_min_rtt, self.smoothed_rtt)
            {
                if srtt > DUAL_PATH_RTT_RATIO * self.min_rtt {
                    return self.min_rtt.max(reordered_min.min(srtt));
                }
            }
        }
        self.min_rtt
    }

    fn bdp_rtt(&self) -> Duration {
        self.effective_min_rtt().max(MIN_BDP_RTT)
    }

    fn bdp_cwnd(&self, gain: f32) -> u64 {
        let bw = self.max_bandwidth.get_estimate();
        let bdp = self.bdp_rtt().as_micros() as u64 * bw;
        let bdpf = bdp as f64;
        ((gain as f64 * bdpf) / 1_000_000f64) as u64
    }

    fn effective_min_cwnd(&self) -> u64 {
        if self.mode == Mode::ProbeBw && self.pacing_gain > 1.0 {
            ((self.min_cwnd as f64 * self.pacing_gain as f64).ceil() as u64)
                .max(self.min_cwnd + 2 * self.current_mtu)
        } else {
            self.min_cwnd
        }
    }

    fn get_target_cwnd(&self, gain: f32) -> u64 {
        let cwnd = self.bdp_cwnd(gain);
        // BDP estimate will be zero if no bandwidth samples are available yet.
        if cwnd == 0 {
            if self.has_persistent_congestion_reset {
                return self.min_cwnd;
            }
            return self.init_cwnd;
        }
        cwnd.max(self.min_cwnd)
    }

    fn get_probe_rtt_cwnd(&self) -> u64 {
        const K_MODERATE_PROBE_RTT_MULTIPLIER: f32 = 0.75;
        const PROBE_RTT_MIN_WINDOW_PACKETS: u64 = 4;
        let probe_min = PROBE_RTT_MIN_WINDOW_PACKETS * self.current_mtu;
        if PROBE_RTT_BASED_ON_BDP {
            let cwnd = self.bdp_cwnd(K_MODERATE_PROBE_RTT_MULTIPLIER);
            if cwnd > 0 {
                return cwnd.max(probe_min);
            }
        }
        probe_min
    }

    fn calculate_pacing_rate(&mut self, app_limited: bool) {
        let bw = self.max_bandwidth.get_estimate();
        if bw == 0 {
            return;
        }
        let target_rate = (bw as f64 * self.pacing_gain as f64) as u64;
        if self.is_at_full_bandwidth {
            self.pacing_rate = target_rate;
            return;
        }

        if self.pacing_rate == 0 {
            if !app_limited {
                self.pacing_rate = target_rate;
            }
            return;
        }

        // Do not decrease the pacing rate during startup.
        if self.pacing_rate < target_rate {
            self.pacing_rate = target_rate;
        }
    }

    fn in_ecn_recovery(&self, sent: Instant) -> bool {
        self.ecn_recovery_start
            .is_some_and(|recovery_start| sent <= recovery_start)
    }

    fn calculate_cwnd(&mut self, bytes_acked: u64, excess_acked: u64) {
        if self.mode == Mode::ProbeRtt {
            return;
        }
        let min_cwnd = self.effective_min_cwnd();
        let mut target_window = self.get_target_cwnd(self.cwnd_gain).max(min_cwnd);
        if self.is_at_full_bandwidth {
            // Add the max recently measured ack aggregation to CWND.
            target_window += self.ack_aggregation.max_ack_height.get();
        } else {
            // Add the most recent excess acked.  Because CWND never decreases in
            // STARTUP, this will automatically create a very localized max filter.
            target_window += excess_acked;
        }
        if self.ecn_recovery_start.is_some() {
            self.cwnd = self.cwnd.min(target_window).max(min_cwnd);
            return;
        }
        // Instead of immediately setting the target CWND as the new one, BBR grows
        // the CWND towards |target_window| by only increasing it |bytes_acked| at a
        // time.
        if self.is_at_full_bandwidth {
            self.cwnd = target_window.min(self.cwnd + bytes_acked);
        } else if (self.cwnd < target_window)
            || (!self.has_persistent_congestion_reset && self.acked_bytes < self.init_cwnd)
        {
            // If the connection is not yet out of startup phase, do not decrease
            // the window.
            self.cwnd += bytes_acked;
        }

        // Enforce the limits on the congestion window.
        if self.cwnd < min_cwnd {
            self.cwnd = min_cwnd;
        }
    }

    /// <https://datatracker.ietf.org/doc/html/draft-cardwell-iccrg-bbr-congestion-control#section-4.3.2.2>
    fn check_if_full_bw_reached(&mut self, app_limited: bool) {
        if app_limited {
            return;
        }
        let target = (self.bw_at_last_round as f64 * K_STARTUP_GROWTH_TARGET as f64) as u64;
        let bw = self.max_bandwidth.get_estimate();
        if bw >= target {
            self.bw_at_last_round = bw;
            self.round_wo_bw_gain = 0;
            self.ack_aggregation.max_ack_height.reset();
            return;
        }

        self.round_wo_bw_gain += 1;
        if self.round_wo_bw_gain >= K_ROUND_TRIPS_WITHOUT_GROWTH_BEFORE_EXITING_STARTUP as u64 {
            self.is_at_full_bandwidth = true;
        }
    }
}

impl Controller for Bbr {
    fn on_sent(&mut self, _now: Instant, _bytes: u64, last_packet_number: u64) {
        self.max_sent_packet_number = last_packet_number;
    }

    fn on_packet_sent(&mut self, now: Instant, _bytes: u16, packet_number: u64, space: SpaceId) {
        self.max_bandwidth.on_packet_sent(now, packet_number, space);
    }

    fn on_packets_flushed(
        &mut self,
        now: Instant,
        first_packet_number: u64,
        other_in_flight: u64,
        flushed_bytes: u64,
    ) {
        self.max_bandwidth.on_packets_flushed(
            now,
            first_packet_number,
            other_in_flight,
            flushed_bytes,
        );
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        pn: u64,
        space: SpaceId,
        _app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.max_bandwidth.on_ack(now, bytes, pn, space);
        self.acked_bytes += bytes;
        if self
            .ecn_recovery_start
            .is_some_and(|recovery_start| sent > recovery_start)
        {
            self.ecn_recovery_start = None;
        }
        let sample = rtt.latest();
        self.ack_min_rtt = Some(self.ack_min_rtt.map_or(sample, |min| min.min(sample)));
        if space == SpaceId::Data {
            let pkt_rtt = if pn < self.max_acked_packet_number {
                let raw = now.saturating_duration_since(sent);
                if raw.is_zero() { sample } else { raw }
            } else {
                sample
            };
            self.smoothed_rtt = Some(match self.smoothed_rtt {
                None => pkt_rtt,
                Some(srtt) => (15 * srtt + pkt_rtt) / 16,
            });
            let current_min = if self.min_rtt.is_zero() {
                pkt_rtt
            } else {
                self.min_rtt.min(pkt_rtt)
            };
            let is_reordered = pn + REORDER_GAP_MIN <= self.max_acked_packet_number;
            let is_bimodal_reordered = is_reordered
                && self
                    .last_in_order_rtt
                    .is_some_and(|in_order_rtt| pkt_rtt * 3 >= in_order_rtt * 4);
            if (!current_min.is_zero() && pkt_rtt <= 2 * current_min) || is_bimodal_reordered {
                self.fast_outlier_age = Some((0, now));
            } else if let Some((count, ts)) = self.fast_outlier_age {
                let next_count = count + 1;
                let window_rtt = self
                    .smoothed_rtt
                    .unwrap_or(pkt_rtt)
                    .max(self.reordered_min_rtt.map_or(Duration::ZERO, |(m, _)| m));
                if next_count > FAST_OUTLIER_WINDOW_PACKETS
                    || now.saturating_duration_since(ts) > 2 * window_rtt
                {
                    self.fast_outlier_age = None;
                } else {
                    self.fast_outlier_age = Some((next_count, ts));
                }
            }
            if pn >= self.max_acked_packet_number {
                self.last_in_order_rtt = Some(pkt_rtt);
            }
            if is_reordered {
                if is_bimodal_reordered {
                    self.ack_reordered_min_rtt = Some(
                        self.ack_reordered_min_rtt
                            .map_or(pkt_rtt, |min| min.min(pkt_rtt)),
                    );
                }
                self.in_order_packets_since_reorder = 0;
                self.short_in_order_streak = 0;
            } else {
                self.in_order_packets_since_reorder =
                    self.in_order_packets_since_reorder.saturating_add(1);
                if self
                    .reordered_min_rtt
                    .is_some_and(|(reordered_min, _)| pkt_rtt * 2 < reordered_min)
                {
                    self.short_in_order_streak = self.short_in_order_streak.saturating_add(1);
                    if self.short_in_order_streak >= SHORT_ROUTE_STREAK_RESET {
                        self.reordered_min_rtt = None;
                        self.fast_outlier_age = None;
                        self.smoothed_rtt = Some(pkt_rtt);
                        self.short_in_order_streak = 0;
                        let target = self
                            .get_target_cwnd(self.cwnd_gain)
                            .saturating_add(self.ack_aggregation.max_ack_height.get());
                        self.cwnd = self.cwnd.min(target.max(self.min_cwnd));
                    }
                } else {
                    self.short_in_order_streak = 0;
                }
                if self.in_order_packets_since_reorder >= REORDER_DECAY_PACKETS {
                    self.reordered_min_rtt = None;
                    self.fast_outlier_age = None;
                    self.short_in_order_streak = 0;
                }
            }
        }
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
        space: SpaceId,
    ) {
        let bytes_acked = self.max_bandwidth.bytes_acked_this_window();
        let excess_acked = self.ack_aggregation.update_ack_aggregation_bytes(
            bytes_acked,
            now,
            self.round_count,
            self.max_bandwidth.get_estimate(),
        );
        if let Some(reordered_sample) = self.ack_reordered_min_rtt.take() {
            let expired = self
                .reordered_min_rtt
                .is_some_and(|(_, stamp)| now.saturating_duration_since(stamp) > MIN_RTT_EXPIRY);
            if expired
                || self
                    .reordered_min_rtt
                    .is_none_or(|(min, _)| reordered_sample <= min)
            {
                self.reordered_min_rtt = Some((reordered_sample, now));
            }
        }
        // A sample over less than the minimum RTT is not a rate; the minimum includes these
        // ACKs' own RTT samples, so ACKs that lower it still take one.
        let raw_min_rtt = match self.ack_min_rtt {
            Some(sample) if self.min_rtt.is_zero() => sample,
            Some(sample) => sample.min(self.min_rtt),
            None => self.min_rtt,
        };
        let effective_rtt = self.effective_min_rtt();
        let sample_min_rtt = if effective_rtt > raw_min_rtt {
            (effective_rtt * 7 / 8).max(raw_min_rtt)
        } else {
            raw_min_rtt
        };
        self.max_bandwidth.end_acks(
            self.round_count,
            app_limited,
            in_flight,
            largest_packet_num_acked,
            space,
            sample_min_rtt,
        );
        if let Some(largest_acked_packet) = largest_packet_num_acked {
            self.max_acked_packet_number = self.max_acked_packet_number.max(largest_acked_packet);
        }

        // The minimum RTT over a window of MIN_RTT_EXPIRY, as quiche keeps it: the lowest
        // sample of these ACKs replaces it when lower, or when the one kept has expired. Not the
        // connection's lifetime minimum, which never rises: one low sample would then size the
        // window for the rest of a long-lived connection whose path got slower.
        let mut min_rtt_expired = false;
        if let Some(sample) = self.ack_min_rtt.take() {
            min_rtt_expired = self.is_min_rtt_expired(now);
            if min_rtt_expired || self.min_rtt.is_zero() || sample < self.min_rtt {
                self.min_rtt = sample;
                self.min_rtt_timestamp = Some(now);
            }
        }

        let mut is_round_start = false;
        if bytes_acked > 0
            && self.max_acked_packet_number > self.current_round_trip_end_packet_number
        {
            let pipe = self.round_start_in_flight.min(in_flight + bytes_acked);
            if in_flight == 0 || self.acked_bytes.saturating_sub(self.round_start_acked) >= pipe / 2
            {
                is_round_start = true;
                self.current_round_trip_end_packet_number = self.max_sent_packet_number;
                self.round_start_acked = self.acked_bytes;
                self.round_start_in_flight = in_flight;
                self.round_count += 1;
            }
        }

        if self.mode == Mode::ProbeBw {
            self.update_gain_cycle_phase(now, in_flight, app_limited);
        }

        if is_round_start && !self.is_at_full_bandwidth {
            self.check_if_full_bw_reached(app_limited);
        }

        self.maybe_exit_startup_or_drain(now, in_flight);

        self.maybe_enter_or_exit_probe_rtt(now, is_round_start, in_flight, min_rtt_expired);

        // After the model is updated, recalculate the pacing rate and congestion window.
        self.calculate_pacing_rate(app_limited);
        self.calculate_cwnd(bytes_acked, excess_acked);

        self.prev_in_flight_count = in_flight;
        self.loss_state.reset();
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.loss_state.lost_bytes += lost_bytes;
        if is_persistent_congestion {
            if self
                .prior_recovery
                .is_none_or(|prior| sent > prior.recovery_start)
            {
                self.prior_recovery = Some(PriorRecovery {
                    cwnd: self.cwnd,
                    bw: self.max_bandwidth.get_estimate(),
                    pacing_rate: self.pacing_rate,
                    is_at_full_bandwidth: self.is_at_full_bandwidth,
                    recovery_start: now,
                });
            }
            self.ecn_recovery_start = None;
            self.has_persistent_congestion_reset = true;
            self.cwnd = self.min_cwnd;
            self.max_bandwidth.reset_max_filter();
            self.ack_aggregation.max_ack_height.reset();
            self.is_at_full_bandwidth = false;
            self.bw_at_last_round = 0;
            self.round_wo_bw_gain = 0;
            self.pacing_rate = 0;
            self.current_round_trip_end_packet_number = self.max_sent_packet_number;
            self.round_start_acked = self.acked_bytes;
            self.round_start_in_flight = self.min_cwnd;
            self.enter_startup_mode();
        } else if lost_bytes == 0 {
            if !self.in_ecn_recovery(sent) {
                self.ecn_recovery_start = Some(now);
                if self.max_bandwidth.get_estimate() > 0 {
                    match self.mode {
                        Mode::Startup => {
                            self.is_at_full_bandwidth = true;
                            self.mode = Mode::Drain;
                            self.pacing_gain = self.drain_gain;
                            self.cwnd_gain = self.high_cwnd_gain;
                        }
                        Mode::ProbeBw if self.pacing_gain > 1.0 => {
                            self.current_cycle_offset = 1;
                            self.last_cycle_start = Some(now);
                            self.pacing_gain = K_PACING_GAIN[1];
                        }
                        _ => {}
                    }
                }
                self.cwnd = (self.cwnd * 7 / 8).max(self.min_cwnd);
                self.calculate_pacing_rate(false);
            }
        } else if self
            .prior_recovery
            .is_some_and(|prior| sent > prior.recovery_start)
        {
            self.prior_recovery = None;
        }
    }

    fn on_spurious_congestion_event(&mut self) {
        if let Some(prior) = self.prior_recovery.take() {
            self.cwnd = self.cwnd.max(prior.cwnd);
            self.max_bandwidth
                .restore_max_filter(self.round_count, prior.bw);
            self.pacing_rate = self.pacing_rate.max(prior.pacing_rate);
            if prior.is_at_full_bandwidth && !self.is_at_full_bandwidth {
                self.is_at_full_bandwidth = true;
                self.enter_probe_bandwidth_mode(prior.recovery_start);
            }
        }
    }

    fn on_packet_lost(
        &mut self,
        _lost_bytes: u16,
        packet_number: u64,
        space: SpaceId,
        _now: Instant,
    ) {
        self.max_bandwidth.on_packet_lost(packet_number, space);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.current_mtu = new_mtu as u64;
        self.min_cwnd = calculate_min_window(self.current_mtu);
        self.init_cwnd = self.config.initial_window.max(self.min_cwnd);
        self.cwnd = self.cwnd.max(self.min_cwnd);
    }

    fn window(&self) -> u64 {
        if self.mode == Mode::ProbeRtt {
            return self.get_probe_rtt_cwnd();
        }
        self.cwnd
    }

    fn pacing_rate(&self) -> Option<u64> {
        (self.pacing_rate > 0).then_some(self.pacing_rate)
    }

    fn metrics(&self) -> ControllerMetrics {
        ControllerMetrics {
            congestion_window: self.window(),
            ssthresh: None,
            pacing_rate: Some(self.pacing_rate * 8),
        }
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.config.initial_window
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// Configuration for the [`Bbr`] congestion controller
#[derive(Debug, Clone)]
pub struct BbrConfig {
    initial_window: u64,
}

impl BbrConfig {
    /// Default limit on the amount of outstanding data in bytes.
    ///
    /// Recommended value: `min(10 * max_datagram_size, max(2 * max_datagram_size, 14720))`
    pub fn initial_window(&mut self, value: u64) -> &mut Self {
        self.initial_window = value;
        self
    }
}

impl Default for BbrConfig {
    fn default() -> Self {
        Self {
            initial_window: K_MAX_INITIAL_CONGESTION_WINDOW * BASE_DATAGRAM_SIZE,
        }
    }
}

impl ControllerFactory for BbrConfig {
    fn build(self: Arc<Self>, _now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Bbr::new(self, current_mtu))
    }
}

#[derive(Debug, Default, Copy, Clone)]
struct AckAggregationState {
    max_ack_height: MinMax,
    aggregation_epoch_start_time: Option<Instant>,
    aggregation_epoch_bytes: u64,
}

impl AckAggregationState {
    fn update_ack_aggregation_bytes(
        &mut self,
        newly_acked_bytes: u64,
        now: Instant,
        round: u64,
        max_bandwidth: u64,
    ) -> u64 {
        // Compute how many bytes are expected to be delivered, assuming max
        // bandwidth is correct.
        let expected_bytes_acked = max_bandwidth
            * now
                .saturating_duration_since(self.aggregation_epoch_start_time.unwrap_or(now))
                .as_micros() as u64
            / 1_000_000;

        // Reset the current aggregation epoch as soon as the ack arrival rate is
        // less than or equal to the max bandwidth.
        if self.aggregation_epoch_bytes <= expected_bytes_acked {
            // Reset to start measuring a new aggregation epoch.
            self.aggregation_epoch_bytes = newly_acked_bytes;
            self.aggregation_epoch_start_time = Some(now);
            return 0;
        }

        // Compute how many extra bytes were delivered vs max bandwidth.
        // Include the bytes most recently acknowledged to account for stretch acks.
        self.aggregation_epoch_bytes += newly_acked_bytes;
        let diff = self.aggregation_epoch_bytes - expected_bytes_acked;
        self.max_ack_height.update_max(round, diff);
        diff
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum Mode {
    // Startup phase of the connection.
    Startup,
    // After achieving the highest possible bandwidth during the startup, lower
    // the pacing rate in order to drain the queue.
    Drain,
    // Cruising mode.
    ProbeBw,
    // Temporarily slow down sending in order to empty the buffer and measure
    // the real minimum RTT.
    ProbeRtt,
}

#[derive(Debug, Clone, Copy)]
struct PriorRecovery {
    cwnd: u64,
    bw: u64,
    pacing_rate: u64,
    is_at_full_bandwidth: bool,
    recovery_start: Instant,
}

#[derive(Debug, Clone, Default)]
struct LossState {
    lost_bytes: u64,
}

impl LossState {
    pub(super) fn reset(&mut self) {
        self.lost_bytes = 0;
    }

    pub(super) fn has_losses(&self) -> bool {
        self.lost_bytes != 0
    }
}

/// Minimum congestion window in MTU multiples.
///
/// `Connection::poll_transmit` checks `in_flight + segment_size >= window` before emitting a
/// packet, so `4 * MTU` permitted at most 3 full-MTU packets in flight — too few to emit
/// `packet_threshold = 3` higher packet numbers after a single packet loss without stalling for
/// time-threshold or PTO recovery, creating a low-rate fixed point under 10–20% random loss.
/// `8 * MTU` (7 full-MTU packets in flight, 9.6 KB at 1200 B MTU) keeps more than twice
/// `packet_threshold` in flight so fast retransmit and the ACK clock remain self-sustaining while
/// keeping narrow-link standing queues small.
const MIN_WINDOW_PACKETS: u64 = 8;

fn calculate_min_window(current_mtu: u64) -> u64 {
    MIN_WINDOW_PACKETS * current_mtu
}

// The gain used for the STARTUP, equal to 2/ln(2).
const K_DEFAULT_HIGH_GAIN: f32 = 2.885;
// The newly derived CWND gain for STARTUP, 2.
const K_DERIVED_HIGH_CWNDGAIN: f32 = 2.0;
// The cycle of gains used during the ProbeBw stage.
const K_PACING_GAIN: [f32; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];

const K_STARTUP_GROWTH_TARGET: f32 = 1.25;
const K_ROUND_TRIPS_WITHOUT_GROWTH_BEFORE_EXITING_STARTUP: u8 = 3;

// Do not allow initial congestion window to be greater than 200 packets.
const K_MAX_INITIAL_CONGESTION_WINDOW: u64 = 200;

const PROBE_RTT_BASED_ON_BDP: bool = true;
/// How long a minimum RTT is kept before a new sample replaces it, as quiche's kMinRttExpiry.
const MIN_RTT_EXPIRY: Duration = Duration::from_secs(10);
const DRAIN_TO_TARGET: bool = true;
/// The least RTT the BDP is taken over
///
/// Where the minimum RTT is microseconds, a window of the BDP holds a few dozen KB while ACKs
/// come back in batches: on an unshaped link, a minimum RTT of 11-45 µs and a smoothed one of
/// 70-290 µs under load gave 17-82 KB of target, and the ack-aggregation allowance that
/// quiche adds to it (`max_ack_height` over 10 rounds, as here) gave 0.2-0.9 MB. The window
/// stayed at 0.3-0.9 MB, thousands of sends a transfer waited for it, and uploads ran 19-27%
/// below the old estimator's. A 100-round filter still held it to 1-2 MB. From 0.5 ms no send
/// waited for the window; 2 ms is what, with the send window's allowance (`StreamsState::tick`),
/// kept every unshaped cell within 3% of the old estimator's. Paths of 2 ms or more are
/// unchanged (measured, sail#11).
const MIN_BDP_RTT: Duration = Duration::from_millis(2);
/// Ratio `smoothed_rtt / min_rtt` above which active packet reordering engages dual-path BDP
/// protection.
const DUAL_PATH_RTT_RATIO: u32 = 4;
/// Minimum out-of-order packet gap (`max_acked - pn`) treated as genuine path reordering.
const REORDER_GAP_MIN: u64 = 3;
/// Consecutive non-reordered Data packets after which `reordered_min_rtt` is cleared.
const REORDER_DECAY_PACKETS: u64 = 256;
/// Consecutive in-order packets below half of `reordered_min_rtt` that immediately clear dual-path
/// BDP protection when routing switches to a short path.
const SHORT_ROUTE_STREAK_RESET: u8 = 8;
/// Maximum packet count since the last near-`min_rtt` sample (`pkt_rtt <= 2 * min_rtt`) for
/// dual-path BDP protection to remain active.
const FAST_OUTLIER_WINDOW_PACKETS: u64 = 256;

#[cfg(test)]
mod tests {
    use super::*;

    /// Emulates one round trip: `packets` packets of `packet_size` bytes are
    /// sent then acked one RTT later, sends and acks both spaced
    /// `spacing` apart (the spacing sets the bandwidth sample rate:
    /// `packet_size / spacing`). Closes the round with `on_end_acks` and
    /// returns the time after the last ack.
    fn run_round(
        bbr: &mut Bbr,
        rtt: &RttEstimator,
        now: Instant,
        pn: &mut u64,
        packets: u64,
        packet_size: u64,
        spacing: Duration,
        app_limited: bool,
    ) -> Instant {
        let first = *pn;
        let mut send_at = now;
        for _ in 0..packets {
            bbr.on_sent(send_at, packet_size, *pn);
            bbr.on_packet_sent(send_at, packet_size as u16, *pn, SpaceId::Data);
            *pn += 1;
            send_at += spacing;
        }
        let mut ack_at = now + Duration::from_millis(20);
        for acked in first..*pn {
            bbr.on_ack(
                ack_at,
                now,
                packet_size,
                acked,
                SpaceId::Data,
                app_limited,
                rtt,
            );
            ack_at += spacing;
        }
        bbr.on_end_acks(
            ack_at,
            0,
            app_limited,
            Some(first + packets - 1),
            SpaceId::Data,
        );
        ack_at
    }

    /// A flow paced at 12 MB/s over a 20 ms path, its receiver acknowledging every tenth packet:
    /// the estimate is the link's rate. One ACK's bytes over the time since the last ACK read a
    /// tenth of it.
    #[test]
    fn an_ack_of_many_packets_samples_the_link_rate() {
        let start = Instant::now();
        let mut bbr = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        let rtt = RttEstimator::new(Duration::from_millis(20));
        let spacing = Duration::from_micros(100);
        let delay = Duration::from_millis(20);
        let sent_at = |pn: u64| start + spacing * pn as u32;
        let (mut acked, mut in_flight) = (0u64, 0u64);
        for pn in 0..4000u64 {
            // The ACKs that arrive before this packet is sent
            while acked + 10 <= pn && sent_at(acked + 9) + delay <= sent_at(pn) {
                let now = sent_at(acked + 9) + delay;
                for number in acked..acked + 10 {
                    bbr.on_ack(
                        now,
                        sent_at(number),
                        1200,
                        number,
                        SpaceId::Data,
                        false,
                        &rtt,
                    );
                }
                acked += 10;
                in_flight -= 12_000;
                bbr.on_end_acks(now, in_flight, false, Some(acked - 1), SpaceId::Data);
            }
            bbr.on_sent(sent_at(pn), 1200, pn);
            bbr.on_packet_sent(sent_at(pn), 1200, pn, SpaceId::Data);
            in_flight += 1200;
        }
        let estimate = bbr.max_bandwidth.get_estimate();
        assert!(
            (11_000_000..=13_000_000).contains(&estimate),
            "estimate {estimate} B/s, link 12 MB/s"
        );
        // Every packet acknowledged or past the threshold is forgotten.
        assert!(
            bbr.max_bandwidth.tracked() <= 400,
            "{}",
            bbr.max_bandwidth.tracked()
        );
    }

    #[test]
    fn app_limited_startup_does_not_grow_cwnd_beyond_target_window() {
        let mut now = Instant::now();
        let mut bbr = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        // Stand in for the min_rtt the first samples would have established;
        // set without a timestamp, it does not expire into ProbeRtt, and
        // these tests exercise the STARTUP window arithmetic only.
        bbr.min_rtt = Duration::from_millis(20);
        let rtt = RttEstimator::new(Duration::from_millis(20));
        let mut pn = 0u64;

        // Seed a real bandwidth estimate: a few non-app-limited rounds whose
        // sample rate keeps growing >= 25%, so full-bandwidth detection never
        // fires and the connection legitimately stays in STARTUP.
        let mut spacing = Duration::from_micros(1000);
        for _ in 0..4 {
            now = run_round(&mut bbr, &rtt, now, &mut pn, 33, 1200, spacing, false);
            spacing /= 2;
        }
        assert_eq!(bbr.mode, Mode::Startup, "seed must not exit STARTUP");

        // A tunnel-shaped workload: the app never fills the window, so every
        // round is app-limited, forever. Full-bandwidth detection is skipped
        // on app-limited rounds, so STARTUP never ends; the window must then
        // stay pinned near target_window instead of tracking cumulative acked
        // bytes.
        for _ in 0..500 {
            now = run_round(
                &mut bbr,
                &rtt,
                now,
                &mut pn,
                33,
                1200,
                Duration::from_micros(600),
                true,
            );
        }
        assert_eq!(bbr.mode, Mode::Startup);
        assert!(
            bbr.acked_bytes > 20 * bbr.init_cwnd,
            "scenario sanity: plenty of bytes must have been acked"
        );
        assert!(
            bbr.cwnd <= 4 * bbr.init_cwnd,
            "STARTUP cwnd must stay near the BDP-derived target, got {} after {} bytes acked (init_cwnd {})",
            bbr.cwnd,
            bbr.acked_bytes,
            bbr.init_cwnd
        );
    }

    #[test]
    fn app_limited_from_birth_does_not_grow_cwnd_unbounded() {
        // A connection that is app-limited from its very first round (a
        // tunnel trickling below link rate, never saturating) exercises the
        // OTHER unbounded-growth path: with no bandwidth samples admitted to
        // the max filter, expected_bytes_acked stays 0, the ack-aggregation
        // epoch never resets, and excess_acked = cumulative acked bytes
        // inflates target_window without bound. App-limited samples must be
        // allowed to RAISE the bandwidth estimate (they are real deliveries;
        // a path cannot fake delivering faster than it can) so the epoch
        // arithmetic engages and the window stays near the real BDP.
        let mut now = Instant::now();
        let mut bbr = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        bbr.min_rtt = Duration::from_millis(20);
        let rtt = RttEstimator::new(Duration::from_millis(20));
        let mut pn = 0u64;

        // 500 rounds of a paced ~13 Mbit/s stream (33 x 1200 B per 20 ms
        // round, 600 us spacing), app-limited from the first byte.
        for _ in 0..500 {
            now = run_round(
                &mut bbr,
                &rtt,
                now,
                &mut pn,
                33,
                1200,
                Duration::from_micros(600),
                true,
            );
        }
        assert_eq!(bbr.mode, Mode::Startup);
        assert!(
            bbr.acked_bytes > 20 * bbr.init_cwnd,
            "scenario sanity: plenty of bytes must have been acked"
        );
        assert!(
            bbr.cwnd <= 4 * bbr.init_cwnd,
            "app-limited-from-birth cwnd must stay bounded, got {} after {} bytes acked (init_cwnd {})",
            bbr.cwnd,
            bbr.acked_bytes,
            bbr.init_cwnd
        );
    }

    #[test]
    fn startup_cwnd_grows_while_below_target_window() {
        let mut now = Instant::now();
        let mut bbr = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        // A min_rtt without a timestamp, as in the tests above.
        bbr.min_rtt = Duration::from_millis(20);
        let rtt = RttEstimator::new(Duration::from_millis(20));
        let mut pn = 0u64;

        // Two fast seed rounds (4000 packets 10 us apart, delivered in 60 ms:
        // 80 MB/s samples): a large BDP-derived target, and too few
        // non-growth rounds to trigger full-bandwidth detection.
        for _ in 0..2 {
            now = run_round(
                &mut bbr,
                &rtt,
                now,
                &mut pn,
                4000,
                1200,
                Duration::from_micros(10),
                false,
            );
        }
        assert_eq!(bbr.mode, Mode::Startup);

        // While cwnd is below the target window, the STARTUP ramp must keep
        // growing it by the acked bytes.
        for _ in 0..100 {
            now = run_round(
                &mut bbr,
                &rtt,
                now,
                &mut pn,
                33,
                1200,
                Duration::from_micros(10),
                true,
            );
        }
        assert_eq!(bbr.mode, Mode::Startup);
        assert!(
            bbr.cwnd > 10 * bbr.init_cwnd,
            "STARTUP must keep ramping cwnd toward a large target, got {} (init_cwnd {})",
            bbr.cwnd,
            bbr.init_cwnd
        );
    }

    /// The path's RTT rises for good, as when a long-lived connection moves
    /// onto a slower route, or a cell of lower delay ends: the minimum RTT
    /// must follow it once the old one expires, or the window stays sized
    /// for the old path and throughput collapses for the connection's life.
    #[test]
    fn min_rtt_expires_when_the_path_gets_slower() {
        // One round trip of `rtt`: 33 packets sent 600 us apart, acked one
        // RTT later at the same spacing, not app-limited.
        fn round(
            bbr: &mut Bbr,
            rtt: &RttEstimator,
            now: Instant,
            pn: &mut u64,
            delay: Duration,
        ) -> Instant {
            let spacing = Duration::from_micros(600);
            let first = *pn;
            let mut send_at = now;
            for _ in 0..33 {
                bbr.on_sent(send_at, 1200, *pn);
                bbr.on_packet_sent(send_at, 1200, *pn, SpaceId::Data);
                *pn += 1;
                send_at += spacing;
            }
            let mut ack_at = now + delay;
            for acked in first..*pn {
                bbr.on_ack(ack_at, now, 1200, acked, SpaceId::Data, false, rtt);
                ack_at += spacing;
            }
            bbr.on_end_acks(ack_at, 0, false, Some(first + 32), SpaceId::Data);
            ack_at
        }

        let mut now = Instant::now();
        let mut bbr = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        let mut rtt = RttEstimator::new(Duration::from_millis(20));
        let mut pn = 0u64;

        // 5 s of a 20 ms path.
        let fast = Duration::from_millis(20);
        rtt.update(Duration::ZERO, fast);
        let end = now + Duration::from_secs(5);
        while now < end {
            now = round(&mut bbr, &rtt, now, &mut pn, fast);
        }
        assert_eq!(bbr.min_rtt, fast);

        // Then 20 s of a 150 ms path with steady delivery.
        let slow = Duration::from_millis(150);
        rtt.update(Duration::ZERO, slow);
        let end = now + Duration::from_secs(20);
        while now < end {
            now = round(&mut bbr, &rtt, now, &mut pn, slow);
        }

        assert!(
            bbr.min_rtt >= slow,
            "min_rtt must follow the slower path, got {:?}",
            bbr.min_rtt
        );
        // The delay-bandwidth product of the 150 ms path at the rate the
        // samples show.
        let bandwidth = bbr.max_bandwidth.get_estimate();
        assert!(bandwidth > 0);
        let bdp = bandwidth * slow.as_millis() as u64 / 1000;
        assert!(
            bbr.window() >= bdp,
            "the window must cover the 150 ms path's BDP ({bdp}), got {}",
            bbr.window()
        );
    }

    /// Simulates a paced flow over an asymmetric dual-path route where most packets traverse
    /// `slow_rtt` and every `fast_stride`-th packet traverses `fast_rtt` (or pure `fast_rtt` when
    /// `dual_path` is false). Events are processed in exact arrival-time order.
    fn run_dual_path_transfer(
        bbr: &mut Bbr,
        rtt: &mut RttEstimator,
        start: Instant,
        pn: &mut u64,
        packets: u64,
        spacing: Duration,
        slow_rtt: Duration,
        fast_rtt: Duration,
        fast_stride: u64,
        inject_transient_loss: bool,
    ) -> Instant {
        let packet_size = 1200u64;
        let mut pending_acks: std::collections::BTreeMap<(Instant, u64), (Instant, Duration)> =
            std::collections::BTreeMap::new();
        let mut in_flight = 0u64;
        let mut largest_acked: Option<u64> = (*pn > 0).then_some(bbr.max_acked_packet_number);
        let mut now = start;

        let flush_acks_until =
            |until: Instant,
             bbr: &mut Bbr,
             rtt: &mut RttEstimator,
             pending: &mut std::collections::BTreeMap<(Instant, u64), (Instant, Duration)>,
             in_flight: &mut u64,
             largest_acked: &mut Option<u64>| {
                while let Some((&(ack_at, acked_pn), &(sent_at, sample_rtt))) =
                    pending.first_key_value()
                {
                    if ack_at > until {
                        break;
                    }
                    pending.pop_first();
                    *in_flight = in_flight.saturating_sub(packet_size);
                    rtt.update(Duration::ZERO, sample_rtt);
                    *largest_acked = Some(largest_acked.map_or(acked_pn, |l| l.max(acked_pn)));
                    bbr.on_ack(
                        ack_at,
                        sent_at,
                        packet_size,
                        acked_pn,
                        SpaceId::Data,
                        false,
                        rtt,
                    );
                    bbr.on_end_acks(ack_at, *in_flight, false, *largest_acked, SpaceId::Data);
                }
            };

        for idx in 0..packets {
            let send_at = start + spacing * idx as u32;
            flush_acks_until(
                send_at,
                bbr,
                rtt,
                &mut pending_acks,
                &mut in_flight,
                &mut largest_acked,
            );
            now = send_at;
            let cur_pn = *pn;
            *pn += 1;
            bbr.on_sent(send_at, packet_size, cur_pn);
            bbr.on_packet_sent(send_at, packet_size as u16, cur_pn, SpaceId::Data);
            in_flight += packet_size;

            if inject_transient_loss && idx > 0 && idx % 500 == 0 {
                in_flight -= packet_size;
                bbr.on_packet_lost(packet_size as u16, cur_pn, SpaceId::Data, send_at);
                bbr.on_congestion_event(send_at, send_at, false, packet_size);
                continue;
            }

            let path_rtt = if fast_stride > 0 && cur_pn % fast_stride == (fast_stride - 1) {
                fast_rtt
            } else {
                slow_rtt
            };
            pending_acks.insert((send_at + path_rtt, cur_pn), (send_at, path_rtt));
        }

        if let Some((&(last_ack, _), _)) = pending_acks.last_key_value() {
            flush_acks_until(
                last_ack,
                bbr,
                rtt,
                &mut pending_acks,
                &mut in_flight,
                &mut largest_acked,
            );
            now = last_ack;
        }
        now
    }

    #[test]
    fn dual_path_reordering_preserves_bandwidth_and_bdp_window() {
        let start = Instant::now();
        let mut bbr = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        let slow_rtt = Duration::from_millis(52);
        let fast_rtt = Duration::from_micros(850);
        let mut rtt = RttEstimator::new(slow_rtt);
        let mut pn = 0u64;

        // 2.4 MB/s (1200 B every 500 us) over 52 ms primary + 0.85 ms every 32nd packet
        // (~102-packet reordering gap), with occasional non-persistent losses injected.
        let spacing = Duration::from_micros(500);
        run_dual_path_transfer(
            &mut bbr, &mut rtt, start, &mut pn, 4000, spacing, slow_rtt, fast_rtt, 32, true,
        );

        assert_eq!(
            bbr.min_rtt, fast_rtt,
            "fast-path packets must have updated raw min_rtt"
        );
        let bw = bbr.max_bandwidth.get_estimate();
        assert!(
            (2_100_000..=2_700_000).contains(&bw),
            "BandwidthEstimation must sample the 2.4 MB/s primary path despite ~100-packet reordering, got {bw} B/s"
        );
        let primary_bdp = bw * slow_rtt.as_millis() as u64 / 1000;
        assert!(
            bbr.window() >= primary_bdp,
            "BBR window ({}) must cover the 52 ms primary-path BDP ({primary_bdp}) rather than collapsing to fast min_rtt or Conservation",
            bbr.window()
        );
    }

    #[test]
    fn route_switch_from_dual_path_to_short_path_shrinks_cwnd() {
        let mut now = Instant::now();
        let mut bbr = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        let slow_rtt = Duration::from_millis(52);
        let fast_rtt = Duration::from_micros(850);
        let mut rtt = RttEstimator::new(slow_rtt);
        let mut pn = 0u64;
        let spacing = Duration::from_micros(500);

        // Establish steady state on the 52 ms + 0.85 ms dual-path route.
        now = run_dual_path_transfer(
            &mut bbr, &mut rtt, now, &mut pn, 3000, spacing, slow_rtt, fast_rtt, 32, false,
        );
        let dual_path_cwnd = bbr.window();
        assert!(
            dual_path_cwnd >= 180_000,
            "expected dual-path cwnd near 2 * BDP (~250 KB), got {dual_path_cwnd}"
        );

        // Permanently switch all traffic to the pure 0.85 ms short route (no reordering), well
        // before the 10 s MIN_RTT_EXPIRY elapses.
        run_dual_path_transfer(
            &mut bbr, &mut rtt, now, &mut pn, 400, spacing, fast_rtt, fast_rtt, 0, false,
        );

        let srtt = bbr.smoothed_rtt.expect("smoothed_rtt populated");
        assert!(
            srtt < Duration::from_millis(2),
            "smoothed_rtt must converge to short route, got {srtt:?}"
        );
        assert!(
            bbr.window() < 30_000,
            "cwnd must shrink promptly to short-path BDP without waiting 10 s, got {} (was {dual_path_cwnd})",
            bbr.window()
        );
    }

    #[test]
    fn single_path_bufferbloat_with_minor_reordering_does_not_inflate_cwnd() {
        let mut now = Instant::now();
        let mut bbr = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        let base_rtt = Duration::from_millis(20);
        let bloated_rtt = Duration::from_millis(120);
        let mut rtt = RttEstimator::new(base_rtt);
        let mut pn = 0u64;
        let spacing = Duration::from_micros(500); // 2.4 MB/s, base BDP = 48 KB

        // Establish the 20 ms baseline and reach ProbeBw.
        now = run_dual_path_transfer(
            &mut bbr, &mut rtt, now, &mut pn, 1500, spacing, base_rtt, base_rtt, 0, false,
        );
        assert_eq!(bbr.min_rtt, base_rtt);
        assert!(bbr.is_at_full_bandwidth);

        // Standing queue grows RTT to 120 ms (> 4 * 20 ms) while Wi-Fi aggregation / ECMP
        // introduces occasional 4-packet reordering, with no packets near the 20 ms baseline.
        let packet_size = 1200u64;
        let mut pending: std::collections::BTreeMap<(Instant, u64), (Instant, Duration)> =
            std::collections::BTreeMap::new();
        let mut in_flight = 0u64;
        let mut largest_acked = Some(bbr.max_acked_packet_number);

        for idx in 0..2000u64 {
            let send_at = now + spacing * idx as u32;
            while let Some((&(ack_at, acked_pn), &(sent_at, sample_rtt))) =
                pending.first_key_value()
            {
                if ack_at > send_at {
                    break;
                }
                pending.pop_first();
                in_flight = in_flight.saturating_sub(packet_size);
                rtt.update(Duration::ZERO, sample_rtt);
                largest_acked = Some(largest_acked.map_or(acked_pn, |l| l.max(acked_pn)));
                bbr.on_ack(
                    ack_at,
                    sent_at,
                    packet_size,
                    acked_pn,
                    SpaceId::Data,
                    false,
                    &rtt,
                );
                bbr.on_end_acks(ack_at, in_flight, false, largest_acked, SpaceId::Data);
            }
            let cur_pn = pn;
            pn += 1;
            bbr.on_sent(send_at, packet_size, cur_pn);
            bbr.on_packet_sent(send_at, packet_size as u16, cur_pn, SpaceId::Data);
            in_flight += packet_size;

            // Every 16th packet arrives 2.5 ms earlier in the bloated queue (117.5 ms vs 120 ms),
            // overtaking 4-5 packets while still far above 2 * base_rtt (40 ms).
            let path_rtt = if cur_pn % 16 == 15 {
                Duration::from_micros(117_500)
            } else {
                bloated_rtt
            };
            pending.insert((send_at + path_rtt, cur_pn), (send_at, path_rtt));
        }

        while let Some(((ack_at, acked_pn), (sent_at, sample_rtt))) = pending.pop_first() {
            in_flight = in_flight.saturating_sub(packet_size);
            rtt.update(Duration::ZERO, sample_rtt);
            largest_acked = Some(largest_acked.map_or(acked_pn, |l| l.max(acked_pn)));
            bbr.on_ack(
                ack_at,
                sent_at,
                packet_size,
                acked_pn,
                SpaceId::Data,
                false,
                &rtt,
            );
            bbr.on_end_acks(ack_at, in_flight, false, largest_acked, SpaceId::Data);
        }

        assert_eq!(bbr.min_rtt, base_rtt);
        assert!(
            bbr.smoothed_rtt.unwrap() >= Duration::from_millis(100),
            "expected bloated smoothed_rtt, got {:?}",
            bbr.smoothed_rtt
        );
        assert!(
            bbr.fast_outlier_age.is_none(),
            "fast_outlier_age must expire when all packets are queue-delayed"
        );
        let bw = bbr.max_bandwidth.get_estimate();
        let base_bdp = bw * base_rtt.as_millis() as u64 / 1000;
        let max_expected = 2 * base_bdp + bbr.ack_aggregation.max_ack_height.get() + 2 * 1200;
        assert!(
            bbr.window() <= max_expected,
            "single-path bufferbloat with minor reordering must stay bounded by base BDP (window {}, max_expected {max_expected}, bloated 2*BDP {})",
            bbr.window(),
            2 * bw * bloated_rtt.as_millis() as u64 / 1000
        );
    }

    #[test]
    fn buffered_transmit_flush_preserves_bandwidth_estimate() {
        let mut now = Instant::now();
        let mut bbr = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        let path_rtt = Duration::from_millis(52);
        let mut rtt = RttEstimator::new(path_rtt);
        let packet_size = 1200u64;
        let spacing = Duration::from_micros(500); // 2.4 MB/s wire rate
        let mut pn = 0u64;

        // Phase 1: Idle-pipe bursts stalled 80 ms on a local socket before reaching the wire.
        for _ in 0..15 {
            let queued_at = now;
            let first_pn = pn;
            for _ in 0..16 {
                bbr.on_sent(queued_at, packet_size, pn);
                bbr.on_packet_sent(queued_at, packet_size as u16, pn, SpaceId::Data);
                pn += 1;
            }
            let wire_at = queued_at + Duration::from_millis(80);
            bbr.on_packets_flushed(wire_at, first_pn, 0, 16 * packet_size);

            let mut ack_at = wire_at + path_rtt;
            let mut in_flight = 16 * packet_size;
            for acked in first_pn..pn {
                in_flight -= packet_size;
                let wire_sent = wire_at + spacing * (acked - first_pn) as u32;
                rtt.update(Duration::ZERO, ack_at.saturating_duration_since(wire_sent));
                bbr.on_ack(
                    ack_at,
                    wire_sent,
                    packet_size,
                    acked,
                    SpaceId::Data,
                    false,
                    &rtt,
                );
                ack_at += spacing;
            }
            bbr.on_end_acks(ack_at, in_flight, false, Some(pn - 1), SpaceId::Data);
            now = ack_at + Duration::from_millis(5);
        }

        let idle_stall_bw = bbr.max_bandwidth.get_estimate();
        assert!(
            idle_stall_bw >= 300_000,
            "80 ms local socket stall on idle bursts must not pollute wire rate (~350 KB/s burst over 52 ms), got {idle_stall_bw} B/s"
        );

        // Phase 2: Establish a 2.4 MB/s estimate over clean RTTs, then run 25 rounds where every
        // round sends a full-RTT 2.4 MB/s flight (130 packets = 65 ms > 52 ms RTT) followed by a
        // 40 ms mid-flight local socket stall (`other_in_flight > 0`).
        now = run_dual_path_transfer(
            &mut bbr, &mut rtt, now, &mut pn, 400, spacing, path_rtt, path_rtt, 0, false,
        );
        let baseline_bw = bbr.max_bandwidth.get_estimate();
        assert!(
            (2_100_000..=2_700_000).contains(&baseline_bw),
            "expected ~2.4 MB/s baseline before socket stalls, got {baseline_bw} B/s"
        );

        let mut pending: std::collections::BTreeMap<(Instant, u64), Instant> =
            std::collections::BTreeMap::new();
        let mut in_flight = 0u64;
        let mut largest_acked = Some(bbr.max_acked_packet_number);
        for round in 0..25 {
            // Send 130 clean paced packets (`65 ms > 52 ms` RTT so non-app-limited windows rotate
            // `MinMax` normally), then stall an 8-packet batch for 40 ms before wire flush.
            for idx in 0..130u32 {
                let send_at = now + spacing * idx;
                while let Some((&(ack_at, acked_pn), &sent_at)) = pending.first_key_value() {
                    if ack_at > send_at {
                        break;
                    }
                    pending.pop_first();
                    in_flight = in_flight.saturating_sub(packet_size);
                    rtt.update(Duration::ZERO, path_rtt);
                    largest_acked = Some(largest_acked.map_or(acked_pn, |l| l.max(acked_pn)));
                    bbr.on_ack(
                        ack_at,
                        sent_at,
                        packet_size,
                        acked_pn,
                        SpaceId::Data,
                        false,
                        &rtt,
                    );
                    bbr.on_end_acks(ack_at, in_flight, false, largest_acked, SpaceId::Data);
                }
                bbr.on_sent(send_at, packet_size, pn);
                bbr.on_packet_sent(send_at, packet_size as u16, pn, SpaceId::Data);
                in_flight += packet_size;
                pending.insert((send_at + path_rtt, pn), send_at);
                pn += 1;
            }
            let queued_at = now + spacing * 130;
            let flushed_first = pn;
            for _ in 0..8 {
                bbr.on_sent(queued_at, packet_size, pn);
                bbr.on_packet_sent(queued_at, packet_size as u16, pn, SpaceId::Data);
                in_flight += packet_size;
                pn += 1;
            }
            let wire_at = queued_at + Duration::from_millis(if round % 2 == 0 { 40 } else { 25 });
            while let Some((&(ack_at, acked_pn), &sent_at)) = pending.first_key_value() {
                if ack_at > wire_at {
                    break;
                }
                pending.pop_first();
                in_flight = in_flight.saturating_sub(packet_size);
                rtt.update(Duration::ZERO, path_rtt);
                largest_acked = Some(largest_acked.map_or(acked_pn, |l| l.max(acked_pn)));
                bbr.on_ack(
                    ack_at,
                    sent_at,
                    packet_size,
                    acked_pn,
                    SpaceId::Data,
                    false,
                    &rtt,
                );
                bbr.on_end_acks(ack_at, in_flight, false, largest_acked, SpaceId::Data);
            }
            let remaining_other = in_flight.saturating_sub(8 * packet_size);
            bbr.on_packets_flushed(wire_at, flushed_first, remaining_other, 8 * packet_size);
            for acked_pn in flushed_first..pn {
                let wire_sent = wire_at + spacing * (acked_pn - flushed_first) as u32;
                pending.insert((wire_sent + path_rtt, acked_pn), wire_sent);
            }
            now = wire_at + spacing * 8;
        }
        while let Some(((ack_at, acked_pn), sent_at)) = pending.pop_first() {
            in_flight = in_flight.saturating_sub(packet_size);
            rtt.update(Duration::ZERO, path_rtt);
            largest_acked = Some(largest_acked.map_or(acked_pn, |l| l.max(acked_pn)));
            bbr.on_ack(
                ack_at,
                sent_at,
                packet_size,
                acked_pn,
                SpaceId::Data,
                false,
                &rtt,
            );
            bbr.on_end_acks(ack_at, in_flight, false, largest_acked, SpaceId::Data);
        }

        let bw = bbr.max_bandwidth.get_estimate();
        assert!(
            (2_000_000..=2_700_000).contains(&bw),
            "mid-flight local socket stalls must not collapse 2.4 MB/s estimate over >20 rounds, got {bw} B/s"
        );
    }

    #[test]
    fn probebw_escapes_min_cwnd_lock_under_high_random_loss() {
        let mut now = Instant::now();
        let mut bbr = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        let path_rtt = Duration::from_millis(52);
        let mut rtt = RttEstimator::new(path_rtt);
        rtt.update(Duration::ZERO, path_rtt);

        // Force BBR directly into the worst-case low-rate ProbeBw state at `min_cwnd` with a
        // collapsed bandwidth estimate (`20 KB/s` -> `2 * bw * 52 ms = 2,080 B < min_cwnd`).
        bbr.min_rtt = path_rtt;
        bbr.min_rtt_timestamp = Some(now);
        bbr.is_at_full_bandwidth = true;
        bbr.cwnd = bbr.min_cwnd;
        bbr.max_bandwidth.reset_max_filter();
        bbr.max_bandwidth.restore_max_filter(0, 20_000);
        bbr.enter_probe_bandwidth_mode(now);

        let packet_size = 1200u64;
        let mut rng = Pcg32::seed_from_u64(0x5eed_1520);
        let mut pn = 0u64;
        let mut in_flight_pns: std::collections::BTreeMap<u64, Instant> =
            std::collections::BTreeMap::new();
        let mut ack_events: std::collections::BTreeMap<(Instant, u64), Instant> =
            std::collections::BTreeMap::new();
        let mut largest_acked: Option<u64> = None;
        let end = now + Duration::from_millis(1600);

        while now < end {
            // Emit packets up to `in_flight + mtu < window`, matching `Connection::poll_transmit`.
            while (in_flight_pns.len() as u64 + 1) * packet_size < bbr.window() {
                let cur_pn = pn;
                pn += 1;
                bbr.on_sent(now, packet_size, cur_pn);
                bbr.on_packet_sent(now, packet_size as u16, cur_pn, SpaceId::Data);
                in_flight_pns.insert(cur_pn, now);
                // 18% independent random packet loss on an otherwise uncongested 4 MB/s link.
                if rng.random_range(0..100u32) >= 18 {
                    let wire_delay =
                        path_rtt + Duration::from_micros(300 * in_flight_pns.len() as u64);
                    ack_events.insert((now + wire_delay, cur_pn), now);
                }
                now += Duration::from_micros(50);
            }

            // Advance to next ACK or loss/PTO timer.
            let loss_delay = path_rtt.mul_f32(9.0 / 8.0);
            let earliest_loss_timeout = in_flight_pns.iter().find_map(|(&p, &sent_at)| {
                if largest_acked.is_some_and(|la| p < la) {
                    Some(sent_at + loss_delay)
                } else {
                    None
                }
            });
            let pto_timeout = in_flight_pns
                .last_key_value()
                .map(|(_, &sent_at)| sent_at + path_rtt * 2);
            let next_ack = ack_events.first_key_value().map(|(&(t, _), _)| t);
            let next_time = [next_ack, earliest_loss_timeout, pto_timeout]
                .into_iter()
                .flatten()
                .min()
                .unwrap_or(end);
            now = now.max(next_time);

            if let Some((&(ack_at, acked_pn), &sent_at)) = ack_events.first_key_value() {
                if ack_at <= now {
                    ack_events.pop_first();
                    if in_flight_pns.remove(&acked_pn).is_some() {
                        largest_acked = Some(largest_acked.map_or(acked_pn, |l| l.max(acked_pn)));
                        rtt.update(Duration::ZERO, ack_at.saturating_duration_since(sent_at));
                        bbr.on_ack(
                            ack_at,
                            sent_at,
                            packet_size,
                            acked_pn,
                            SpaceId::Data,
                            false,
                            &rtt,
                        );
                        let in_flight_bytes = in_flight_pns.len() as u64 * packet_size;
                        bbr.on_end_acks(
                            ack_at,
                            in_flight_bytes,
                            false,
                            largest_acked,
                            SpaceId::Data,
                        );
                    }
                }
            }

            if let Some(la) = largest_acked {
                let lost: Vec<(u64, Instant)> = in_flight_pns
                    .range(0..la)
                    .filter_map(|(&p, &sent_at)| {
                        (la >= p + 3 || now.saturating_duration_since(sent_at) >= loss_delay)
                            .then_some((p, sent_at))
                    })
                    .collect();
                if let Some(&(_, last_sent)) = lost.last() {
                    let lost_bytes = lost.len() as u64 * packet_size;
                    for &(p, _) in &lost {
                        in_flight_pns.remove(&p);
                        bbr.on_packet_lost(packet_size as u16, p, SpaceId::Data, now);
                    }
                    bbr.on_congestion_event(now, last_sent, false, lost_bytes);
                }
            }

            // Tail PTO probe if all in-flight packets were lost.
            if ack_events.is_empty() && !in_flight_pns.is_empty() {
                let cur_pn = pn;
                pn += 1;
                bbr.on_sent(now, packet_size, cur_pn);
                bbr.on_packet_sent(now, packet_size as u16, cur_pn, SpaceId::Data);
                in_flight_pns.insert(cur_pn, now);
                ack_events.insert((now + path_rtt, cur_pn), now);
            }
        }

        assert!(
            bbr.window() >= 120_000,
            "ProbeBw must escape min_cwnd ({}) under 18% random loss at 52 ms RTT, got window={} (bw={} B/s)",
            bbr.min_cwnd,
            bbr.window(),
            bbr.max_bandwidth.get_estimate()
        );
    }

    #[test]
    fn persistent_congestion_reenters_startup_and_undoes_spurious_reset() {
        let mut now = Instant::now();
        let mut bbr = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        let path_rtt = Duration::from_millis(52);
        let mut rtt = RttEstimator::new(path_rtt);
        let mut pn = 0u64;
        let spacing = Duration::from_micros(500); // 2.4 MB/s

        now = run_dual_path_transfer(
            &mut bbr, &mut rtt, now, &mut pn, 1500, spacing, path_rtt, path_rtt, 0, false,
        );
        assert_eq!(bbr.mode, Mode::ProbeBw);
        assert!(bbr.is_at_full_bandwidth);
        let steady_cwnd = bbr.window();
        let steady_bw = bbr.max_bandwidth.get_estimate();
        assert!(steady_cwnd >= 200_000);

        // Spurious persistent congestion followed by undo restores prior state.
        let loss_sent = now;
        now += Duration::from_millis(400);
        bbr.on_congestion_event(now, loss_sent, true, 10 * 1200);
        assert_eq!(bbr.window(), bbr.min_cwnd);
        assert_eq!(bbr.mode, Mode::Startup);
        assert!(!bbr.is_at_full_bandwidth);
        assert_eq!(bbr.max_bandwidth.get_estimate(), 0);

        bbr.on_spurious_congestion_event();
        assert_eq!(bbr.window(), steady_cwnd);
        assert_eq!(bbr.max_bandwidth.get_estimate(), steady_bw);
        assert_eq!(bbr.mode, Mode::ProbeBw);
        assert!(bbr.is_at_full_bandwidth);

        // Real persistent congestion resets to Startup and ramps back to full BDP.
        let real_loss_sent = now + Duration::from_millis(10);
        now += Duration::from_millis(450);
        bbr.on_congestion_event(now, real_loss_sent, true, 10 * 1200);
        assert_eq!(bbr.window(), bbr.min_cwnd);
        assert_eq!(bbr.mode, Mode::Startup);

        run_dual_path_transfer(
            &mut bbr, &mut rtt, now, &mut pn, 600, spacing, path_rtt, path_rtt, 0, false,
        );
        assert!(
            bbr.window() >= 180_000,
            "Startup recovery after persistent congestion must rebuild BDP window, got {}",
            bbr.window()
        );
    }

    #[test]
    fn narrow_bottleneck_500kbps_stays_bounded_after_persistent_congestion() {
        let mut now = Instant::now();
        let mut bbr = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        let path_rtt = Duration::from_millis(52);
        let mut rtt = RttEstimator::new(path_rtt);
        let mut pn = 0u64;

        // Seed at 2.4 MB/s, then switch to a 500 kbps (62,500 B/s -> 19.2 ms per 1200 B packet)
        // physical bottleneck with persistent congestion.
        now = run_dual_path_transfer(
            &mut bbr,
            &mut rtt,
            now,
            &mut pn,
            1000,
            Duration::from_micros(500),
            path_rtt,
            path_rtt,
            0,
            false,
        );
        let loss_sent = now + Duration::from_millis(5);
        now += Duration::from_millis(500);
        bbr.on_congestion_event(now, loss_sent, true, 20 * 1200);
        assert_eq!(bbr.window(), 8 * 1200);

        let narrow_spacing = Duration::from_micros(19_200); // 1200 B / 19.2 ms = 62,500 B/s
        let mut max_observed_window = bbr.window();
        let mut saw_cruise_floor = false;
        let packet_size = 1200u64;
        let mut pending: std::collections::BTreeMap<(Instant, u64), Instant> =
            std::collections::BTreeMap::new();
        let mut in_flight = 0u64;
        let mut largest_acked = Some(bbr.max_acked_packet_number);

        for idx in 0..220u32 {
            let send_at = now + narrow_spacing * idx;
            while let Some((&(ack_at, acked_pn), &sent_at)) = pending.first_key_value() {
                if ack_at > send_at {
                    break;
                }
                pending.pop_first();
                in_flight = in_flight.saturating_sub(packet_size);
                rtt.update(Duration::ZERO, path_rtt);
                largest_acked = Some(largest_acked.map_or(acked_pn, |l| l.max(acked_pn)));
                bbr.on_ack(
                    ack_at,
                    sent_at,
                    packet_size,
                    acked_pn,
                    SpaceId::Data,
                    false,
                    &rtt,
                );
                bbr.on_end_acks(ack_at, in_flight, false, largest_acked, SpaceId::Data);
                max_observed_window = max_observed_window.max(bbr.window());
                if bbr.mode == Mode::ProbeBw && bbr.pacing_gain <= 1.0 && bbr.window() == 8 * 1200 {
                    saw_cruise_floor = true;
                }
            }
            if in_flight + packet_size < bbr.window() {
                bbr.on_sent(send_at, packet_size, pn);
                bbr.on_packet_sent(send_at, packet_size as u16, pn, SpaceId::Data);
                in_flight += packet_size;
                pending.insert((send_at + path_rtt, pn), send_at);
                pn += 1;
            }
        }

        let bw = bbr.max_bandwidth.get_estimate();
        assert!(
            bbr.is_at_full_bandwidth && bbr.mode == Mode::ProbeBw,
            "BBR must exit Startup into ProbeBw on a 500 kbps bottleneck, got mode={:?}",
            bbr.mode
        );
        assert!(
            (55_000..=70_000).contains(&bw),
            "expected ~62,500 B/s estimate on 500 kbps link, got {bw} B/s"
        );
        assert!(
            max_observed_window <= 10 * 1200,
            "window on 500 kbps bottleneck must never exceed 10 * MTU (12 KB), got {max_observed_window}"
        );
        assert!(
            saw_cruise_floor,
            "ProbeBw must return to 8 * MTU (9.6 KB) outside the 1.25x probe phase"
        );
    }

    #[test]
    fn ecn_ce_moderates_gain_once_per_round_and_preserves_prior_recovery() {
        let mut now = Instant::now();
        let mut bbr = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        let path_rtt = Duration::from_micros(1160);
        let mut rtt = RttEstimator::new(path_rtt);
        let mut pn = 0u64;
        let spacing = Duration::from_micros(40); // ~30 MB/s

        now = run_dual_path_transfer(
            &mut bbr, &mut rtt, now, &mut pn, 1500, spacing, path_rtt, path_rtt, 0, false,
        );
        assert_eq!(bbr.mode, Mode::ProbeBw);
        // Force into the 1.25x probe phase.
        bbr.current_cycle_offset = 0;
        bbr.pacing_gain = K_PACING_GAIN[0];
        bbr.last_cycle_start = Some(now);
        bbr.calculate_pacing_rate(false);

        let pre_ecn_cwnd = bbr.window();
        let pre_ecn_rate = bbr.pacing_rate().unwrap();
        assert!(bbr.pacing_gain > 1.0);

        // First ECN CE signal in this round exits 1.25x probing into 0.75x drain and cuts cwnd 7/8.
        let sent_in_flight = now;
        now += Duration::from_micros(500);
        bbr.on_congestion_event(now, sent_in_flight, false, 0);
        let expected_cwnd = (pre_ecn_cwnd * 7 / 8).max(bbr.min_cwnd);
        assert_eq!(bbr.window(), expected_cwnd);
        assert!(bbr.pacing_gain < 1.0);
        assert!(bbr.pacing_rate().unwrap() < pre_ecn_rate);

        // Additional ECN CE marks for packets sent before `ecn_recovery_start` must not double-cut.
        now += Duration::from_micros(200);
        bbr.on_congestion_event(now, sent_in_flight, false, 0);
        assert_eq!(bbr.window(), expected_cwnd);

        // Spurious persistent congestion followed by an ECN CE mark must NOT clobber
        // `prior_recovery`, allowing `on_spurious_congestion_event` to restore the pre-reset model.
        let saved_bw = bbr.max_bandwidth.get_estimate();
        let loss_sent = now + Duration::from_millis(2);
        now += Duration::from_millis(90);
        bbr.on_congestion_event(now, loss_sent, true, 8 * 1200);
        assert_eq!(bbr.window(), bbr.min_cwnd);
        assert_eq!(bbr.max_bandwidth.get_estimate(), 0);

        let ecn_after_reset_sent = now + Duration::from_millis(1);
        now += Duration::from_millis(2);
        bbr.on_congestion_event(now, ecn_after_reset_sent, false, 0);
        assert!(
            bbr.prior_recovery.is_some(),
            "ECN CE (lost_bytes == 0) must never wipe out prior_recovery"
        );

        bbr.on_spurious_congestion_event();
        assert_eq!(bbr.window(), expected_cwnd);
        assert_eq!(bbr.max_bandwidth.get_estimate(), saved_bw);
        assert_eq!(bbr.mode, Mode::ProbeBw);
    }
}
