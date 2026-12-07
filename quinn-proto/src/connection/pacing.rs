//! Pacing of packet transmissions.

use crate::{Duration, Instant};

use tracing::warn;

/// A simple token-bucket pacer
///
/// The pacer's capacity is derived on a fraction of the congestion window
/// which can be sent in regular intervals
/// Once the bucket is empty, further transmission is blocked.
/// The bucket refills at a rate slightly faster
/// than one congestion window per RTT, as recommended in
/// <https://tools.ietf.org/html/draft-ietf-quic-recovery-34#section-7.7>
pub(super) struct Pacer {
    capacity: u64,
    tokens: u64,
    prev: Instant,
}

impl Pacer {
    /// Obtains a new [`Pacer`].
    pub(super) fn new(smoothed_rtt: Duration, window: u64, mtu: u16, now: Instant) -> Self {
        let capacity = optimal_capacity(smoothed_rtt, window, None, mtu);
        Self {
            capacity,
            tokens: capacity,
            prev: now,
        }
    }

    /// Record that a packet has been transmitted.
    pub(super) fn on_transmit(&mut self, packet_length: u16) {
        self.tokens = self.tokens.saturating_sub(packet_length.into())
    }

    /// Return how long we need to wait before sending `bytes_to_send`
    ///
    /// If we can send a packet right away, this returns `None`. Otherwise, returns `Some(d)`,
    /// where `d` is the time before this function should be called again.
    ///
    /// The 5/4 ratio used here comes from the suggestion that N = 1.25 in the draft IETF RFC for
    /// QUIC.
    pub(super) fn delay(
        &mut self,
        smoothed_rtt: Duration,
        bytes_to_send: u64,
        mtu: u16,
        window: u64,
        pacing_rate: Option<u64>,
        now: Instant,
    ) -> Option<Instant> {
        debug_assert_ne!(
            window, 0,
            "zero-sized congestion control window is nonsense"
        );

        let effective_rate = pacing_rate.filter(|&r| r > 0);
        let capacity = optimal_capacity(smoothed_rtt, window, effective_rate, mtu);
        if capacity != self.capacity {
            if capacity < self.capacity {
                // Clamp tokens when burst capacity shrinks.
                self.tokens = capacity.min(self.tokens);
            }
            self.capacity = capacity;
        }

        // if we can already send a packet, there is no need for delay
        if self.tokens >= bytes_to_send {
            return None;
        }

        if let Some(rate) = effective_rate {
            let time_elapsed = now.checked_duration_since(self.prev).unwrap_or_else(|| {
                warn!("received a timestamp early than a previous recorded time, ignoring");
                Default::default()
            });
            let new_tokens = (u128::from(rate) * time_elapsed.as_nanos()) / 1_000_000_000;
            if new_tokens > 0 {
                let next_tokens = self
                    .tokens
                    .saturating_add(u64::try_from(new_tokens).unwrap_or(u64::MAX));
                if next_tokens >= self.capacity {
                    self.tokens = self.capacity;
                    self.prev = now;
                } else {
                    self.tokens = next_tokens;
                    let consumed_nanos = (new_tokens * 1_000_000_000) / u128::from(rate);
                    self.prev += Duration::from_nanos(u64::try_from(consumed_nanos).unwrap_or(0));
                }
            }

            if self.tokens >= bytes_to_send {
                return None;
            }

            let deficit = bytes_to_send.max(self.capacity) - self.tokens;
            let delay_nanos = (u128::from(deficit) * 1_000_000_000).div_ceil(u128::from(rate));
            let delay = Duration::from_nanos(u64::try_from(delay_nanos).unwrap_or(u64::MAX))
                .min(Duration::from_secs(60));
            return Some(self.prev + delay);
        }

        // we disable pacing for extremely large windows
        if window > u64::from(u32::MAX) {
            return None;
        }

        let window = window as u32;

        let time_elapsed = now.checked_duration_since(self.prev).unwrap_or_else(|| {
            warn!("received a timestamp early than a previous recorded time, ignoring");
            Default::default()
        });

        if smoothed_rtt.as_nanos() == 0 {
            return None;
        }

        let elapsed_rtts = time_elapsed.as_secs_f64() / smoothed_rtt.as_secs_f64();
        let new_tokens = window as f64 * 1.25 * elapsed_rtts;
        self.tokens = self
            .tokens
            .saturating_add(new_tokens as _)
            .min(self.capacity);

        self.prev = now;

        // if we can already send a packet, there is no need for delay
        if self.tokens >= bytes_to_send {
            return None;
        }

        let unscaled_delay = smoothed_rtt
            .checked_mul((bytes_to_send.max(self.capacity) - self.tokens) as _)
            .unwrap_or(Duration::MAX)
            / window;

        // divisions come before multiplications to prevent overflow
        // this is the time at which the pacing window becomes empty
        Some(self.prev + (unscaled_delay / 5) * 4)
    }

    /// Recover pacing tokens that elapsed while a buffered transmit waited on a local
    /// `WouldBlock` socket stall, bounded by remaining congestion window headroom.
    pub(super) fn on_socket_stall(
        &mut self,
        stall: Duration,
        smoothed_rtt: Duration,
        mtu: u16,
        window: u64,
        in_flight: u64,
        pacing_rate: Option<u64>,
        now: Instant,
    ) {
        let effective_rate = pacing_rate.filter(|&r| r > 0);
        self.capacity = optimal_capacity(smoothed_rtt, window, effective_rate, mtu);
        let missed = if let Some(rate) = effective_rate {
            u64::try_from((u128::from(rate) * stall.as_nanos()) / 1_000_000_000).unwrap_or(u64::MAX)
        } else if smoothed_rtt.is_zero() || window > u64::from(u32::MAX) {
            MAX_BURST_SIZE * u64::from(mtu)
        } else {
            let elapsed_rtts = stall.as_secs_f64() / smoothed_rtt.as_secs_f64();
            (window as f64 * 1.25 * elapsed_rtts) as u64
        };
        let cap = window
            .saturating_sub(in_flight)
            .max(self.capacity)
            .min(MAX_BURST_SIZE * u64::from(mtu));
        self.tokens = self.tokens.saturating_add(missed).min(cap);
        self.prev = now;
    }
}

/// Calculates a pacer capacity for a certain window and RTT
///
/// The goal is to emit a burst (of size `capacity`) in timer intervals
/// which compromise between
/// - ideally distributing datagrams over time
/// - constantly waking up the connection to produce additional datagrams
///
/// Too short burst intervals means we will never meet them since the timer
/// accuracy in user-space is not high enough. If we miss the interval by more
/// than 25%, we will lose that part of the congestion window since no additional
/// tokens for the extra-elapsed time can be stored.
///
/// Too long burst intervals make pacing less effective.
fn optimal_capacity(
    smoothed_rtt: Duration,
    window: u64,
    pacing_rate: Option<u64>,
    mtu: u16,
) -> u64 {
    let min_burst = MIN_BURST_SIZE * u64::from(mtu);
    let max_burst = MAX_BURST_SIZE * u64::from(mtu);
    if let Some(rate) = pacing_rate {
        let interval = if smoothed_rtt.is_zero() {
            BURST_INTERVAL_NANOS
        } else {
            smoothed_rtt
                .as_nanos()
                .clamp(MIN_BURST_INTERVAL_NANOS, BURST_INTERVAL_NANOS)
        };
        let burst =
            u64::try_from((u128::from(rate) * interval) / 1_000_000_000).unwrap_or(u64::MAX);
        return burst.min(window).clamp(u64::from(mtu), max_burst);
    }

    let rtt = smoothed_rtt.as_nanos().max(1);
    let interval = if smoothed_rtt.is_zero() {
        BURST_INTERVAL_NANOS
    } else {
        rtt.min(BURST_INTERVAL_NANOS)
    };
    let capacity = u64::try_from((u128::from(window) * interval) / rtt).unwrap_or(u64::MAX);

    // Small bursts are less efficient (no GSO), could increase latency and don't effectively
    // use the channel's buffer capacity. Large bursts might block the connection on sending.
    capacity.clamp(min_burst, max_burst)
}

/// Minimum burst interval for rate-paced flows (`1ms`), matching user-space timer wheel precision.
const MIN_BURST_INTERVAL_NANOS: u128 = 1_000_000;

/// The burst interval
///
/// The capacity will we refilled in 4/5 of that time.
/// 2ms is chosen here since framework timers might have 1ms precision.
/// If kernel-level pacing is supported later a higher time here might be
/// more applicable.
const BURST_INTERVAL_NANOS: u128 = 2_000_000; // 2ms

/// Allows some usage of GSO, and doesn't slow down the handshake.
const MIN_BURST_SIZE: u64 = 10;

/// Creating 256 packets took 1ms in a benchmark, so larger bursts don't make sense.
const MAX_BURST_SIZE: u64 = 256;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn does_not_panic_on_bad_instant() {
        let old_instant = Instant::now();
        let new_instant = old_instant + Duration::from_micros(15);
        let rtt = Duration::from_micros(400);

        assert!(
            Pacer::new(rtt, 30000, 1500, new_instant)
                .delay(Duration::from_micros(0), 0, 1500, 1, None, old_instant)
                .is_none()
        );
        assert!(
            Pacer::new(rtt, 30000, 1500, new_instant)
                .delay(Duration::from_micros(0), 1600, 1500, 1, None, old_instant)
                .is_none()
        );
        assert!(
            Pacer::new(rtt, 30000, 1500, new_instant)
                .delay(
                    Duration::from_micros(0),
                    1500,
                    1500,
                    3000,
                    None,
                    old_instant
                )
                .is_none()
        );
    }

    #[test]
    fn derives_initial_capacity() {
        let window = 2_000_000;
        let mtu = 1500;
        let rtt = Duration::from_millis(50);
        let now = Instant::now();

        let pacer = Pacer::new(rtt, window, mtu, now);
        assert_eq!(
            pacer.capacity,
            (window as u128 * BURST_INTERVAL_NANOS / rtt.as_nanos()) as u64
        );
        assert_eq!(pacer.tokens, pacer.capacity);

        let pacer = Pacer::new(Duration::from_millis(0), window, mtu, now);
        assert_eq!(pacer.capacity, MAX_BURST_SIZE * mtu as u64);
        assert_eq!(pacer.tokens, pacer.capacity);

        let pacer = Pacer::new(rtt, 1, mtu, now);
        assert_eq!(pacer.capacity, MIN_BURST_SIZE * mtu as u64);
        assert_eq!(pacer.tokens, pacer.capacity);
    }

    #[test]
    fn adjusts_capacity() {
        let window = 2_000_000;
        let mtu = 1500;
        let rtt = Duration::from_millis(50);
        let now = Instant::now();

        let mut pacer = Pacer::new(rtt, window, mtu, now);
        assert_eq!(
            pacer.capacity,
            (window as u128 * BURST_INTERVAL_NANOS / rtt.as_nanos()) as u64
        );
        assert_eq!(pacer.tokens, pacer.capacity);
        let initial_tokens = pacer.tokens;

        pacer.delay(rtt, mtu as u64, mtu, window * 2, None, now);
        assert_eq!(
            pacer.capacity,
            (2 * window as u128 * BURST_INTERVAL_NANOS / rtt.as_nanos()) as u64
        );
        assert_eq!(pacer.tokens, initial_tokens);

        pacer.delay(rtt, mtu as u64, mtu, window / 2, None, now);
        assert_eq!(
            pacer.capacity,
            (window as u128 / 2 * BURST_INTERVAL_NANOS / rtt.as_nanos()) as u64
        );
        assert_eq!(pacer.tokens, initial_tokens / 2);

        pacer.delay(rtt, mtu as u64, mtu * 2, window, None, now);
        assert_eq!(
            pacer.capacity,
            (window as u128 * BURST_INTERVAL_NANOS / rtt.as_nanos()) as u64
        );

        pacer.delay(rtt, mtu as u64, 20_000, window, None, now);
        assert_eq!(pacer.capacity, 20_000_u64 * MIN_BURST_SIZE);
    }

    #[test]
    fn computes_pause_correctly() {
        let window = 2_000_000u64;
        let mtu = 1000;
        let rtt = Duration::from_millis(50);
        let old_instant = Instant::now();

        let mut pacer = Pacer::new(rtt, window, mtu, old_instant);
        let packet_capacity = pacer.capacity / mtu as u64;

        for _ in 0..packet_capacity {
            assert_eq!(
                pacer.delay(rtt, mtu as u64, mtu, window, None, old_instant),
                None,
                "When capacity is available packets should be sent immediately"
            );

            pacer.on_transmit(mtu);
        }

        let pace_duration = Duration::from_nanos((BURST_INTERVAL_NANOS * 4 / 5) as u64);

        assert_eq!(
            pacer
                .delay(rtt, mtu as u64, mtu, window, None, old_instant)
                .expect("Send must be delayed")
                .duration_since(old_instant),
            pace_duration
        );

        // Refill half of the tokens
        assert_eq!(
            pacer.delay(
                rtt,
                mtu as u64,
                mtu,
                window,
                None,
                old_instant + pace_duration / 2
            ),
            None
        );
        assert_eq!(pacer.tokens, pacer.capacity / 2);

        for _ in 0..packet_capacity / 2 {
            assert_eq!(
                pacer.delay(rtt, mtu as u64, mtu, window, None, old_instant),
                None,
                "When capacity is available packets should be sent immediately"
            );

            pacer.on_transmit(mtu);
        }

        // Refill all capacity by waiting more than the expected duration
        assert_eq!(
            pacer.delay(
                rtt,
                mtu as u64,
                mtu,
                window,
                None,
                old_instant + pace_duration * 3 / 2
            ),
            None
        );
        assert_eq!(pacer.tokens, pacer.capacity);
    }

    #[test]
    fn sub_2ms_rtt_clamps_burst_and_respects_controller_rate() {
        let now = Instant::now();
        let mtu = 1452u16;
        let rtt = Duration::from_micros(1160); // 1.16 ms
        let window = 220_000u64;

        // Window-based pacing on sub-2ms RTT must clamp interval to `rtt`, never inflating burst
        // capacity to `window * 2ms / 1.16ms` (~379 KB -> 371.7 KB > window).
        let window_pacer = Pacer::new(rtt, window, mtu, now);
        assert_eq!(window_pacer.capacity, window);

        // Rate-based pacing (e.g. BBR at 30 MB/s with an aggregation-inflated 220 KB cwnd) must
        // size the burst bucket and refill delay from the controller's pacing rate rather than
        // emitting a 371 KB zero-delay burst.
        let mut pacer = Pacer::new(Duration::from_millis(100), window, mtu, now);
        let rate = 30_000_000u64; // 30 MB/s -> 34,800 B over 1.16 ms
        assert_eq!(
            pacer.delay(rtt, u64::from(mtu), mtu, window, Some(rate), now),
            None
        );
        assert_eq!(pacer.capacity, 34_800);
        assert!(pacer.tokens <= 34_800);

        while pacer
            .delay(rtt, u64::from(mtu), mtu, window, Some(rate), now)
            .is_none()
        {
            pacer.on_transmit(mtu);
        }
        let wake = pacer
            .delay(rtt, u64::from(mtu), mtu, window, Some(rate), now)
            .expect("must pace once burst tokens drain");
        let pause = wake.duration_since(now);
        assert!(
            (Duration::from_micros(1100)..=Duration::from_micros(1200)).contains(&pause),
            "expected ~1.16 ms refill pause at 30 MB/s, got {pause:?}"
        );
        assert_eq!(
            pacer.delay(rtt, u64::from(mtu), mtu, window, Some(rate), wake),
            None,
            "ceil delay must refill enough tokens on wakeup without an extra 1 ns stall"
        );
    }
}
