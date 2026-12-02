//! Memory admission and buffer growth for opt-in TCP window tuning.

use std::collections::HashMap;
use std::sync::atomic::Ordering;

use smoltcp::socket::{Socket, tcp};
use smoltcp::time::Instant;

use crate::config::TcpAutoTune;
use crate::stats::Counters;
use crate::tcp::Shared;

use super::Driver;

impl Driver {
    pub(super) fn tcp_buffer_bytes(&self) -> usize {
        // The set owns the rings through the entire socket lifecycle, including
        // listeners, unaccepted connections and deferred aborts.
        self.sockets
            .iter()
            .map(|(_, socket)| match socket {
                Socket::Tcp(tcp) => tcp.recv_capacity() + tcp.send_capacity(),
                #[allow(unreachable_patterns)]
                _ => 0,
            })
            .sum()
    }

    pub(super) fn update_tcp_buffer_gauge(&self) {
        self.stats
            .tcp_buffer_bytes
            .store(self.tcp_buffer_bytes() as u64, Ordering::Relaxed);
    }

    pub(super) fn listener_memory_limit(&self, demand: &HashMap<u16, usize>) -> usize {
        let limit = self.settings.listener_pool;
        match self.settings.tcp_auto_tune {
            Some(tuning) if !demand.is_empty() => {
                // Existing pool sockets were already charged. The pool can keep or
                // reuse those slots and add one slot per pair of initial rings.
                let used = self.tcp_buffer_bytes();
                let additional = tuning.budget.saturating_sub(used) / (2 * tuning.start);
                let held: usize = self.listeners.values().map(Vec::len).sum();
                limit.min(held.saturating_add(additional))
            }
            _ => limit,
        }
    }
}

pub(super) struct Tuning<'a> {
    max: usize,
    remaining: usize,
    stats: &'a Counters,
}

impl<'a> Tuning<'a> {
    pub(super) const fn new(config: TcpAutoTune, used: usize, stats: &'a Counters) -> Self {
        Self {
            max: config.max,
            remaining: config.budget.saturating_sub(used),
            stats,
        }
    }

    /// Returns whether the receive window grew and may need an immediate update.
    pub(super) fn adjust(
        &mut self,
        socket: &mut tcp::Socket<'_>,
        shared: &mut Shared,
        sampled_at: &mut Option<Instant>,
        now: Instant,
        send_limit: usize,
    ) -> bool {
        // Grow only for a backlogged application, in steps with enough headroom
        // for changes in cwnd between bridge passes.
        let tx = socket.send_capacity();
        if !shared.tx.is_empty() && socket.may_send() {
            let target = socket.congestion_window().saturating_mul(2).min(send_limit);
            let target = self.target(tx, target);
            if target > tx
                && (target == self.max || target - tx >= tx / 4)
                && socket.try_grow_send_buffer(target)
            {
                self.remaining -= socket.send_capacity() - tx;
                self.stats
                    .tcp_tx_capacity_peak
                    .fetch_max(socket.send_capacity() as u64, Ordering::Relaxed);
            }
        }

        let rx = socket.recv_capacity();
        let Some(rtt) = socket.measured_rtt() else {
            return false;
        };
        let Some(read) = shared.app_read.as_mut() else {
            return false;
        };
        let since = sampled_at.get_or_insert(now);
        let elapsed = now - *since;
        if elapsed < rtt {
            return false;
        }
        *since = now;
        let consumed = std::mem::take(read);
        // A stale interval can span idle time. Compare consumption per RTT.
        let per_rtt = (consumed as u64).saturating_mul(rtt.total_micros()) / elapsed.total_micros();
        let consumed = usize::try_from(per_rtt).unwrap_or(consumed);
        if shared.app_dropped || !socket.may_recv() || consumed < rx - rx / 4 {
            return false;
        }
        let target = self.target(rx, consumed.saturating_mul(2));
        if !socket.try_grow_recv_buffer(target) {
            return false;
        }
        self.remaining -= socket.recv_capacity() - rx;
        self.stats
            .tcp_rx_capacity_peak
            .fetch_max(socket.recv_capacity() as u64, Ordering::Relaxed);
        true
    }

    fn target(&self, current: usize, desired: usize) -> usize {
        desired
            .min(self.max)
            .min(current.saturating_add(self.remaining))
    }
}
