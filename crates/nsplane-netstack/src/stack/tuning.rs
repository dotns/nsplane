//! Shared ring accounting and receive/send buffer tuning.

use std::io;
use std::ops::{Deref, DerefMut};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use smoltcp::iface::{SocketHandle, SocketSet};
use smoltcp::socket::{Socket, tcp};
use smoltcp::time::{Duration, Instant};

use crate::config::TcpAutoTune;
use crate::stats::Counters;

/// Owns both the sockets and their charges. The sockets drop before their ledger.
pub(super) struct TcpSockets<'a> {
    pub(super) set: SocketSet<'a>,
    pub(super) budget: Option<StackBudget>,
}

impl<'a> TcpSockets<'a> {
    pub(super) fn new(config: Option<TcpAutoTune>, stats: &Arc<Counters>) -> Self {
        Self {
            set: SocketSet::new(Vec::new()),
            budget: config.map(|config| StackBudget {
                config,
                stats: Arc::clone(stats),
                used: 0,
            }),
        }
    }

    pub(super) fn try_add_tcp(
        &mut self,
        bytes: usize,
        create: impl FnOnce() -> io::Result<tcp::Socket<'a>>,
    ) -> io::Result<SocketHandle> {
        if self
            .budget
            .as_mut()
            .is_some_and(|budget| !budget.reserve(bytes, false))
        {
            return Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                "TCP socket buffer budget exhausted",
            ));
        }
        match create() {
            Ok(socket) => Ok(self.set.add(socket)),
            Err(error) => {
                if let Some(budget) = self.budget.as_mut() {
                    budget.release(bytes);
                }
                Err(error)
            }
        }
    }

    pub(super) fn remove(&mut self, handle: SocketHandle) {
        let socket = self.set.remove(handle);
        if let Some(budget) = self.budget.as_mut() {
            let bytes = match &socket {
                Socket::Tcp(tcp) => tcp.recv_capacity() + tcp.send_capacity(),
                #[allow(unreachable_patterns)]
                _ => 0,
            };
            drop(socket);
            budget.release(bytes);
        }
    }
}

impl<'a> Deref for TcpSockets<'a> {
    type Target = SocketSet<'a>;

    fn deref(&self) -> &Self::Target {
        &self.set
    }
}

impl DerefMut for TcpSockets<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.set
    }
}

pub(super) struct StackBudget {
    config: TcpAutoTune,
    stats: Arc<Counters>,
    used: usize,
}

impl Drop for StackBudget {
    fn drop(&mut self) {
        self.release(self.used);
    }
}

impl StackBudget {
    fn reserve(&mut self, bytes: usize, growth: bool) -> bool {
        let local = self.config.stack_limit.map_or(usize::MAX, |cap| {
            if growth {
                cap - 2 * self.config.start
            } else {
                cap
            }
        });
        let shared = if growth {
            self.config.budget.growth_limit()
        } else {
            self.config.budget.limit()
        };
        if bytes > local.saturating_sub(self.used) || !self.config.budget.reserve(bytes, shared) {
            return false;
        }
        self.used += bytes;
        self.stats
            .tcp_buffer_bytes
            .store(self.used as u64, Ordering::Relaxed);
        self.stats
            .tcp_buffer_bytes_peak
            .fetch_max(self.used as u64, Ordering::Relaxed);
        true
    }

    fn release(&mut self, bytes: usize) {
        self.used -= bytes;
        self.config.budget.release(bytes);
        self.stats
            .tcp_buffer_bytes
            .store(self.used as u64, Ordering::Relaxed);
    }

    /// Reclaim an idle send ring after at least a second and several RTTs.
    pub(super) fn reclaim_send(&mut self, socket: &mut tcp::Socket<'_>, idle: Duration) {
        let settle = socket.receive_rtt().map_or(Duration::ZERO, |rtt| rtt * 4);
        if idle < settle.max(Duration::from_secs(1)) {
            return;
        }
        let before = socket.send_capacity();
        if socket.try_shrink_send_buffer(self.config.start) {
            self.release(before - socket.send_capacity());
        }
    }

    pub(super) fn grow_send(&mut self, socket: &mut tcp::Socket<'_>, queued: usize, limit: usize) {
        let tx = socket.send_capacity();
        if queued == 0 || !socket.may_send() || queued + socket.send_queue() < tx {
            return;
        }
        let desired = socket.congestion_window().saturating_mul(2).min(limit);
        let target = self.growth_target(tx, desired);
        if target <= tx || !self.reserve(target - tx, true) {
            return;
        }
        if socket.try_grow_send_buffer(target) {
            self.stats
                .tcp_tx_capacity_peak
                .fetch_max(target as u64, Ordering::Relaxed);
        } else {
            self.release(target - tx);
        }
    }

    /// Returns whether the receive window grew and may need an immediate update.
    pub(super) fn grow_recv(&mut self, socket: &mut tcp::Socket<'_>, consumed: usize) -> bool {
        let rx = socket.recv_capacity();
        if !socket.may_recv() || consumed < rx - rx / 4 {
            return false;
        }
        let target = self.growth_target(rx, consumed.saturating_mul(2));
        if target <= rx || !self.reserve(target - rx, true) {
            return false;
        }
        let grown = socket.try_grow_recv_buffer(target);
        let actual = socket.recv_capacity();
        if actual < target {
            self.release(target - actual);
        }
        if grown {
            self.stats
                .tcp_rx_capacity_peak
                .fetch_max(actual as u64, Ordering::Relaxed);
        }
        grown
    }

    pub(super) fn reclaim_recv(&mut self, socket: &mut tcp::Socket<'_>, target: usize) {
        let before = socket.recv_capacity();
        if socket.try_shrink_recv_buffer(target.max(self.config.start)) {
            self.release(before - socket.recv_capacity());
        }
    }

    fn growth_target(&self, current: usize, desired: usize) -> usize {
        let local = self
            .config
            .stack_limit
            .map_or(usize::MAX, |cap| cap - 2 * self.config.start);
        let shared = self
            .config
            .budget
            .growth_limit()
            .saturating_sub(self.config.budget.used());
        let room = local.saturating_sub(self.used).min(shared);
        let target = desired
            .min(self.config.max)
            .min(current.saturating_add(room));
        if target == self.config.max || target.saturating_sub(current) >= current / 4 {
            target
        } else {
            current
        }
    }
}

pub(super) fn consume_sample(
    read: &mut usize,
    sampled_at: &mut Option<Instant>,
    now: Instant,
    rtt: Duration,
) -> Option<usize> {
    let since = sampled_at.get_or_insert(now);
    let elapsed = now - *since;
    if elapsed < rtt {
        return None;
    }
    *since = now;
    let consumed = std::mem::take(read);
    let per_rtt = (consumed as u64).saturating_mul(rtt.total_micros()) / elapsed.total_micros();
    Some(usize::try_from(per_rtt).unwrap_or(consumed))
}
