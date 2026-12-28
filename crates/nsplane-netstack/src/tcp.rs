//! The application side of a TCP connection.

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::num::NonZeroU64;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use smoltcp::iface::SocketHandle;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, watch};

use crate::flow::{FlowControl, FlowState, Undelivered};

/// Progress of the application's write half.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WriteHalf {
    /// Writes are accepted.
    Open,
    /// The application shut its write half down; FIN follows the buffered bytes.
    Shutdown,
    /// The FIN is queued in the socket (or the socket can no longer send).
    FinSent,
    /// The application aborted the connection: an RST instead of a FIN.
    Aborted,
}

/// State shared between a [`TcpConnection`] and the driver.
///
/// `rx` holds bytes the stack received and the application has not read yet; `tx` holds
/// bytes the application wrote and the stack has not taken yet. Both are bounded by the
/// stream buffer size, except that bytes still in a terminal socket move into `rx` in one
/// go (bounded by the socket's receive buffer).
#[derive(Debug)]
pub(crate) struct Shared {
    pub(crate) rx: VecDeque<u8>,
    /// The peer's FIN arrived and every byte before it is in `rx`.
    pub(crate) rx_eof: bool,
    /// Application bytes consumed since the receive tuner last sampled the stream.
    pub(crate) app_read: Option<usize>,
    pub(crate) reader: Option<Waker>,
    pub(crate) tx: VecDeque<u8>,
    pub(crate) write_half: WriteHalf,
    pub(crate) writer: Option<Waker>,
    /// The application dropped the connection.
    pub(crate) app_dropped: bool,
    /// The driver released the connection: the socket is gone (or the stack stopped).
    pub(crate) released: bool,
    /// Why the stream ended without the peer's FIN: a reset by the peer or the idle
    /// timeout. Reads return it once the bytes before it are read.
    pub(crate) error: Option<io::ErrorKind>,
    pub(crate) capacity: usize,
}

impl Shared {
    pub(crate) const fn new(capacity: usize) -> Self {
        Self {
            rx: VecDeque::new(),
            rx_eof: false,
            app_read: None,
            reader: None,
            tx: VecDeque::new(),
            write_half: WriteHalf::Open,
            writer: None,
            app_dropped: false,
            released: false,
            error: None,
            capacity,
        }
    }

    pub(crate) fn wake_reader(&mut self) {
        if let Some(waker) = self.reader.take() {
            waker.wake();
        }
    }

    pub(crate) fn wake_writer(&mut self) {
        if let Some(waker) = self.writer.take() {
            waker.wake();
        }
    }
}

/// Send progress of a connection, written by the driver once per turn and read without a
/// lock by [`TcpConnection::unacked`] and [`TcpConnection::last_ack`].
#[derive(Debug)]
pub(crate) struct Progress {
    /// The instant `last_ack` counts from.
    epoch: Instant,
    unacked: AtomicU32,
    /// Microseconds after `epoch` plus one when the peer last acknowledged data; zero
    /// before it ever did.
    last_ack: AtomicU64,
}

impl Progress {
    pub(crate) const fn new(epoch: Instant) -> Self {
        Self {
            epoch,
            unacked: AtomicU32::new(0),
            last_ack: AtomicU64::new(0),
        }
    }

    /// Records the bytes in the socket not acknowledged yet.
    pub(crate) fn set_unacked(&self, unacked: usize) {
        let unacked = u32::try_from(unacked).unwrap_or(u32::MAX);
        self.unacked.store(unacked, Ordering::Relaxed);
    }

    /// Records an acknowledgement `micros` after the epoch.
    pub(crate) fn set_last_ack(&self, micros: u64) {
        self.last_ack
            .store(micros.saturating_add(1), Ordering::Relaxed);
    }
}

/// The connections of a stack that have work for the driver: those the application
/// signalled and those whose socket changed in smoltcp, each queued once.
#[derive(Debug)]
pub(crate) struct Dirty {
    queue: Mutex<Vec<SocketHandle>>,
    driver: Arc<Notify>,
}

impl Dirty {
    pub(crate) const fn new(driver: Arc<Notify>) -> Self {
        Self {
            queue: Mutex::new(Vec::new()),
            driver,
        }
    }

    /// What wakes the driver.
    pub(crate) fn driver(&self) -> &Notify {
        &self.driver
    }

    /// Moves the queued connections to the end of `visit`.
    pub(crate) fn drain_into(&self, visit: &mut Vec<SocketHandle>) {
        visit.append(&mut self.queue.lock().unwrap_or_else(PoisonError::into_inner));
    }
}

/// One connection's place in the [`Dirty`] queue of its stack.
///
/// The flag is the request for a visit: it is set with the queue entry and taken by the
/// driver right before it bridges the connection, so a signal that arrives later queues
/// the connection again, and a queue entry without the flag (left by a pass over every
/// connection, or of a released connection whose socket slot was reused) is skipped.
#[derive(Debug)]
pub(crate) struct Mark {
    handle: SocketHandle,
    queued: AtomicBool,
    dirty: Arc<Dirty>,
}

impl Mark {
    pub(crate) const fn new(handle: SocketHandle, dirty: Arc<Dirty>) -> Self {
        Self {
            handle,
            queued: AtomicBool::new(false),
            dirty,
        }
    }

    /// Queues the connection for the driver's next bridge pass, without waking the driver:
    /// for changes the driver itself observes or causes (smoltcp's socket wakers fire
    /// inside its poll).
    pub(crate) fn set(&self) {
        if !self.queued.swap(true, Ordering::AcqRel) {
            self.dirty
                .queue
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(self.handle);
        }
    }

    /// Takes the request for a visit; whether there was one.
    pub(crate) fn take(&self) -> bool {
        self.queued.swap(false, Ordering::AcqRel)
    }

    /// Whether a request for a visit is pending.
    #[cfg(test)]
    pub(crate) fn is_set(&self) -> bool {
        self.queued.load(Ordering::Acquire)
    }

    /// Queues the connection and wakes the driver: the application's side changed. Called
    /// after the change is visible under the connection's lock, so the visit sees it.
    fn signal(&self) {
        self.set();
        self.dirty.driver.notify_one();
    }
}

impl Wake for Mark {
    fn wake(self: Arc<Self>) {
        self.set();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.set();
    }
}

/// Locks `shared`, ignoring poisoning (the state stays consistent at every unlock).
pub(crate) fn lock(shared: &Mutex<Shared>) -> MutexGuard<'_, Shared> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

fn broken_pipe() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "connection closed")
}

pub(crate) fn revoked() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "flow revoked")
}

/// A TCP connection whose local endpoint is the stack.
///
/// Reads return the bytes the peer sent and then `Ok(0)` once the peer's FIN arrived
/// (and every byte before it was read); writes keep working after that, so a peer that
/// half-closed still gets its response. A stream the peer reset ends with
/// [`io::ErrorKind::ConnectionReset`] after the bytes received before the reset, and one
/// a timeout of the stack reset with [`io::ErrorKind::TimedOut`], never with `Ok(0)`. Shutting the write half down
/// ([`AsyncWrite::poll_shutdown`], `AsyncWriteExt::shutdown`) sends a FIN once the
/// buffered bytes are handed to the stack, while reads keep working. Writes fail with
/// [`io::ErrorKind::BrokenPipe`] after a shutdown, after the connection was reset or
/// timed out, and once the stack stopped.
///
/// Dropping the connection closes it gracefully (FIN after the buffered bytes) and
/// discards bytes that arrive afterwards; the socket and its tuple stay with the stack
/// until the close completes. [`abort`](Self::abort) resets the connection instead and
/// releases it after its RST can be dispatched.
/// [`control`](Self::control) revokes it without sending anything; every operation then
/// fails with [`io::ErrorKind::ConnectionAborted`].
///
/// Silence alone does not end a connection. The stack resets it, with an RST to the peer:
///
/// - when the peer sent no segment for
///   [`NetStackConfig::tcp_peer_timeout`](crate::NetStackConfig::tcp_peer_timeout) (5 minutes
///   by default). Any segment counts, and the stack probes a quiet connection, so a live peer
///   keeps it open without application bytes;
/// - when no application bytes moved in either direction for
///   [`NetStackConfig::tcp_idle_timeout`](crate::NetStackConfig::tcp_idle_timeout), if set (it
///   is not by default). ACKs and probes do not count;
/// - when it was dropped and no bytes moved for 5 minutes, or for `tcp_idle_timeout` if that
///   is shorter, for example because the peer never closes its side.
pub struct TcpConnection {
    shared: Arc<Mutex<Shared>>,
    progress: Arc<Progress>,
    mark: Arc<Mark>,
    local: SocketAddr,
    peer: SocketAddr,
    terminal: watch::Receiver<bool>,
    flow: Arc<FlowState>,
}

impl TcpConnection {
    pub(crate) const fn new(
        shared: Arc<Mutex<Shared>>,
        progress: Arc<Progress>,
        mark: Arc<Mark>,
        local: SocketAddr,
        peer: SocketAddr,
        terminal: watch::Receiver<bool>,
        flow: Arc<FlowState>,
    ) -> Self {
        Self {
            shared,
            progress,
            mark,
            local,
            peer,
            terminal,
            flow,
        }
    }

    /// The connection's control, which can revoke it from any task; see [`FlowControl`].
    pub fn control(&self) -> FlowControl {
        FlowControl::new(Arc::clone(&self.flow))
    }

    /// The ingress label of the connection: the tag the consumer set on its SYN (see
    /// [`NetStackHandle::revoke_label`](crate::NetStackHandle::revoke_label)), or `None` for
    /// an unlabeled connection and for one opened with
    /// [`connect_tcp`](crate::NetStackHandle::connect_tcp).
    pub fn ingress_label(&self) -> Option<NonZeroU64> {
        self.flow.label()
    }

    /// The state of the connection's lifetime.
    pub(crate) const fn flow(&self) -> &Arc<FlowState> {
        &self.flow
    }

    /// The stack's end of the connection: the destination of the peer's SYN for an
    /// accepted connection. With
    /// [`NetStackConfig::transparent`](crate::NetStackConfig::transparent) that is the
    /// original destination, which need not be one of the stack's addresses.
    pub const fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// The peer's end of the connection: the source of its SYN for an accepted
    /// connection, also with
    /// [`NetStackConfig::transparent`](crate::NetStackConfig::transparent).
    pub const fn peer_addr(&self) -> SocketAddr {
        self.peer
    }

    /// Waits until the stack has released the connection's socket.
    ///
    /// After this resolves the socket emits no new packets, but output such as the final
    /// ACK can still be queued. Before releasing external correlation state, keep receiving
    /// until [`NetStackSource::tcp_egress_drained`](crate::NetStackSource::tcp_egress_drained)
    /// is true and finish forwarding packets already taken from the source. The
    /// socket is released once it is closed (or in TIME-WAIT) and every received byte was
    /// read, or after a timeout of the stack, or when the stack stops.
    pub async fn terminated(&self) {
        let mut terminal = self.terminal.clone();
        // An error means the driver is gone, which releases every connection.
        let _ = terminal.wait_for(|terminal| *terminal).await;
    }

    /// Resets the connection and releases it after its RST can be dispatched.
    ///
    /// The stack sends an RST to the peer instead of the FIN a drop sends, discards the
    /// bytes not read or not taken yet, and releases the socket once the RST can be
    /// dispatched. Egress backpressure can delay release across driver turns; it does not
    /// wait for the peer, TIME-WAIT or a timeout. After release
    /// [`NetStackHandle::owns`](crate::NetStackHandle::owns) no
    /// longer reports the connection's tuple, its local port can be connected from again,
    /// and the release [`terminated`](Self::terminated) waits for has happened. A
    /// connection the peer already reset or closed is only released; no RST is sent.
    pub fn abort(self) {
        let mut shared = lock(&self.shared);
        shared.write_half = WriteHalf::Aborted;
        shared.app_dropped = true;
        // Drop notifies the driver.
    }

    /// Bytes handed to the stack's socket that the peer has not acknowledged yet.
    ///
    /// This is SND.NXT - SND.UNA plus the bytes the socket holds back for the peer's window
    /// or the congestion window, so it stays above zero while the peer makes no progress.
    /// Bytes still waiting in the connection's own buffer (written but not taken by the
    /// stack yet) are not counted. The driver updates it once per turn; it keeps its last
    /// value after the connection closed and drops to zero on a reset.
    pub fn unacked(&self) -> u32 {
        self.progress.unacked.load(Ordering::Relaxed)
    }

    /// When the stack last saw the peer acknowledge new data (SND.UNA advance), or `None`
    /// before the peer acknowledged any data.
    ///
    /// The driver notices an acknowledgement in the turn that processes it, so the instant
    /// is that turn's time. The value stays readable after the connection closed.
    pub fn last_ack(&self) -> Option<Instant> {
        match self.progress.last_ack.load(Ordering::Relaxed) {
            0 => None,
            micros => Some(self.progress.epoch + Duration::from_micros(micros - 1)),
        }
    }

    /// The barrier behind [`terminated`](Self::terminated), observable after an abort.
    #[cfg(test)]
    pub(crate) fn terminal(&self) -> watch::Receiver<bool> {
        self.terminal.clone()
    }

    /// Bytes received and not read yet.
    #[cfg(test)]
    pub(crate) fn buffered(&self) -> usize {
        lock(&self.shared).rx.len()
    }
}

impl fmt::Debug for TcpConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpConnection")
            .field("local", &self.local)
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

impl AsyncRead for TcpConnection {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut shared = lock(&self.shared);
        // Under the lock: a revoke sets the flag before it locks to wake the waiters.
        if self.flow.is_revoked() {
            return Poll::Ready(Err(revoked()));
        }
        if shared.rx.is_empty() {
            if let Some(kind) = shared.error {
                return Poll::Ready(Err(io::Error::from(kind)));
            }
            if shared.rx_eof || shared.released {
                return Poll::Ready(Ok(()));
            }
            shared.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let before = shared.rx.len();
        let n = before.min(buf.remaining());
        let (front, back) = shared.rx.as_slices();
        let from_front = n.min(front.len());
        buf.put_slice(&front[..from_front]);
        buf.put_slice(&back[..n - from_front]);
        shared.rx.drain(..n);
        if let Some(read) = &mut shared.app_read {
            *read = read.saturating_add(n);
        }
        // The driver stops moving bytes while `rx` is full and reaps a terminal socket
        // only once `rx` is empty; both need it to run again.
        let wake = before >= shared.capacity || shared.rx.is_empty();
        drop(shared);
        if wake {
            self.mark.signal();
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for TcpConnection {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut shared = lock(&self.shared);
        // Under the lock: a revoke sets the flag before it locks to wake the waiters.
        if self.flow.is_revoked() {
            return Poll::Ready(Err(revoked()));
        }
        if shared.released || shared.write_half != WriteHalf::Open {
            return Poll::Ready(Err(broken_pipe()));
        }
        let room = shared.capacity.saturating_sub(shared.tx.len());
        if room == 0 {
            shared.writer = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = room.min(buf.len());
        shared.tx.extend(&buf[..n]);
        drop(shared);
        self.mark.signal();
        Poll::Ready(Ok(n))
    }

    /// Waits until every written byte is handed to the stack's socket.
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut shared = lock(&self.shared);
        // Under the lock: a revoke sets the flag before it locks to wake the waiters.
        if self.flow.is_revoked() {
            return Poll::Ready(Err(revoked()));
        }
        if shared.tx.is_empty() {
            return Poll::Ready(Ok(()));
        }
        if shared.released {
            return Poll::Ready(Err(broken_pipe()));
        }
        shared.writer = Some(cx.waker().clone());
        Poll::Pending
    }

    /// Shuts the write half down and waits until the FIN is queued behind the written bytes.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut shared = lock(&self.shared);
        // Under the lock: a revoke sets the flag before it locks to wake the waiters.
        if self.flow.is_revoked() {
            return Poll::Ready(Err(revoked()));
        }
        if shared.write_half == WriteHalf::FinSent || shared.released {
            return Poll::Ready(Ok(()));
        }
        let notify = shared.write_half == WriteHalf::Open;
        shared.write_half = WriteHalf::Shutdown;
        shared.writer = Some(cx.waker().clone());
        drop(shared);
        if notify {
            self.mark.signal();
        }
        Poll::Pending
    }
}

impl Drop for TcpConnection {
    /// Closes the connection; one dropped before it was handed out (with the accept queue)
    /// ends its lifetime undelivered.
    fn drop(&mut self) {
        self.flow.undeliver(Undelivered::AcceptQueueGone);
        lock(&self.shared).app_dropped = true;
        self.mark.signal();
    }
}
