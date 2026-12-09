//! Goodput through two stacks with a bounded, in-order, delayed carrier.

#![allow(
    clippy::print_stdout,
    reason = "Report goodput and ring capacity for comparisons."
)]

use futures_core::Stream;
use std::collections::VecDeque;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nsplane::{PacketBuf, PacketSink, PacketSource, PeerId};
use nsplane_netstack::{
    NetStack, NetStackConfig, NetStackHandle, NetStackSink, NetStackSource, NetStackStats,
    TcpAutoTune, TcpConnection, TcpMemoryBudget,
};
use nsplane_packet::{IpPacket, TcpHeader, protocol};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, sleep_until, timeout};

const START: usize = 64 * 1024;
const MAX: usize = 2_500_000;
const BUDGET: usize = 2 * MAX;
const WARMUP: Duration = Duration::from_secs(4);
const DELAY_MS: u64 = 40;
const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const SERVER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const PORT: u16 = 7000;
const CHUNK: [u8; 16 * 1024] = [0x5a; 16 * 1024];

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn stack(ip: Ipv4Addr, tuning: Option<TcpAutoTune>, tx: usize) -> (NetStack, NetStackHandle) {
    NetStack::new(stack_config(ip, tuning, tx))
}

fn stack_config(ip: Ipv4Addr, tuning: Option<TcpAutoTune>, tx: usize) -> NetStackConfig {
    let mut config = NetStackConfig::new(vec![(ip.into(), 32)], 1420);
    config.tcp_rx_buffer = Some(START);
    config.tcp_tx_buffer = Some(tx);
    config.tcp_auto_tune = tuning;
    config.ingress_capacity = 64;
    config.egress_capacity = 64;
    config
}

fn tuned(budget: usize) -> io::Result<TcpAutoTune> {
    TcpAutoTune::new(TcpMemoryBudget::new(budget, 0)?)
}

#[derive(Debug)]
struct DataSegment {
    seq: u32,
    end: u32,
    at: Instant,
}

// Drop the ninth and eleventh payload-bearing emissions, after startup has sampled RTT.
const PACED_LOSSES: [usize; 2] = [8, 10];

#[derive(Clone, Debug, Default)]
enum Loss {
    #[default]
    None,
    Random {
        per_mille: u64,
        seed: u64,
        from: Instant,
    },
    TailDrop,
    DataSegments(Arc<Mutex<Vec<DataSegment>>>),
}

#[derive(Clone)]
struct Carrier {
    delay_ms: Arc<AtomicU64>,
    rx_window: Arc<AtomicU16>,
    rx_ack: Arc<AtomicU32>,
    drops: Arc<AtomicUsize>,
    max_flight: usize,
    drop_syn_ack: bool,
    jitter: bool,
}

impl Default for Carrier {
    fn default() -> Self {
        Self {
            delay_ms: Arc::new(AtomicU64::new(DELAY_MS)),
            rx_window: Arc::new(AtomicU16::new(u16::MAX)),
            rx_ack: Arc::default(),
            drops: Arc::default(),
            max_flight: 8192,
            drop_syn_ack: false,
            jitter: false,
        }
    }
}

struct Link {
    loss: Loss,
    /// Packets waiting for serialization, excluding propagation.
    queue: VecDeque<(Instant, usize)>,
    queued_bytes: usize,
    packets: usize,
    capture: bool,
    carrier: Carrier,
}

impl Link {
    fn delivery_at(&mut self, packet: &PacketBuf, now: Instant) -> Option<Instant> {
        if self.capture
            && let Ok(ip) = IpPacket::parse(packet.as_packet())
            && ip.protocol() == protocol::TCP
            && let Ok((tcp, _)) = TcpHeader::parse(ip.payload())
        {
            if tcp.flags() & 0x12 == 0x12 && self.carrier.drop_syn_ack {
                self.carrier.drop_syn_ack = false;
                return None;
            }
            self.carrier
                .rx_window
                .store(tcp.window(), Ordering::Relaxed);
            self.carrier.rx_ack.store(tcp.ack(), Ordering::Relaxed);
        }
        self.packets += 1;
        let jitter =
            u64::from(self.carrier.jitter && self.capture && self.packets.is_multiple_of(23)) * 24;
        let delay = Duration::from_millis(self.carrier.delay_ms.load(Ordering::Relaxed) + jitter);
        match &mut self.loss {
            Loss::Random {
                per_mille,
                seed,
                from,
            } if now >= *from => {
                *seed ^= *seed << 13;
                *seed ^= *seed >> 7;
                *seed ^= *seed << 17;
                if *seed % 1000 < *per_mille {
                    self.carrier.drops.fetch_add(1, Ordering::Relaxed);
                    return None;
                }
            }
            Loss::DataSegments(trace)
                if let Ok(ip) = IpPacket::parse(packet.as_packet())
                    && ip.protocol() == protocol::TCP
                    && let Ok((tcp, data)) = TcpHeader::parse(ip.payload())
                    && !data.is_empty()
                    && let Ok(len) = u32::try_from(data.len()) =>
            {
                let mut trace = trace
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let drop = PACED_LOSSES.contains(&trace.len());
                trace.push(DataSegment {
                    seq: tcp.seq(),
                    end: tcp.seq().wrapping_add(len),
                    at: now,
                });
                if drop {
                    self.carrier.drops.fetch_add(1, Ordering::Relaxed);
                    return None;
                }
            }
            Loss::TailDrop => return self.serialize(packet.len(), now).map(|at| at + delay),
            _ => {}
        }
        Some(now + delay)
    }

    fn serialize(&mut self, len: usize, now: Instant) -> Option<Instant> {
        // 20 Mbit/s serialization with a 128 KiB drop-tail queue.
        const QUEUE_BYTES: usize = 128 * 1024;
        while self.queue.front().is_some_and(|(at, _)| *at <= now) {
            if let Some((_, bytes)) = self.queue.pop_front() {
                self.queued_bytes -= bytes;
            }
        }
        if self.queued_bytes + len > QUEUE_BYTES {
            self.carrier.drops.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let available = self.queue.back().map_or(now, |(at, _)| *at);
        let at = available + Duration::from_micros((len as u64 * 2).div_ceil(5));
        self.queue.push_back((at, len));
        self.queued_bytes += len;
        Some(at)
    }
}

fn link(
    tasks: &mut JoinSet<io::Result<()>>,
    mut source: NetStackSource,
    sink: NetStackSink,
    mut link: Link,
) {
    tasks.spawn(async move {
        let mut flight: VecDeque<(Instant, PacketBuf)> = VecDeque::new();
        loop {
            let ready = flight.front().map(|(at, _)| *at);
            tokio::select! {
                biased;
                () = async {
                    if let Some(at) = ready {
                        sleep_until(at).await;
                    }
                }, if ready.is_some() => {
                    if let Some((_, packet)) = flight.pop_front() {
                        // Waiting for the sink here also stops reading the source.
                        sink.send(packet, PeerId::new(0)).await?;
                    }
                }
                packet = source.recv(), if flight.len() < link.carrier.max_flight => {
                    let packet = packet?;
                    if let Some(at) = link.delivery_at(&packet, Instant::now()) {
                        flight.push_back((at, packet));
                    }
                }
            }
        }
    });
}

struct Pair {
    client: NetStackHandle,
    server: NetStackHandle,
    tasks: JoinSet<io::Result<()>>,
}

fn pair(configs: [Option<TcpAutoTune>; 2], loss: Loss, carrier: &Carrier) -> Pair {
    let [client_config, server_config] = configs;
    link_stacks(
        stack(CLIENT, client_config, START),
        stack(SERVER, server_config, START),
        loss,
        carrier,
    )
}

fn link_stacks(
    (client, client_handle): (NetStack, NetStackHandle),
    (server, server_handle): (NetStack, NetStackHandle),
    loss: Loss,
    carrier: &Carrier,
) -> Pair {
    let (client_source, client_sink) = client.split();
    let (server_source, server_sink) = server.split();
    let mut tasks = JoinSet::new();
    let reverse = match loss {
        Loss::Random {
            per_mille,
            seed,
            from,
        } => Loss::Random {
            per_mille,
            seed: seed.rotate_left(29),
            from,
        },
        _ => Loss::None,
    };
    link(
        &mut tasks,
        client_source,
        server_sink,
        Link {
            loss,
            queue: VecDeque::new(),
            queued_bytes: 0,
            packets: 0,
            capture: false,
            carrier: carrier.clone(),
        },
    );
    link(
        &mut tasks,
        server_source,
        client_sink,
        Link {
            loss: reverse,
            queue: VecDeque::new(),
            queued_bytes: 0,
            packets: 0,
            capture: true,
            carrier: carrier.clone(),
        },
    );
    Pair {
        client: client_handle,
        server: server_handle,
        tasks,
    }
}

async fn next_connection(
    incoming: &mut (impl Stream<Item = TcpConnection> + Unpin),
) -> Result<TcpConnection, Box<dyn std::error::Error>> {
    let accept = std::future::poll_fn(|cx| Pin::new(&mut *incoming).poll_next(cx));
    timeout(Duration::from_secs(10), accept)
        .await?
        .ok_or_else(|| "accept queue closed".into())
}

async fn write_bulk(mut connection: TcpConnection) -> io::Result<()> {
    loop {
        connection.write_all(&CHUNK).await?;
    }
}

async fn read_bulk(mut connection: TcpConnection) -> io::Result<()> {
    let mut bytes = vec![0; CHUNK.len()];
    loop {
        connection.read_exact(&mut bytes).await?;
    }
}

async fn goodput(
    budget: Option<usize>,
    loss: Loss,
) -> Result<(f64, NetStackStats, NetStackStats), Box<dyn std::error::Error>> {
    let warm_until = Instant::now() + WARMUP;
    let config = budget.map(tuned).transpose()?;
    let carrier = Carrier::default();
    let Pair {
        client,
        server,
        mut tasks,
    } = pair([config.clone(), config], loss.clone(), &carrier);
    let peer = SocketAddr::new(SERVER.into(), PORT);
    let sender = timeout(Duration::from_secs(10), client.connect_tcp(peer)).await??;
    tasks.spawn(write_bulk(sender));
    let mut connection = next_connection(&mut server.incoming_tcp()).await?;
    let mut bytes = vec![0; CHUNK.len()];
    let start = loop {
        timeout(Duration::from_secs(30), connection.read_exact(&mut bytes)).await??;
        if Instant::now() >= warm_until {
            break Instant::now();
        }
    };
    let mut count = 0;
    while start.elapsed() < Duration::from_secs(8) {
        timeout(Duration::from_secs(30), connection.read_exact(&mut bytes)).await??;
        assert_eq!(bytes, CHUNK);
        count += CHUNK.len();
    }
    let rate = f64::from(u32::try_from(count)?) * 8.0 / start.elapsed().as_secs_f64() / 1e6;
    let send = client.stats();
    let recv = server.stats();
    println!(
        "{loss:?}, tuned {}: {rate:.2} Mbit/s, drops {}, tx peak {}, rx peak {}, sender bytes {}, receiver bytes {}",
        budget.is_some(),
        carrier.drops.load(Ordering::Relaxed),
        send.tcp_tx_capacity_peak,
        recv.tcp_rx_capacity_peak,
        send.tcp_buffer_bytes,
        recv.tcp_buffer_bytes,
    );
    Ok((rate, send, recv))
}

#[tokio::test(start_paused = true)]
async fn bulk_exceeds_fixed_window_goodput() -> TestResult {
    let (rate, send, recv) = goodput(Some(BUDGET), Loss::None).await?;
    assert!(rate >= 50.0, "{rate:.2} Mbit/s");
    assert!(recv.tcp_rx_capacity_peak > START as u64);
    assert!(send.tcp_tx_capacity_peak > START as u64);
    assert_eq!(send.egress_full + recv.egress_full, 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn fixed_mode_stays_at_the_fixed_window_rate() -> TestResult {
    let (rate, send, recv) = goodput(None, Loss::None).await?;
    assert!((6.0..7.0).contains(&rate), "{rate:.2} Mbit/s");
    assert_eq!(recv.tcp_rx_capacity_peak, 0);
    assert_eq!(send.tcp_tx_capacity_peak, 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn stopped_reader_keeps_its_start_buffers() -> TestResult {
    let tuning = tuned(BUDGET)?;
    let Pair {
        client,
        server,
        mut tasks,
    } = pair(
        [Some(tuning.clone()), Some(tuning)],
        Loss::None,
        &Carrier::default(),
    );
    let peer = SocketAddr::new(SERVER.into(), PORT);
    let sender = timeout(Duration::from_secs(10), client.connect_tcp(peer)).await??;
    tasks.spawn(write_bulk(sender));
    let mut reader = next_connection(&mut server.incoming_tcp()).await?;
    // Read a small amount, then leave the stream alive with unread data.
    let mut prefix = [0; 1024];
    timeout(Duration::from_secs(10), reader.read_exact(&mut prefix)).await??;
    assert_eq!(prefix, [CHUNK[0]; 1024]);
    sleep(Duration::from_secs(5)).await;
    let stats = server.stats();
    println!("stopped reader: {} bytes", stats.tcp_buffer_bytes);
    assert_eq!(stats.tcp_rx_capacity_peak, 0);
    assert_eq!(stats.tcp_tx_capacity_peak, 0);
    assert!(client.stats().tcp_tx_capacity_peak <= (2 * START) as u64);
    assert_eq!(stats.tcp_buffer_bytes, (2 * START) as u64);
    // Reopening the window still delivers the whole stream.
    let mut bytes = vec![0; CHUNK.len()];
    timeout(Duration::from_secs(10), async {
        for _ in 0..32 {
            reader.read_exact(&mut bytes).await?;
            assert_eq!(bytes, CHUNK);
        }
        Ok::<(), io::Error>(())
    })
    .await??;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn concurrent_streams_share_and_release_the_buffer_budget() -> TestResult {
    const STREAMS: usize = 4;
    const SMALL_BUDGET: usize = (2 * STREAMS + 2) * START;
    let Pair {
        client,
        server,
        mut tasks,
    } = pair(
        [Some(tuned(SMALL_BUDGET)?), Some(tuned(SMALL_BUDGET)?)],
        Loss::None,
        &Carrier::default(),
    );
    let peer = SocketAddr::new(SERVER.into(), PORT);
    let mut incoming = server.incoming_tcp();
    let mut connections = Vec::new();
    for _ in 0..STREAMS {
        let sender = timeout(Duration::from_secs(10), client.connect_tcp(peer)).await??;
        let reader = next_connection(&mut incoming).await?;
        connections.push((sender, reader));
    }
    let mut readers = JoinSet::new();
    let mut writers = JoinSet::new();
    for (sender, reader) in connections {
        writers.spawn(write_bulk(sender));
        readers.spawn(read_bulk(reader));
    }
    sleep(Duration::from_secs(4)).await;
    let peak = [
        client.stats().tcp_buffer_bytes_peak,
        server.stats().tcp_buffer_bytes_peak,
    ];
    assert!(
        peak.iter().all(|&bytes| bytes <= SMALL_BUDGET as u64),
        "{peak:?}"
    );
    println!("four streams: ring peaks {peak:?} / {SMALL_BUDGET} bytes per stack");
    assert!(
        peak.iter()
            .all(|&bytes| bytes > (2 * STREAMS * START) as u64)
    );
    let error = timeout(Duration::from_secs(10), client.connect_tcp(peer))
        .await?
        .err()
        .ok_or("connect unexpectedly exceeded the buffer budget")?;
    assert_eq!(error.kind(), io::ErrorKind::OutOfMemory);
    writers.shutdown().await;
    readers.shutdown().await;
    sleep(Duration::from_secs(5)).await;
    assert_eq!(client.stats().tcp_buffer_bytes, 0);
    assert_eq!(server.stats().tcp_buffer_bytes, 0);
    let _reopened = timeout(Duration::from_secs(10), client.connect_tcp(peer)).await??;
    tasks.shutdown().await;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn goodput_at_seeded_packet_loss() -> TestResult {
    let mut regressions = Vec::new();
    for per_mille in [5, 10] {
        for seed in [0x842c_5843, 0xc413_25f3, 0x9e37_79b9] {
            let loss = |from| Loss::Random {
                per_mille,
                seed,
                from,
            };
            let (fixed, _, _) = goodput(None, loss(Instant::now() + WARMUP)).await?;
            let (tuned, _, recv) = goodput(Some(BUDGET), loss(Instant::now() + WARMUP)).await?;
            assert!(recv.tcp_rx_capacity_peak > START as u64);
            if tuned < fixed {
                regressions.push((per_mille, seed, fixed, tuned));
            }
        }
    }
    assert!(regressions.is_empty(), "{regressions:?}");
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn compare_tail_drop() -> TestResult {
    // Compare both modes on the same serialization rate and byte queue.
    let (fixed, _, _) = goodput(None, Loss::TailDrop).await?;
    let (tuned, _, _) = goodput(Some(BUDGET), Loss::TailDrop).await?;
    assert!(
        tuned >= fixed.max(17.655),
        "tail drop: {tuned:.2} Mbit/s (fixed {fixed:.2})"
    );
    Ok(())
}

async fn read_bytes(reader: &mut TcpConnection, chunks: usize) -> io::Result<()> {
    let mut bytes = vec![0; CHUNK.len()];
    for _ in 0..chunks {
        reader.read_exact(&mut bytes).await?;
        assert_eq!(bytes, CHUNK);
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn stopped_grown_reader_advertises_zero_and_resumes_promptly() -> TestResult {
    let carrier = Carrier::default();
    let tuning = tuned(BUDGET)?;
    let Pair {
        client,
        server,
        mut tasks,
    } = pair([Some(tuning.clone()), Some(tuning)], Loss::None, &carrier);
    let sender = client
        .connect_tcp(SocketAddr::new(SERVER.into(), PORT))
        .await?;
    tasks.spawn(write_bulk(sender));
    let mut reader = next_connection(&mut server.incoming_tcp()).await?;
    timeout(Duration::from_secs(8), async {
        while server.stats().tcp_rx_capacity_peak < 1_000_000 {
            read_bytes(&mut reader, 1).await?;
        }
        Ok::<(), io::Error>(())
    })
    .await??;
    sleep(Duration::from_secs(5)).await;
    assert_eq!(carrier.rx_window.load(Ordering::Relaxed), 0);
    let ack_at_pause = carrier.rx_ack.load(Ordering::Relaxed);
    let start = Instant::now();
    // Check newly acknowledged wire bytes. Reading only the buffered tail proves
    // neither that the sender resumed nor that it avoided its retransmission timer.
    timeout(Duration::from_millis(480), async {
        while carrier
            .rx_ack
            .load(Ordering::Relaxed)
            .wrapping_sub(ack_at_pause)
            < 1380
        {
            read_bytes(&mut reader, 1).await?;
        }
        Ok::<(), io::Error>(())
    })
    .await??;
    println!(
        "grown stopped reader: zero window, resumed in {:?}",
        start.elapsed()
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn receive_only_tracks_path_delay_after_retransmitted_handshake() -> TestResult {
    let carrier = Carrier {
        drop_syn_ack: true,
        ..Carrier::default()
    };
    carrier.delay_ms.store(5, Ordering::Relaxed);
    let tuning = tuned(BUDGET)?;
    let Pair {
        client,
        server,
        mut tasks,
    } = pair([Some(tuning.clone()), Some(tuning)], Loss::None, &carrier);
    let sender = timeout(
        Duration::from_secs(5),
        client.connect_tcp(SocketAddr::new(SERVER.into(), PORT)),
    )
    .await??;
    let mut reader = next_connection(&mut server.incoming_tcp()).await?;
    carrier.delay_ms.store(DELAY_MS, Ordering::Relaxed);
    tasks.spawn(write_bulk(sender));
    timeout(Duration::from_secs(10), async {
        while server.stats().tcp_rx_capacity_peak < 512 * 1024 {
            read_bytes(&mut reader, 1).await?;
        }
        Ok::<(), io::Error>(())
    })
    .await??;
    println!(
        "receive-only after path delay change: {} bytes",
        server.stats().tcp_rx_capacity_peak
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn receive_only_refreshes_rtt_during_transfer() -> TestResult {
    let carrier = Carrier::default();
    carrier.delay_ms.store(5, Ordering::Relaxed);
    let Pair {
        client,
        server,
        mut tasks,
    } = link_stacks(
        stack(CLIENT, None, MAX),
        stack(SERVER, Some(tuned(BUDGET)?), START),
        Loss::None,
        &carrier,
    );
    let sender = client
        .connect_tcp(SocketAddr::new(SERVER.into(), PORT))
        .await?;
    tasks.spawn(write_bulk(sender));
    let mut reader = next_connection(&mut server.incoming_tcp()).await?;
    timeout(Duration::from_secs(2), read_bytes(&mut reader, 4)).await??;
    let before = server.stats().tcp_rx_capacity_peak.max(START as u64);
    carrier.delay_ms.store(DELAY_MS, Ordering::Relaxed);
    timeout(Duration::from_secs(8), async {
        while server.stats().tcp_rx_capacity_peak < (before * 4).max(512 * 1024) {
            read_bytes(&mut reader, 1).await?;
        }
        Ok::<(), io::Error>(())
    })
    .await??;
    println!(
        "receive-only during transfer: {before} -> {} bytes after RTT step",
        server.stats().tcp_rx_capacity_peak,
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn shared_budget_reserves_connections_and_reclaims_idle_send_ring() -> TestResult {
    const LIMIT: usize = 14 * START;
    const RESERVE: usize = 4 * START;
    const STACK_CAP: usize = 9 * START;
    let budget = TcpMemoryBudget::new(LIMIT, RESERVE)?;
    let tuning = TcpAutoTune::new(Arc::clone(&budget))?.with_stack_limit(STACK_CAP)?;
    let Pair {
        client,
        server,
        tasks: _first,
    } = pair(
        [Some(tuning.clone()), Some(tuning.clone())],
        Loss::None,
        &Carrier::default(),
    );
    let target = SocketAddr::new(SERVER.into(), PORT);
    let mut writer = client.connect_tcp(target).await?;
    let mut reader = next_connection(&mut server.incoming_tcp()).await?;
    let send = async {
        for _ in 0..512 {
            writer.write_all(&CHUNK).await?;
        }
        Ok::<(), io::Error>(())
    };
    timeout(Duration::from_secs(15), async {
        tokio::try_join!(send, read_bytes(&mut reader, 512))
    })
    .await??;
    let active = client.stats().tcp_buffer_bytes;
    assert!(active > (2 * START) as u64);
    assert!(budget.peak() <= LIMIT - RESERVE);
    let Pair {
        client: extra,
        server: extra_server,
        tasks: _second,
    } = pair(
        [Some(tuning.clone()), Some(tuning)],
        Loss::None,
        &Carrier::default(),
    );
    let _extra_writer = extra.connect_tcp(target).await?;
    let _extra_reader = next_connection(&mut extra_server.incoming_tcp()).await?;
    assert!(budget.peak() <= LIMIT);
    assert!(client.stats().tcp_buffer_bytes_peak <= STACK_CAP as u64);
    sleep(Duration::from_secs(5)).await;
    println!(
        "shared peak {}/{} bytes, idle sender {} -> {} bytes",
        budget.peak(),
        LIMIT,
        active,
        client.stats().tcp_buffer_bytes
    );
    assert_eq!(client.stats().tcp_buffer_bytes, (2 * START) as u64);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn shared_budget_rejects_inbound_at_exhaustion() -> TestResult {
    let tuning = tuned(2 * START)?;
    let Pair {
        client,
        server,
        tasks: _links,
    } = pair([None, Some(tuning)], Loss::None, &Carrier::default());
    let target = SocketAddr::new(SERVER.into(), PORT);
    let mut incoming = server.incoming_tcp();
    let _first = client.connect_tcp(target).await?;
    let _held = next_connection(&mut incoming).await?;
    let second = timeout(Duration::from_secs(2), client.connect_tcp(target)).await?;
    assert!(second.is_err());
    assert_eq!(server.stats().syn_refused, 1);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn blocking_carriers_keep_ingress_moving_under_bidirectional_pressure() -> TestResult {
    let carrier = Carrier {
        max_flight: 64,
        ..Carrier::default()
    };
    let tuning = TcpAutoTune::with_sizes(TcpMemoryBudget::new(8 * START, 0)?, START, 4 * START)?;
    let Pair {
        client,
        server,
        mut tasks,
    } = pair([Some(tuning.clone()), Some(tuning)], Loss::None, &carrier);
    let target = SocketAddr::new(SERVER.into(), PORT);
    let mut left = client.connect_tcp(target).await?;
    let mut right = next_connection(&mut server.incoming_tcp()).await?;
    let left_local = SocketAddr::new(CLIENT.into(), PORT + 1);
    let right_local = SocketAddr::new(SERVER.into(), PORT + 1);
    let mut udp_left = client.bind_udp(left_local).await?;
    let mut udp_right = server.bind_udp(right_local).await?;
    let left_sender = client.connect_udp(right_local).await?;
    let right_sender = server.connect_udp(left_local).await?;
    for sender in [left_sender, right_sender] {
        tasks.spawn(async move {
            for _ in 0..4096 {
                sender.send(&CHUNK[..1280]).await?;
            }
            Ok(())
        });
    }
    let bulk = async {
        let (mut recv_left, mut send_left) = tokio::io::split(&mut left);
        let (mut recv_right, mut send_right) = tokio::io::split(&mut right);
        let mut bytes_left = vec![0; CHUNK.len()];
        let mut bytes_right = vec![0; CHUNK.len()];
        for _ in 0..64 {
            tokio::try_join!(
                send_left.write_all(&CHUNK),
                send_right.write_all(&CHUNK),
                recv_left.read_exact(&mut bytes_left),
                recv_right.read_exact(&mut bytes_right),
            )?;
            assert_eq!(bytes_left, CHUNK);
            assert_eq!(bytes_right, CHUNK);
        }
        Ok::<(), io::Error>(())
    };
    let udp = async {
        for _ in 0..1024 {
            tokio::try_join!(udp_left.recv_from(), udp_right.recv_from())?;
        }
        Ok::<(), io::Error>(())
    };
    timeout(Duration::from_secs(30), async {
        tokio::try_join!(bulk, udp)
    })
    .await??;
    Ok(())
}

async fn startup_times(
    tuning: Option<TcpAutoTune>,
    jitter: bool,
) -> Result<[Duration; 2], Box<dyn std::error::Error>> {
    const PREFIX: usize = 128 * 1024;
    const REST: usize = 1_000_000 - PREFIX;
    let carrier = Carrier {
        jitter,
        ..Carrier::default()
    };
    let Pair {
        client,
        server,
        mut tasks,
    } = pair([tuning.clone(), tuning], Loss::None, &carrier);
    let start = Instant::now();
    let writer = client
        .connect_tcp(SocketAddr::new(SERVER.into(), PORT))
        .await?;
    tasks.spawn(write_bulk(writer));
    let mut reader = next_connection(&mut server.incoming_tcp()).await?;
    timeout(
        Duration::from_secs(10),
        read_bytes(&mut reader, PREFIX / CHUNK.len()),
    )
    .await??;
    let prefix_time = start.elapsed();
    timeout(Duration::from_secs(10), async {
        read_bytes(&mut reader, REST / CHUNK.len()).await?;
        let mut tail = vec![0; REST % CHUNK.len()];
        reader.read_exact(&mut tail).await?;
        assert_eq!(tail, CHUNK[..tail.len()]);
        Ok::<(), io::Error>(())
    })
    .await??;
    Ok([prefix_time, start.elapsed()])
}

#[tokio::test(start_paused = true)]
async fn first_mb_matches_fixed_without_warmup() -> TestResult {
    for jitter in [false, true] {
        let fixed = startup_times(None, jitter).await?;
        let tuned = startup_times(Some(tuned(BUDGET)?), jitter).await?;
        println!(
            "startup (jitter {jitter}): 128 KiB fixed {:?}, tuned {:?}; 1 MB fixed {:?}, tuned {:?}",
            fixed[0], tuned[0], fixed[1], tuned[1],
        );
        assert!(tuned[1] <= fixed[1]);
    }
    Ok(())
}

async fn write_moderately(writer: &mut TcpConnection) -> io::Result<()> {
    // 12,500 bytes every 20 ms is 5 Mbit/s. The path RTT is 20 ms.
    loop {
        writer.write_all(&CHUNK[..12_500]).await?;
        sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(start_paused = true)]
async fn moderate_receive_only_flow_stays_small() -> TestResult {
    let carrier = Carrier::default();
    carrier.delay_ms.store(10, Ordering::Relaxed);
    let Pair {
        client,
        server,
        mut tasks,
    } = link_stacks(
        stack(CLIENT, None, MAX),
        stack(SERVER, Some(tuned(BUDGET)?), START),
        Loss::None,
        &carrier,
    );
    let mut writer = client
        .connect_tcp(SocketAddr::new(SERVER.into(), PORT))
        .await?;
    tasks.spawn(async move { write_moderately(&mut writer).await });
    let reader = next_connection(&mut server.incoming_tcp()).await?;
    tasks.spawn(read_bulk(reader));
    sleep(Duration::from_secs(60)).await;
    let stats = server.stats();
    println!(
        "moderate receiver peak {}, rings at end {}",
        stats.tcp_rx_capacity_peak, stats.tcp_buffer_bytes
    );
    assert_eq!(stats.tcp_buffer_bytes, (2 * START) as u64);
    assert_eq!(stats.tcp_rx_capacity_peak, 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn grown_receiver_reclaims_during_moderate_transfer() -> TestResult {
    let carrier = Carrier::default();
    let Pair {
        client,
        server,
        mut tasks,
    } = link_stacks(
        stack(CLIENT, None, MAX),
        stack(SERVER, Some(tuned(BUDGET)?), START),
        Loss::None,
        &carrier,
    );
    let mut writer = client
        .connect_tcp(SocketAddr::new(SERVER.into(), PORT))
        .await?;
    let slow = Arc::new(AtomicBool::new(false));
    let sender_slow = Arc::clone(&slow);
    tasks.spawn(async move {
        while !sender_slow.load(Ordering::Relaxed) {
            writer.write_all(&CHUNK).await?;
        }
        write_moderately(&mut writer).await
    });
    let mut reader = next_connection(&mut server.incoming_tcp()).await?;
    timeout(Duration::from_secs(8), async {
        while server.stats().tcp_rx_capacity_peak < 1_000_000 {
            read_bytes(&mut reader, 1).await?;
        }
        Ok::<(), io::Error>(())
    })
    .await??;
    slow.store(true, Ordering::Relaxed);
    carrier.delay_ms.store(10, Ordering::Relaxed);
    let peak = server.stats().tcp_rx_capacity_peak;
    tasks.spawn(read_bulk(reader));
    sleep(Duration::from_secs(5)).await;
    let after_transition = server.stats().tcp_rx_capacity_peak;
    sleep(Duration::from_secs(25)).await;
    let stats = server.stats();
    println!(
        "moderated grown receiver: {peak} rx bytes, {} total rings at end",
        stats.tcp_buffer_bytes
    );
    assert!((2 * START..=3 * START).contains(&usize::try_from(stats.tcp_buffer_bytes)?));
    assert_eq!(stats.tcp_rx_capacity_peak, after_transition);
    assert!(tasks.try_join_next().is_none());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn fixed_buffer_paced_loss_recovery() -> TestResult {
    const LIMIT: Duration = Duration::from_secs(3);
    const RTT: Duration = Duration::from_millis(2 * DELAY_MS);
    let paced_stack = |ip| {
        let mut config = stack_config(ip, None, START);
        config.tcp_send_pacing = true;
        NetStack::new(config)
    };
    let trace = Arc::new(Mutex::new(Vec::new()));
    let carrier = Carrier::default();
    let pair = link_stacks(
        paced_stack(CLIENT),
        paced_stack(SERVER),
        Loss::DataSegments(Arc::clone(&trace)),
        &carrier,
    );
    let payload: Vec<_> = (0_u32..32_768).flat_map(u32::to_le_bytes).collect();
    let start = Instant::now();
    timeout(LIMIT, async {
        let mut sender = pair
            .client
            .connect_tcp(SocketAddr::new(SERVER.into(), PORT))
            .await?;
        let send = async {
            sender.write_all(&payload).await?;
            sender.shutdown().await?;
            Ok::<(), Box<dyn std::error::Error>>(())
        };
        let receive = async {
            let mut receiver = next_connection(&mut pair.server.incoming_tcp()).await?;
            let mut received = Vec::new();
            receiver.read_to_end(&mut received).await?;
            assert_eq!(received, payload);
            Ok::<(), Box<dyn std::error::Error>>(())
        };
        tokio::try_join!(send, receive)
    })
    .await
    .map_err(|_| "paced transfer exceeded its simulated deadline")??;
    let trace = trace.lock().map_err(|_| "packet trace lock poisoned")?;

    let [first, second, ..] = trace.as_slice() else {
        return Err("missing data segments".into());
    };
    // Both segments fit the initial window. The second leaves before any ACK of the first
    // can arrive, so the spacing is between sends with available congestion credit.
    assert_eq!(second.seq, first.end);
    let spacing = second.at - first.at;
    assert!(
        (Duration::from_millis(2)..RTT).contains(&spacing),
        "first two new data segments were not paced: {spacing:?} apart"
    );
    assert_eq!(carrier.drops.load(Ordering::Relaxed), PACED_LOSSES.len());

    // The sender must repair both gaps while it still has new bytes to send.
    let stream_end = first.seq.wrapping_add(u32::try_from(payload.len())?);
    let tail = trace
        .iter()
        .find(|segment| segment.end == stream_end)
        .ok_or("missing the end of the data stream")?;
    let mut recovery_times = [Duration::ZERO; PACED_LOSSES.len()];
    for (index, ordinal) in PACED_LOSSES.into_iter().enumerate() {
        let dropped = trace.get(ordinal).ok_or("missing scheduled loss")?;
        let repair = trace[ordinal + 1..]
            .iter()
            .find(|segment| segment.seq == dropped.seq)
            .ok_or("dropped TCP data was not retransmitted")?;
        let delay = repair.at - dropped.at;
        assert!(
            delay < 2 * RTT && repair.at < tail.at,
            "segment {ordinal} was retransmitted after {delay:?}; expected recovery within two RTTs during the transfer"
        );
        recovery_times[index] = delay;
    }
    println!(
        "paced transfer completed in {:?} simulated time; first send gap {spacing:?}; repairs {recovery_times:?}",
        start.elapsed()
    );
    Ok(())
}
