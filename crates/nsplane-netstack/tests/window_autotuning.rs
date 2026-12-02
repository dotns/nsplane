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
use std::time::Duration;

use nsplane::{PacketBuf, PacketSink, PacketSource, PeerId};
use nsplane_netstack::{
    NetStack, NetStackConfig, NetStackHandle, NetStackSink, NetStackSource, NetStackStats,
    TcpAutoTune, TcpConnection,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, sleep_until, timeout};

const START: usize = 64 * 1024;
const MAX: usize = 2_500_000;
const BUDGET: usize = 2 * MAX;
const WARMUP: Duration = Duration::from_secs(4);
const DELAY: Duration = Duration::from_millis(40);
const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const SERVER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const PORT: u16 = 7000;
const CHUNK: [u8; 16 * 1024] = [0x5a; 16 * 1024];

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn stack(ip: Ipv4Addr, budget: Option<usize>) -> (NetStack, NetStackHandle) {
    let mut config = NetStackConfig::new(vec![(ip.into(), 32)], 1420);
    config.tcp_rx_buffer = Some(START);
    config.tcp_tx_buffer = Some(START);
    config.tcp_auto_tune = budget.map(|budget| TcpAutoTune {
        start: START,
        max: MAX,
        budget,
    });
    config.ingress_capacity = 64;
    config.egress_capacity = 64;
    NetStack::new(config)
}

fn link(
    tasks: &mut JoinSet<io::Result<()>>,
    mut source: NetStackSource,
    sink: NetStackSink,
    mut seed: u64,
    loss: (Instant, u64),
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
                        sink.send(packet, PeerId::new(0)).await?;
                    }
                }
                packet = source.recv(), if flight.len() < 8192 => {
                    let packet = packet?;
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    if Instant::now() < loss.0 || seed % 1000 >= loss.1 {
                        flight.push_back((Instant::now() + DELAY, packet));
                    }
                }
            }
        }
    });
}

fn pair(
    budget: Option<usize>,
    loss: (Instant, u64),
) -> (NetStackHandle, NetStackHandle, JoinSet<io::Result<()>>) {
    let (client, client_handle) = stack(CLIENT, budget);
    let (server, server_handle) = stack(SERVER, budget);
    let (client_source, client_sink) = client.split();
    let (server_source, server_sink) = server.split();
    let mut tasks = JoinSet::new();
    link(&mut tasks, client_source, server_sink, 0x842c_5843, loss);
    link(&mut tasks, server_source, client_sink, 0xc413_25f3, loss);
    (client_handle, server_handle, tasks)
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
    loss_per_mille: u64,
) -> Result<(f64, NetStackStats, NetStackStats), Box<dyn std::error::Error>> {
    let warm_until = Instant::now() + WARMUP;
    let (client, server, mut tasks) = pair(budget, (warm_until, loss_per_mille));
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
        "loss {loss_per_mille} per mille: {rate:.2} Mbit/s, tx peak {}, rx peak {}, sender bytes {}, receiver bytes {}",
        send.tcp_tx_capacity_peak,
        recv.tcp_rx_capacity_peak,
        send.tcp_buffer_bytes,
        recv.tcp_buffer_bytes,
    );
    Ok((rate, send, recv))
}

#[tokio::test(start_paused = true)]
async fn bulk_exceeds_fixed_window_goodput() -> TestResult {
    let (rate, send, recv) = goodput(Some(BUDGET), 0).await?;
    assert!(rate >= 50.0, "{rate:.2} Mbit/s");
    assert!(recv.tcp_rx_capacity_peak > START as u64);
    assert!(send.tcp_tx_capacity_peak > START as u64);
    assert_eq!(send.egress_full + recv.egress_full, 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn fixed_mode_stays_at_the_fixed_window_rate() -> TestResult {
    let (rate, send, recv) = goodput(None, 0).await?;
    assert!((6.0..7.0).contains(&rate), "{rate:.2} Mbit/s");
    assert_eq!(recv.tcp_rx_capacity_peak, 0);
    assert_eq!(send.tcp_tx_capacity_peak, 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn stopped_reader_keeps_its_start_buffers() -> TestResult {
    let (client, server, mut tasks) = pair(Some(BUDGET), (Instant::now(), 0));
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
    let (client, server, mut tasks) = pair(Some(SMALL_BUDGET), (Instant::now(), 0));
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
    let mut peak = [0, 0];
    for _ in 0..100 {
        sleep(Duration::from_millis(40)).await;
        let current = [
            client.stats().tcp_buffer_bytes,
            server.stats().tcp_buffer_bytes,
        ];
        for (peak, current) in peak.iter_mut().zip(current) {
            *peak = (*peak).max(current);
            assert!(current <= SMALL_BUDGET as u64, "{current}");
        }
    }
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
    for loss_per_mille in [5, 10] {
        let (rate, _, recv) = goodput(Some(BUDGET), loss_per_mille).await?;
        assert!(rate > 0.0);
        assert!(recv.tcp_rx_capacity_peak > START as u64);
    }
    Ok(())
}
