//! What ends a quiet connection: a peer that stops answering, not the silence itself.

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::labels::connected;
use super::*;

const LOCAL: Ipv4Addr = Ipv4Addr::new(10, 9, 0, 1);
const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 9, 0, 2);
const MINUTE: Duration = Duration::from_secs(60);

/// Lets `span` pass while the client takes and answers what the stack sends, and returns how
/// many packets the stack sent.
async fn answer_for(peer: &mut RawPeer, span: Duration) -> usize {
    let end = Instant::now() + span;
    let mut packets = 0;
    while Instant::now() < end {
        packets += peer.source.rx.len();
        peer.pump_once().await;
        sleep(Duration::from_millis(500)).await;
    }
    packets
}

#[tokio::test(start_paused = true)]
async fn a_quiet_connection_whose_peer_answers_stays_open() -> TestResult {
    let (handle, mut peer) = RawPeer::start(config(LOCAL), CLIENT, 0x4b01);
    let mut incoming = handle.incoming_tcp();
    let (socket, mut conn) = connected(&mut peer, &mut incoming, 40_400, None).await?;
    let probes = answer_for(&mut peer, 20 * MINUTE).await;
    assert_eq!(peer.state(socket), tcp::State::Established);
    assert!(
        (15..=25).contains(&probes),
        "{probes} packets in 20 minutes"
    );

    conn.write_all(b"still here").await?;
    peer.pump(4).await;
    let mut buf = [0; 32];
    let read = peer.socket(socket).recv_slice(&mut buf)?;
    assert_eq!(&buf[..read], b"still here");
    peer.socket(socket).send_slice(b"so am I")?;
    peer.pump(4).await;
    let read = conn.read(&mut buf).await?;
    assert_eq!(&buf[..read], b"so am I");
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_closed_window_whose_peer_answers_probes_stays_open() -> TestResult {
    let (handle, mut peer) = RawPeer::start(config(LOCAL), CLIENT, 0x4b02);
    let mut incoming = handle.incoming_tcp();
    let (socket, mut conn) = connected(&mut peer, &mut incoming, 40_401, None).await?;
    // Four times the client's receive buffer.
    let sent: Vec<u8> = (0..16 * 1024_u32).map(|i| (i % 251) as u8).collect();
    conn.write_all(&sent).await?;
    answer_for(&mut peer, 20 * MINUTE).await;

    let mut received = Vec::new();
    while received.len() < sent.len() {
        let mut chunk = [0; 4096];
        assert_eq!(peer.state(socket), tcp::State::Established);
        let read = peer.socket(socket).recv_slice(&mut chunk)?;
        received.extend_from_slice(&chunk[..read]);
        peer.pump(1).await;
    }
    assert_eq!(received, sent);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_connection_whose_peer_is_gone_is_reset_and_released() -> TestResult {
    let (handle, mut peer) = RawPeer::start(config(LOCAL), CLIENT, 0x4b03);
    let mut incoming = handle.incoming_tcp();
    let (socket, mut conn) = connected(&mut peer, &mut incoming, 40_402, None).await?;
    peer.socket(socket).send_slice(b"last words")?;
    answer_for(&mut peer, 10 * MINUTE).await;
    let gone = Instant::now();

    let mut buf = [0; 32];
    let read = conn.read(&mut buf).await?;
    assert_eq!(&buf[..read], b"last words");
    // The peer answers nothing any more: an error, not the end of the stream.
    let error = conn.read(&mut buf).await.err().ok_or("no error")?;
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    // Counted from the peer's last answer, up to a probe interval before `gone`.
    let waited = gone.elapsed();
    assert!(
        (4 * MINUTE..=5 * MINUTE + WAIT).contains(&waited),
        "{waited:?}"
    );
    timeout(WAIT, conn.terminated()).await?;
    let error = conn.write_all(b"x").await.err().ok_or("no error")?;
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);

    // The probes, then the RST.
    peer.pump(1).await;
    assert_eq!(peer.state(socket), tcp::State::Closed);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn unacknowledged_data_to_a_peer_that_is_gone_ends_the_connection() -> TestResult {
    let (handle, mut peer) = RawPeer::start(config(LOCAL), CLIENT, 0x4b04);
    let mut incoming = handle.incoming_tcp();
    let (_socket, mut conn) = connected(&mut peer, &mut incoming, 40_403, None).await?;
    answer_for(&mut peer, 10 * MINUTE).await;
    let written = Instant::now();
    conn.write_all(b"anyone?").await?;
    let error = conn.read(&mut [0; 1]).await.err().ok_or("no error")?;
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    let waited = written.elapsed();
    assert!(
        (5 * MINUTE..=5 * MINUTE + WAIT).contains(&waited),
        "{waited:?}"
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn without_a_peer_timeout_the_stack_never_probes() -> TestResult {
    let config = NetStackConfig {
        tcp_peer_timeout: None,
        ..config(LOCAL)
    };
    let (handle, mut peer) = RawPeer::start(config, CLIENT, 0x4b05);
    let mut incoming = handle.incoming_tcp();
    let (_socket, conn) = connected(&mut peer, &mut incoming, 40_404, None).await?;
    peer.pump(4).await;
    sleep(180 * MINUTE).await;
    assert_eq!(peer.source.rx.len(), 0);
    assert!(!*conn.terminal().borrow());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn the_idle_timeout_resets_a_quiet_connection_whose_peer_answers() -> TestResult {
    let config = NetStackConfig {
        tcp_idle_timeout: Some(3 * MINUTE),
        ..config(LOCAL)
    };
    let (handle, mut peer) = RawPeer::start(config, CLIENT, 0x4b06);
    let mut incoming = handle.incoming_tcp();
    let (socket, mut conn) = connected(&mut peer, &mut incoming, 40_405, None).await?;
    answer_for(&mut peer, 2 * MINUTE).await;
    conn.write_all(b"more").await?;
    answer_for(&mut peer, 2 * MINUTE).await;
    assert_eq!(peer.state(socket), tcp::State::Established);
    answer_for(&mut peer, 2 * MINUTE).await;
    assert_eq!(peer.state(socket), tcp::State::Closed);
    let error = conn.read(&mut [0; 1]).await.err().ok_or("no error")?;
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_dropped_connection_closes_gracefully_and_does_not_wait_for_good() -> TestResult {
    let (handle, mut peer) = RawPeer::start(config(LOCAL), CLIENT, 0x4b07);
    let mut incoming = handle.incoming_tcp();
    let (socket, conn) = connected(&mut peer, &mut incoming, 40_406, None).await?;
    let terminal = conn.terminal();
    // Quiet for longer than the limit of a dropped connection, which starts at the drop.
    answer_for(&mut peer, 10 * MINUTE).await;
    drop(conn);
    answer_for(&mut peer, 4 * MINUTE).await;
    assert_eq!(peer.state(socket), tcp::State::CloseWait);
    assert!(!*terminal.borrow());
    // The client answers and never closes its side.
    answer_for(&mut peer, 2 * MINUTE).await;
    assert_eq!(peer.state(socket), tcp::State::Closed);
    assert!(*terminal.borrow());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_closed_stream_with_unread_bytes_ends_without_a_timeout() -> TestResult {
    let config = NetStackConfig {
        stream_buffer: 16,
        ..config(LOCAL)
    };
    let (handle, mut peer) = RawPeer::start(config, CLIENT, 0x4b08);
    let mut incoming = handle.incoming_tcp();
    let (socket, mut conn) = connected(&mut peer, &mut incoming, 40_407, None).await?;
    // The peer's FIN waits behind bytes the application's buffer has no room for, while the
    // close handshake completes.
    peer.socket(socket).send_slice(&[7; 100])?;
    peer.pump(4).await;
    peer.socket(socket).close();
    peer.pump(4).await;
    conn.shutdown().await?;
    peer.pump(4).await;
    let mut received = Vec::new();
    conn.read_to_end(&mut received).await?;
    assert_eq!(received, [7; 100]);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn the_connect_timeout_is_configurable() -> TestResult {
    let connect = async |limit: Option<Duration>| {
        let mut config = config(LOCAL);
        if let Some(limit) = limit {
            config.tcp_connect_timeout = limit;
        }
        // Nobody answers the SYNs.
        let (stack, handle) = NetStack::new(config);
        let started = Instant::now();
        let error = handle.connect_tcp((CLIENT, 443).into()).await.err();
        drop(stack);
        (error.map(|error| error.kind()), started.elapsed())
    };
    for (limit, expected) in [
        (None, Duration::from_secs(20)),
        (Some(Duration::from_secs(3)), Duration::from_secs(3)),
        (Some(2 * MINUTE), 2 * MINUTE),
    ] {
        let (error, waited) = connect(limit).await;
        assert_eq!(error, Some(io::ErrorKind::TimedOut));
        assert!((expected..=expected + WAIT).contains(&waited), "{waited:?}");
    }
    Ok(())
}
