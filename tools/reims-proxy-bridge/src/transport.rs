use crate::config::{BridgeConfig, ProxyConfig};
use crate::frame::{read_frame_async, read_frame_into, write_frame, write_frame_async};
use crate::peer_auth;
use crate::stack::{run_bridge_engine, FramePool};
use std::fs;
use std::io::{self, ErrorKind};
use std::net::Shutdown;
#[cfg(not(windows))]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::thread;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
#[cfg(windows)]
use uds_windows::{UnixListener, UnixStream};

/// Bounded channel depth matching Reims-Go `packetbridge` (`sendCh = 512`).
pub const GUEST_FRAME_CHANNEL_CAP: usize = 512;
pub const GUEST_CTRL_CHANNEL_CAP: usize = 128;

/// Bind a Windows `AF_UNIX` stream listener after removing any stale socket file.
pub fn bind_unix_listener(path: &Path) -> io::Result<UnixListener> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    UnixListener::bind(path)
}

/// Listen on `cfg.listen_path` and serve connecting QEMU `-netdev stream` sessions.
pub async fn serve_unix_listener(
    cfg: BridgeConfig,
    proxy_cfg_rx: watch::Receiver<ProxyConfig>,
) -> io::Result<()> {
    let (_tx, rx) = watch::channel(false);
    serve_unix_listener_with_shutdown(cfg, proxy_cfg_rx, rx).await
}

/// Listen on `cfg.listen_path` until `shutdown_rx` transitions to `true`.
pub async fn serve_unix_listener_with_shutdown(
    cfg: BridgeConfig,
    proxy_cfg_rx: watch::Receiver<ProxyConfig>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    if !cfg.peer_auth.is_configured() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "peer authentication requires qemu_exe/vm_dir or allow_unauthenticated",
        ));
    }
    let listen_path = cfg
        .listen_path
        .clone()
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "listen_path is required"))?;

    let listener = bind_unix_listener(&listen_path)?;
    eprintln!(
        "[reims-proxy-bridge] listening on AF_UNIX {} (protocol={})",
        listen_path.display(),
        proxy_cfg_rx.borrow().protocol
    );

    let (conn_tx, mut conn_rx) = mpsc::channel::<UnixStream>(2);
    thread::Builder::new()
        .name("af-unix-accept".to_string())
        .spawn(move || loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    if conn_tx.blocking_send(stream).is_err() {
                        break;
                    }
                }
                Err(err) => {
                    eprintln!("[reims-proxy-bridge] accept error: {err}");
                    break;
                }
            }
        })?;

    loop {
        let next_stream = tokio::select! {
            biased;
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            maybe = conn_rx.recv() => maybe,
        };
        let Some(stream) = next_stream else {
            break;
        };
        let auth_cfg = cfg.peer_auth.clone();
        let auth_fut = peer_auth::authorize_qemu_peer_async(stream, auth_cfg);
        let verified_stream = tokio::select! {
            biased;
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            auth_res = auth_fut => match auth_res {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("[reims-proxy-bridge] rejected unauthorized peer: {err}");
                    continue;
                }
            },
        };
        if let Err(err) = serve_unix_stream_with_shutdown(
            verified_stream,
            cfg.clone(),
            proxy_cfg_rx.clone(),
            shutdown_rx.clone(),
        )
        .await
        {
            eprintln!("[reims-proxy-bridge] session ended with error: {err}");
        }
        if *shutdown_rx.borrow() {
            break;
        }
    }

    if !cfg.keep_socket_on_exit {
        let _ = fs::remove_file(&listen_path);
    }
    Ok(())
}

/// Bridge one connected `uds_windows::UnixStream` to the `BridgeEngine`.
pub async fn serve_unix_stream(
    stream: UnixStream,
    cfg: BridgeConfig,
    proxy_cfg_rx: watch::Receiver<ProxyConfig>,
) -> io::Result<()> {
    let (_tx, rx) = watch::channel(false);
    serve_unix_stream_with_shutdown(stream, cfg, proxy_cfg_rx, rx).await
}

async fn serve_unix_stream_with_shutdown(
    stream: UnixStream,
    cfg: BridgeConfig,
    proxy_cfg_rx: watch::Receiver<ProxyConfig>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    let mut read_stream = stream.try_clone()?;
    let mut write_stream = stream;

    let pool = FramePool::new(128, 2048);
    let (to_engine_tx, to_engine_rx) = mpsc::channel::<Vec<u8>>(GUEST_FRAME_CHANNEL_CAP);
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<Vec<u8>>(GUEST_CTRL_CHANNEL_CAP);
    let (from_engine_tx, mut from_engine_rx) = mpsc::channel::<Vec<u8>>(GUEST_FRAME_CHANNEL_CAP);
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(4);

    let rx_pool = pool.clone();
    let reader_handle = thread::Builder::new()
        .name("qemu-frame-rx".to_string())
        .spawn(move || {
            loop {
                let mut buf = rx_pool.take();
                match read_frame_into(&mut read_stream, &mut buf) {
                    Ok(Some(_len)) => {
                        if to_engine_tx.blocking_send(buf).is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(err) => {
                        eprintln!("[reims-proxy-bridge] qemu read error: {err}");
                        break;
                    }
                }
            }
            let _ = read_stream.shutdown(Shutdown::Read);
        })?;

    let tx_pool = pool.clone();
    let writer_handle = thread::Builder::new()
        .name("qemu-frame-tx".to_string())
        .spawn(move || {
            while let Some(buf) = out_rx.blocking_recv() {
                let write_res = write_frame(&mut write_stream, &buf);
                tx_pool.recycle(buf);
                if let Err(err) = write_res {
                    eprintln!("[reims-proxy-bridge] qemu write error: {err}");
                    break;
                }
            }
            let _ = write_stream.shutdown(Shutdown::Both);
        })?;

    let mux_task = tokio::spawn(async move {
        loop {
            let frame = if let Ok(c) = ctrl_rx.try_recv() {
                c
            } else {
                tokio::select! {
                    biased;
                    maybe_c = ctrl_rx.recv() => match maybe_c {
                        Some(c) => c,
                        None => break,
                    },
                    maybe_d = from_engine_rx.recv() => match maybe_d {
                        Some(d) => d,
                        None => {
                            while let Ok(c) = ctrl_rx.try_recv() {
                                if out_tx.send(c).await.is_err() {
                                    return;
                                }
                            }
                            break;
                        }
                    },
                }
            };
            if out_tx.send(frame).await.is_err() {
                break;
            }
        }
    });

    tokio::select! {
        _ = run_bridge_engine(cfg, proxy_cfg_rx, to_engine_rx, ctrl_tx, from_engine_tx, pool) => {}
        _ = async {
            while !*shutdown_rx.borrow() {
                if shutdown_rx.changed().await.is_err() {
                    break;
                }
            }
        } => {}
    }

    mux_task.abort();
    let _ = tokio::task::spawn_blocking(move || {
        let _ = reader_handle.join();
        let _ = writer_handle.join();
    })
    .await;

    Ok(())
}

/// Bridge any async duplex byte stream (`tokio::io::duplex`, TCP, etc.) speaking
/// QEMU's 4-byte length-prefixed Ethernet frame protocol into `BridgeEngine`.
pub async fn run_async_stream_bridge<S>(
    stream: S,
    cfg: BridgeConfig,
    proxy_cfg_rx: watch::Receiver<ProxyConfig>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let pool = FramePool::new(128, 2048);
    let (to_engine_tx, to_engine_rx) = mpsc::channel::<Vec<u8>>(GUEST_FRAME_CHANNEL_CAP);
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<Vec<u8>>(GUEST_CTRL_CHANNEL_CAP);
    let (from_engine_tx, mut from_engine_rx) = mpsc::channel::<Vec<u8>>(GUEST_FRAME_CHANNEL_CAP);

    let rx_pool = pool.clone();
    let rx_task = tokio::spawn(async move {
        loop {
            let mut buf = rx_pool.take();
            match read_frame_async(&mut reader, &mut buf).await {
                Ok(Some(_len)) => {
                    if to_engine_tx.send(buf).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(_) => break,
            }
        }
    });

    let tx_pool = pool.clone();
    let tx_task = tokio::spawn(async move {
        loop {
            let frame = if let Ok(c) = ctrl_rx.try_recv() {
                c
            } else {
                tokio::select! {
                    biased;
                    maybe_c = ctrl_rx.recv() => match maybe_c {
                        Some(c) => c,
                        None => break,
                    },
                    maybe_d = from_engine_rx.recv() => match maybe_d {
                        Some(d) => d,
                        None => {
                            while let Ok(c) = ctrl_rx.try_recv() {
                                let res = write_frame_async(&mut writer, &c).await;
                                tx_pool.recycle(c);
                                if res.is_err() {
                                    let _ = writer.shutdown().await;
                                    return;
                                }
                            }
                            break;
                        }
                    },
                }
            };
            let res = write_frame_async(&mut writer, &frame).await;
            tx_pool.recycle(frame);
            if res.is_err() {
                break;
            }
        }
        let _ = writer.shutdown().await;
    });

    run_bridge_engine(cfg, proxy_cfg_rx, to_engine_rx, ctrl_tx, from_engine_tx, pool).await;
    rx_task.abort();
    tx_task.abort();
    Ok(())
}
