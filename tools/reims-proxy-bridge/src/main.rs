use reims_proxy_bridge::config::{help_text, parse_args, CliAction, ProxyConfig};
use reims_proxy_bridge::transport;
use std::io::BufRead;
use std::process::ExitCode;
use std::thread;
use tokio::sync::watch;

const MAX_CONTROL_LINE_BYTES: usize = 64 * 1024;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut cfg = match parse_args(&args) {
        Ok(CliAction::Help) => {
            println!("{}", help_text());
            return ExitCode::SUCCESS;
        }
        Ok(CliAction::Run(cfg)) => cfg,
        Err(err) => {
            eprintln!("error: {err}\n\n{}", help_text());
            return ExitCode::from(2);
        }
    };

    if cfg.wait_initial_control {
        match read_initial_control(&mut cfg.proxy) {
            InitialControlOutcome::Ready => {}
            InitialControlOutcome::Eof => {
                return if cfg.exit_on_stdin_eof {
                    ExitCode::SUCCESS
                } else {
                    eprintln!("stdin closed before initial JSON configuration arrived");
                    ExitCode::from(1)
                };
            }
            InitialControlOutcome::Error(err) => {
                eprintln!("invalid initial control JSON line: {err}");
                return ExitCode::from(2);
            }
        }
    }

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("failed to build tokio current_thread runtime: {err}");
            return ExitCode::from(1);
        }
    };

    let (proxy_tx, proxy_rx) = watch::channel(cfg.proxy.clone());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    if cfg.control_stdin || cfg.exit_on_stdin_eof {
        spawn_stdin_monitor(
            cfg.control_stdin.then_some(proxy_tx),
            cfg.exit_on_stdin_eof.then_some(shutdown_tx),
            cfg.proxy.clone(),
        );
    }

    let res = rt.block_on(async move {
        transport::serve_unix_listener_with_shutdown(cfg, proxy_rx, shutdown_rx).await
    });

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("bridge exited with error: {err}");
            ExitCode::from(1)
        }
    }
}

fn spawn_stdin_monitor(
    proxy_tx: Option<watch::Sender<ProxyConfig>>,
    shutdown_tx: Option<watch::Sender<bool>>,
    mut current: ProxyConfig,
) {
    let _ = thread::Builder::new()
        .name("stdin-monitor".to_string())
        .spawn(move || {
            let stdin = std::io::stdin();
            let mut locked = stdin.lock();
            loop {
                match read_bounded_line(&mut locked, MAX_CONTROL_LINE_BYTES) {
                    BoundedLine::Eof | BoundedLine::IoErr(_) => break,
                    BoundedLine::TooLong => {
                        eprintln!(
                            "[reims-proxy-bridge] control JSON line exceeded {} bytes; ignoring",
                            MAX_CONTROL_LINE_BYTES
                        );
                        continue;
                    }
                    BoundedLine::Line(line) => {
                        let Some(ref tx) = proxy_tx else {
                            continue;
                        };
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        match current.apply_json_line(trimmed) {
                            Ok(()) => {
                                eprintln!(
                                    "[reims-proxy-bridge] switched upstream proxy: protocol={} addr={}:{} udp={} block_lan={}",
                                    current.protocol,
                                    current.host,
                                    current.port,
                                    current.udp_forwarding_enabled(),
                                    current.block_lan
                                );
                                if tx.send(current.clone()).is_err() {
                                    break;
                                }
                            }
                            Err(err) => {
                                eprintln!("[reims-proxy-bridge] invalid control JSON line: {err}");
                            }
                        }
                    }
                }
            }
            if let Some(tx) = shutdown_tx {
                let _ = tx.send(true);
            }
        });
}

enum InitialControlOutcome {
    Ready,
    Eof,
    Error(String),
}

enum BoundedLine {
    Line(String),
    Eof,
    TooLong,
    IoErr(std::io::Error),
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> BoundedLine {
    let mut raw = Vec::with_capacity(256);
    let mut oversized = false;
    loop {
        let buf = match reader.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return BoundedLine::IoErr(e),
        };
        if buf.is_empty() {
            if oversized {
                return BoundedLine::TooLong;
            }
            if raw.is_empty() {
                return BoundedLine::Eof;
            }
            return match String::from_utf8(raw) {
                Ok(s) => BoundedLine::Line(s),
                Err(e) => BoundedLine::IoErr(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    e,
                )),
            };
        }
        if let Some(nl_pos) = buf.iter().position(|&b| b == b'\n') {
            let chunk_len = nl_pos + 1;
            if oversized || raw.len() + chunk_len > max_bytes {
                reader.consume(chunk_len);
                return BoundedLine::TooLong;
            }
            raw.extend_from_slice(&buf[..chunk_len]);
            reader.consume(chunk_len);
            return match String::from_utf8(raw) {
                Ok(s) => BoundedLine::Line(s),
                Err(e) => BoundedLine::IoErr(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    e,
                )),
            };
        }
        let avail = buf.len();
        if !oversized && raw.len() + avail <= max_bytes {
            raw.extend_from_slice(buf);
        } else {
            oversized = true;
            raw.clear();
        }
        reader.consume(avail);
    }
}

fn read_initial_control(proxy: &mut ProxyConfig) -> InitialControlOutcome {
    let stdin = std::io::stdin();
    let mut locked = stdin.lock();
    loop {
        match read_bounded_line(&mut locked, MAX_CONTROL_LINE_BYTES) {
            BoundedLine::Eof => return InitialControlOutcome::Eof,
            BoundedLine::TooLong => {
                return InitialControlOutcome::Error(format!(
                    "control line exceeded {} bytes",
                    MAX_CONTROL_LINE_BYTES
                ));
            }
            BoundedLine::IoErr(err) => return InitialControlOutcome::Error(err.to_string()),
            BoundedLine::Line(line) => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                return match proxy.apply_json_line(trimmed) {
                    Ok(()) => InitialControlOutcome::Ready,
                    Err(err) => InitialControlOutcome::Error(err.to_string()),
                };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn read_bounded_line_rejects_oversized_and_reads_next_line() {
        let mut input = "a".repeat(64);
        input.push('\n');
        input.push_str("{\"port\":7890}\n");
        let mut cursor = Cursor::new(input.into_bytes());
        assert!(matches!(read_bounded_line(&mut cursor, 32), BoundedLine::TooLong));
        let BoundedLine::Line(next) = read_bounded_line(&mut cursor, 32) else {
            panic!("expected valid second line after oversized line");
        };
        assert_eq!(next, "{\"port\":7890}\n");
        assert!(matches!(read_bounded_line(&mut cursor, 32), BoundedLine::Eof));
    }
}
