use reims_proxy_bridge::config::{help_text, parse_args, CliAction, ProxyConfig};
use reims_proxy_bridge::transport;
use std::io::BufRead;
use std::process::ExitCode;
use std::thread;
use tokio::sync::watch;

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

    let listen_path = cfg.listen_path.clone();
    let res = rt.block_on(async move {
        transport::serve_unix_listener_with_shutdown(cfg, proxy_rx, shutdown_rx).await
    });

    if let Some(path) = listen_path {
        let _ = std::fs::remove_file(path);
    }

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
            let locked = stdin.lock();
            for line_res in locked.lines() {
                let Ok(line) = line_res else {
                    break;
                };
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

fn read_initial_control(proxy: &mut ProxyConfig) -> InitialControlOutcome {
    let stdin = std::io::stdin();
    let mut locked = stdin.lock();
    let mut line = String::new();
    loop {
        line.clear();
        match locked.read_line(&mut line) {
            Ok(0) => return InitialControlOutcome::Eof,
            Ok(_) => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                return match proxy.apply_json_line(trimmed) {
                    Ok(()) => InitialControlOutcome::Ready,
                    Err(err) => InitialControlOutcome::Error(err.to_string()),
                };
            }
            Err(err) => return InitialControlOutcome::Error(err.to_string()),
        }
    }
}
