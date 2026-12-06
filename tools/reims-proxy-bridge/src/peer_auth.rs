use crate::config::PeerAuthConfig;
use std::fmt;
use std::fs;
#[cfg(not(windows))]
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};
#[cfg(windows)]
use uds_windows::UnixStream;

/// WinSock ioctl code matching Reims-Go `packetbridge/peer_windows.go`.
pub const SIO_AF_UNIX_GETPEERPID: u32 = 0x5800_0100;

#[derive(Debug)]
pub enum PeerAuthError {
    Unconfigured,
    Io(String),
    PeerExited,
    ExecutableMismatch { expected: String, actual: String },
    PidMismatch { expected: u32, actual: u32 },
    PidFileTimeout(String),
}

impl fmt::Display for PeerAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unconfigured => {
                f.write_str("peer authentication requires --qemu-exe or --vm-dir")
            }
            Self::Io(msg) => f.write_str(msg),
            Self::PeerExited => f.write_str("connecting peer process already exited"),
            Self::ExecutableMismatch { expected, actual } => write!(
                f,
                "peer executable '{actual}' does not match expected '{expected}'"
            ),
            Self::PidMismatch { expected, actual } => {
                write!(f, "peer pid {actual} does not match expected qemu.pid {expected}")
            }
            Self::PidFileTimeout(msg) => write!(f, "timed out reading qemu.pid: {msg}"),
        }
    }
}

impl std::error::Error for PeerAuthError {}

/// Verify the connecting `AF_UNIX` client belongs to the expected QEMU instance.
///
/// Fails closed when neither `qemu_exe` nor `vm_dir` is set unless
/// `allow_unauthenticated` is explicitly enabled for isolated tests.
#[cfg(windows)]
pub fn authorize_qemu_peer(
    stream: &UnixStream,
    cfg: &PeerAuthConfig,
) -> Result<(), PeerAuthError> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, WAIT_TIMEOUT};
    use windows_sys::Win32::Networking::WinSock::{SOCKET, SOCKET_ERROR, WSAGetLastError, WSAIoctl};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, WaitForSingleObject,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    };

    if !cfg.is_enabled() {
        return if cfg.allow_unauthenticated {
            Ok(())
        } else {
            Err(PeerAuthError::Unconfigured)
        };
    }

    struct OwnedHandle(HANDLE);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    let raw_socket = stream.as_raw_socket() as SOCKET;
    let mut peer_pid: u32 = 0;
    let mut bytes_returned: u32 = 0;
    let rc = unsafe {
        WSAIoctl(
            raw_socket,
            SIO_AF_UNIX_GETPEERPID,
            std::ptr::null(),
            0,
            (&mut peer_pid as *mut u32).cast::<c_void>(),
            std::mem::size_of::<u32>() as u32,
            &mut bytes_returned,
            std::ptr::null_mut(),
            None,
        )
    };
    if rc == SOCKET_ERROR {
        let err = unsafe { WSAGetLastError() };
        return Err(PeerAuthError::Io(format!(
            "WSAIoctl(SIO_AF_UNIX_GETPEERPID) failed with WSA error {err}"
        )));
    }
    if peer_pid == 0 {
        return Err(PeerAuthError::Io(
            "WSAIoctl(SIO_AF_UNIX_GETPEERPID) returned pid 0".to_string(),
        ));
    }

    let handle = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            peer_pid,
        )
    };
    if handle.is_null() {
        let err = unsafe { GetLastError() };
        return Err(PeerAuthError::Io(format!(
            "OpenProcess(pid={peer_pid}) failed with Win32 error {err}"
        )));
    }
    let handle = OwnedHandle(handle);

    let ensure_alive = || -> Result<(), PeerAuthError> {
        let wait = unsafe { WaitForSingleObject(handle.0, 0) };
        if wait == WAIT_TIMEOUT {
            Ok(())
        } else {
            Err(PeerAuthError::PeerExited)
        }
    };

    ensure_alive()?;

    if let Some(expected_exe) = &cfg.qemu_exe {
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = unsafe { QueryFullProcessImageNameW(handle.0, 0, buf.as_mut_ptr(), &mut len) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(PeerAuthError::Io(format!(
                "QueryFullProcessImageNameW(pid={peer_pid}) failed with Win32 error {err}"
            )));
        }
        let actual_os = std::ffi::OsString::from_wide(&buf[..len as usize]);
        let actual_path = PathBuf::from(actual_os);
        if !paths_refer_to_same_file(&actual_path, expected_exe) {
            return Err(PeerAuthError::ExecutableMismatch {
                expected: expected_exe.display().to_string(),
                actual: actual_path.display().to_string(),
            });
        }
    }

    if let Some(vm_dir) = &cfg.vm_dir {
        let expected_pid = read_expected_qemu_pid(
            &vm_dir.join("qemu.pid"),
            Duration::from_millis(cfg.pid_timeout_ms),
            ensure_alive,
        )?;
        if peer_pid != expected_pid {
            return Err(PeerAuthError::PidMismatch {
                expected: expected_pid,
                actual: peer_pid,
            });
        }
    }

    Ok(())
}

#[cfg(not(windows))]
pub fn authorize_qemu_peer(
    _stream: &UnixStream,
    cfg: &PeerAuthConfig,
) -> Result<(), PeerAuthError> {
    if !cfg.is_enabled() {
        return if cfg.allow_unauthenticated {
            Ok(())
        } else {
            Err(PeerAuthError::Unconfigured)
        };
    }
    Err(PeerAuthError::Io(
        "Windows AF_UNIX peer verification is only supported on Windows".to_string(),
    ))
}

/// Non-blocking wrapper around `authorize_qemu_peer` so `current_thread` Tokio
/// loops never stall while waiting for `qemu.pid` creation.
pub async fn authorize_qemu_peer_async(
    stream: UnixStream,
    cfg: PeerAuthConfig,
) -> Result<UnixStream, PeerAuthError> {
    tokio::task::spawn_blocking(move || authorize_qemu_peer(&stream, &cfg).map(|()| stream))
        .await
        .map_err(|err| PeerAuthError::Io(format!("peer auth task join error: {err}")))?
}

fn read_expected_qemu_pid<F>(
    pid_path: &Path,
    timeout: Duration,
    ensure_alive: F,
) -> Result<u32, PeerAuthError>
where
    F: Fn() -> Result<(), PeerAuthError>,
{
    let deadline = Instant::now() + timeout;
    loop {
        ensure_alive()?;
        let last_err = match fs::read_to_string(pid_path) {
            Ok(raw) => {
                let trimmed = raw.trim();
                match trimmed.parse::<u32>() {
                    Ok(pid) if pid > 0 => return Ok(pid),
                    _ => format!("invalid pid contents '{trimmed}'"),
                }
            }
            Err(err) => err.to_string(),
        };
        if Instant::now() >= deadline {
            return Err(PeerAuthError::PidFileTimeout(format!(
                "{}: {last_err}",
                pid_path.display()
            )));
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// Compare two paths while normalizing Windows case and `\\?\` verbatim prefixes.
pub fn paths_refer_to_same_file(a: &Path, b: &Path) -> bool {
    let norm_a = normalize_path_for_compare(a);
    let norm_b = normalize_path_for_compare(b);
    norm_a == norm_b
}

fn normalize_path_for_compare(path: &Path) -> String {
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let mut s = resolved.to_string_lossy().into_owned();
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        s = stripped.to_string();
    }
    #[cfg(windows)]
    {
        s.make_ascii_lowercase();
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn fail_closed_when_unconfigured_unless_explicitly_allowed() {
        let (a, _b) = UnixStream::pair().expect("UnixStream::pair");
        let cfg = PeerAuthConfig::default();
        assert!(!cfg.is_enabled());
        assert!(matches!(
            authorize_qemu_peer(&a, &cfg),
            Err(PeerAuthError::Unconfigured)
        ));

        let opted_in = PeerAuthConfig {
            allow_unauthenticated: true,
            ..PeerAuthConfig::default()
        };
        authorize_qemu_peer(&a, &opted_in).expect("explicit opt-in succeeds");
    }

    #[cfg(windows)]
    #[test]
    fn normalizes_windows_verbatim_and_case() {
        let a = Path::new(r"\\?\C:\Tools\QEMU\qemu-system-x86_64.exe");
        let b = Path::new(r"c:\tools\qemu\QEMU-SYSTEM-X86_64.EXE");
        assert!(paths_refer_to_same_file(a, b));
    }

    #[test]
    fn reads_qemu_pid_from_temp_file() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("reims_proxy_bridge_pid_test_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        let pid_file = dir.join("qemu.pid");
        fs::write(&pid_file, " 4242 \n").unwrap();

        let pid = read_expected_qemu_pid(&pid_file, Duration::from_millis(200), || Ok(()))
            .expect("should parse pid");
        assert_eq!(pid, 4242);

        let _ = fs::remove_dir_all(&dir);
    }
}
