use std::fmt;
use std::io::{self, Read, Write};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Minimum valid Ethernet II frame length (6 dst + 6 src + 2 ethertype).
pub const MIN_ETH_FRAME_LEN: usize = 14;
/// Maximum QEMU `-netdev stream` frame payload size matching Reims-Go `packetbridge`.
pub const MAX_ETH_FRAME_LEN: usize = 65_536;
/// Length prefix size in bytes (big-endian `u32`).
pub const FRAME_LEN_PREFIX_SIZE: usize = 4;

#[derive(Debug)]
pub enum FrameError {
    InvalidLength(usize),
    TooLarge(usize),
    UnexpectedEof,
    Io(io::Error),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength(len) => write!(
                f,
                "invalid ethernet frame length {len} (expected {MIN_ETH_FRAME_LEN}..={MAX_ETH_FRAME_LEN})"
            ),
            Self::TooLarge(len) => write!(
                f,
                "outgoing frame length {len} exceeds maximum {MAX_ETH_FRAME_LEN}"
            ),
            Self::UnexpectedEof => f.write_str("unexpected EOF while reading framed packet"),
            Self::Io(err) => write!(f, "frame I/O error: {err}"),
        }
    }
}

impl std::error::Error for FrameError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for FrameError {
    fn from(err: io::Error) -> Self {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            Self::UnexpectedEof
        } else {
            Self::Io(err)
        }
    }
}

/// Validate frame bounds before sending or dispatching.
#[inline]
pub fn validate_frame_len(len: usize) -> Result<usize, FrameError> {
    if !(MIN_ETH_FRAME_LEN..=MAX_ETH_FRAME_LEN).contains(&len) {
        return Err(FrameError::InvalidLength(len));
    }
    Ok(len)
}

/// Synchronously read one QEMU `-netdev stream` length-prefixed Ethernet frame into `buf`.
///
/// Returns `Ok(None)` on clean EOF before the 4-byte length header, `Ok(Some(len))` when a
/// complete frame has been read into `buf[..len]`, or an error on truncated/invalid input.
pub fn read_frame_into<R: Read>(reader: &mut R, buf: &mut Vec<u8>) -> Result<Option<usize>, FrameError> {
    let mut header = [0u8; FRAME_LEN_PREFIX_SIZE];
    let mut read_hdr = 0;
    while read_hdr < FRAME_LEN_PREFIX_SIZE {
        match reader.read(&mut header[read_hdr..]) {
            Ok(0) => {
                return if read_hdr == 0 {
                    Ok(None)
                } else {
                    Err(FrameError::UnexpectedEof)
                };
            }
            Ok(n) => read_hdr += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(FrameError::Io(err)),
        }
    }

    let len = validate_frame_len(u32::from_be_bytes(header) as usize)?;
    buf.resize(len, 0);
    reader.read_exact(&mut buf[..len])?;
    Ok(Some(len))
}

/// Synchronously write one QEMU `-netdev stream` length-prefixed Ethernet frame.
pub fn write_frame<W: Write>(writer: &mut W, frame: &[u8]) -> Result<(), FrameError> {
    let len = frame.len();
    if len > MAX_ETH_FRAME_LEN {
        return Err(FrameError::TooLarge(len));
    }
    validate_frame_len(len)?;
    let header = (len as u32).to_be_bytes();
    writer.write_all(&header)?;
    writer.write_all(frame)?;
    Ok(())
}

/// Asynchronously read one QEMU `-netdev stream` length-prefixed Ethernet frame into `buf`.
pub async fn read_frame_async<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> Result<Option<usize>, FrameError> {
    let mut header = [0u8; FRAME_LEN_PREFIX_SIZE];
    let mut read_hdr = 0;
    while read_hdr < FRAME_LEN_PREFIX_SIZE {
        let n = reader.read(&mut header[read_hdr..]).await?;
        if n == 0 {
            return if read_hdr == 0 {
                Ok(None)
            } else {
                Err(FrameError::UnexpectedEof)
            };
        }
        read_hdr += n;
    }

    let len = validate_frame_len(u32::from_be_bytes(header) as usize)?;
    buf.resize(len, 0);
    reader.read_exact(&mut buf[..len]).await?;
    Ok(Some(len))
}

/// Asynchronously write one QEMU `-netdev stream` length-prefixed Ethernet frame.
pub async fn write_frame_async<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &[u8],
) -> Result<(), FrameError> {
    let len = frame.len();
    if len > MAX_ETH_FRAME_LEN {
        return Err(FrameError::TooLarge(len));
    }
    validate_frame_len(len)?;
    let header = (len as u32).to_be_bytes();
    writer.write_all(&header).await?;
    writer.write_all(frame).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn sync_roundtrip_and_clean_eof() {
        let sample = vec![0xaa; 60];
        let mut wire = Vec::new();
        write_frame(&mut wire, &sample).expect("write frame");
        assert_eq!(&wire[..4], &(60u32).to_be_bytes());

        let mut cursor = Cursor::new(wire);
        let mut rx = Vec::with_capacity(2048);
        let cap_before = rx.capacity();
        assert_eq!(read_frame_into(&mut cursor, &mut rx).unwrap(), Some(60));
        assert_eq!(rx, sample);
        assert_eq!(rx.capacity(), cap_before);
        assert_eq!(read_frame_into(&mut cursor, &mut rx).unwrap(), None);
    }

    #[test]
    fn rejects_undersized_and_oversized_frames() {
        let short = [0u8; 13];
        let mut out = Vec::new();
        assert!(matches!(write_frame(&mut out, &short), Err(FrameError::InvalidLength(13))));

        let bad_wire = (65_537u32).to_be_bytes();
        let mut cursor = Cursor::new(bad_wire);
        let mut rx = Vec::new();
        assert!(matches!(
            read_frame_into(&mut cursor, &mut rx),
            Err(FrameError::InvalidLength(65_537))
        ));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn async_roundtrip_over_duplex() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        let payload = vec![0x42; 128];
        write_frame_async(&mut a, &payload).await.unwrap();
        drop(a);

        let mut rx = Vec::with_capacity(2048);
        assert_eq!(read_frame_async(&mut b, &mut rx).await.unwrap(), Some(128));
        assert_eq!(rx, payload);
        assert_eq!(read_frame_async(&mut b, &mut rx).await.unwrap(), None);
    }
}
