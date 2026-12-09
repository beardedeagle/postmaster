//! Linux systemd's inherited descriptor range, shared by the CLI and library.

use std::ops::Range;
use std::os::fd::RawFd;

pub(crate) fn inherited_range() -> Result<Range<RawFd>, String> {
    const START: RawFd = 3;
    let pid = std::env::var("LISTEN_PID")
        .ok()
        .and_then(|value| value.parse().ok());
    let count: RawFd = std::env::var("LISTEN_FDS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    if pid != Some(std::process::id()) || count <= 0 {
        return Ok(START..START);
    }
    let end = START
        .checked_add(count)
        .ok_or("LISTEN_FDS count overflows")?;
    Ok(START..end)
}
