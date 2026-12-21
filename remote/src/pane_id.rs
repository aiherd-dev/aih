//! Linux pane identifiers are `pts-N`, never `pts/N`. For wire compatibility
//! the registry's long spelling keeps the historical `/dev/` prefix; it is a
//! logical key on Linux. Only device_path() is suitable for filesystem calls.
use std::borrow::Cow;

pub fn key(tty: &str) -> String {
    let short = tty.strip_prefix("/dev/").unwrap_or(tty);
    #[cfg(target_os = "linux")]
    if let Some(n) = short.strip_prefix("pts/").filter(|n| numeric(n)) {
        return format!("/dev/pts-{n}");
    }
    format!("/dev/{short}")
}

pub fn device_path(tty: &str) -> Cow<'_, str> {
    #[cfg(target_os = "linux")]
    if let Some(n) = tty
        .strip_prefix("/dev/pts-")
        .or_else(|| tty.strip_prefix("pts-"))
        .filter(|n| numeric(n))
    {
        return Cow::Owned(format!("/dev/pts/{n}"));
    }
    Cow::Borrowed(tty)
}

#[cfg(target_os = "linux")]
fn numeric(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    #[test]
    fn linux_ids_roundtrip_without_slashes_or_traversal() {
        assert_eq!(key("/dev/pts/123"), "/dev/pts-123");
        assert_eq!(key("pts-123"), "/dev/pts-123");
        assert_eq!(device_path(&key("/dev/pts/123")), "/dev/pts/123");
        assert_eq!(device_path("pts-../42"), "pts-../42");
        assert_eq!(key("ttys004"), "/dev/ttys004");
    }
}
