pub const PREFIX: u8 = 0x1d;
pub const PASTE_START: &[u8] = b"\x1b[200~";
pub const PASTE_END: &[u8] = b"\x1b[201~";
const MAX_PASTE: usize = 1024 * 1024;
const IMAGE_KEYS: &[&[u8]] = &[
    b"\x16",
    b"\x1b[118;5u",
    b"\x1b[118;6u",
    b"\x1b[118;5:1u",
    b"\x1b[118;5:2u",
    b"\x1b[118;6:1u",
    b"\x1b[118;6:2u",
];

#[derive(Debug, PartialEq)]
pub enum Out {
    Pane(Vec<u8>),
    Chord(u8),
    /// Literal bracketed-paste payload, without its delimiters.
    Paste(Vec<u8>),
    /// Read the local image clipboard; these bytes are the no-image fallback.
    Clipboard(Vec<u8>),
    Image(String),
    Uploading,
    DiscardInput,
    Error(String),
}

pub enum Seq {
    No,
    Partial,
    Whole(usize),
}

pub fn sequence(rest: &[u8]) -> Seq {
    match rest {
        [0x1b] | [0x1b, b'O'] => Seq::Partial,
        [0x1b, b'O', _, ..] => Seq::Whole(3),
        [0x1b, b'[', b'M', tail @ ..] if tail.len() < 3 => Seq::Partial,
        [0x1b, b'[', b'M', ..] => Seq::Whole(6),
        [0x1b, b'[', tail @ ..] => match tail.iter().position(|b| (0x40..=0x7e).contains(b)) {
            Some(end) => Seq::Whole(end + 3),
            None if tail.len() < 64 => Seq::Partial,
            None => Seq::No,
        },
        _ => Seq::No,
    }
}

pub(super) struct KittyKey {
    key: u32,
    shifted: Option<u32>,
    base: Option<u32>,
    modifiers: u32,
    pub event: u32,
}

impl KittyKey {
    fn chord(&self) -> Option<u8> {
        if self.modifiers > 1 {
            return None;
        }
        let key = if self.modifiers == 1 {
            // Without the optional alternate codes Kitty reports Shift+/ as 47;2u.
            match self.shifted.and_then(char::from_u32) {
                Some(c) if c.is_ascii_punctuation() => u32::from(c),
                None if self.key == u32::from(b'/') => u32::from(b'?'),
                _ => self.key,
            }
        } else {
            self.key
        };
        (32..=126).contains(&key).then_some(key as u8)
    }
}

pub(super) fn kitty_key(seq: &[u8]) -> Option<KittyKey> {
    let body = std::str::from_utf8(seq.strip_prefix(b"\x1b[")?.strip_suffix(b"u")?).ok()?;
    let mut fields = body.split(';');
    let mut keys = fields.next()?.split(':');
    let key = keys.next()?.parse().ok()?;
    let shifted = keys.next().and_then(|k| k.parse().ok());
    let base = keys.next().and_then(|k| k.parse().ok());
    let mut mods = fields.next().unwrap_or("1").split(':');
    let modifiers = mods.next()?.parse::<u32>().ok()?.checked_sub(1)? & !192;
    let event = mods.next().map_or(Some(1), |e| e.parse().ok())?;
    Some(KittyKey {
        key,
        shifted,
        base,
        modifiers,
        event,
    })
}

fn is_report(seq: &[u8]) -> bool {
    let mouse = seq.starts_with(b"\x1b[<") && matches!(seq.last(), Some(b'M' | b'm'));
    mouse || seq.starts_with(b"\x1b[M") || seq == b"\x1b[I" || seq == b"\x1b[O"
}

enum Kind {
    Bytes,
    Report,
    Prefix,
    Swallow,
    Paste,
    Image,
    Escape,
}

#[derive(Default)]
pub struct Prefix {
    pending: bool,
    down: bool,
    held: Vec<u8>,
    paste: Option<Vec<u8>>,
    discard_paste: bool,
}

impl Prefix {
    fn kind(&mut self, seq: &[u8]) -> Kind {
        if seq == [PREFIX] {
            return Kind::Prefix;
        }
        if seq == PASTE_START {
            return Kind::Paste;
        }
        if IMAGE_KEYS.contains(&seq) {
            return Kind::Image;
        }
        match kitty_key(seq) {
            Some(KittyKey {
                key: 27,
                event: 1 | 2,
                ..
            }) => Kind::Escape,
            Some(k) if k.key == 93 || k.base == Some(93) => match k.event {
                2 | 3 if self.down => {
                    self.down = k.event == 2;
                    Kind::Swallow
                }
                1 if k.modifiers == 4 => {
                    self.down = true;
                    Kind::Prefix
                }
                1 => {
                    self.down = false;
                    Kind::Bytes
                }
                _ => Kind::Report,
            },
            Some(KittyKey { event: 2 | 3, .. }) => Kind::Report,
            None if is_report(seq) => Kind::Report,
            _ => Kind::Bytes,
        }
    }

    pub fn poll(&mut self, buf: &mut [u8]) -> std::io::Result<Option<Vec<Out>>> {
        if !super::term::readable(200) {
            return Ok(Some(self.flush()));
        }
        Ok(match super::term::read_stdin(buf)? {
            0 => None,
            n => Some(self.feed(&buf[..n])),
        })
    }

    pub fn feed(&mut self, input: &[u8]) -> Vec<Out> {
        let mut data = std::mem::take(&mut self.held);
        data.extend_from_slice(input);
        let mut out = Vec::new();
        let mut pane = Vec::new();
        let mut i = 0;
        while i < data.len() {
            let rest = &data[i..];
            if let Some(paste) = &mut self.paste {
                if rest.starts_with(PASTE_END) {
                    let paste = self.paste.take().unwrap();
                    if !self.discard_paste {
                        out.push(Out::Paste(paste));
                    }
                    self.discard_paste = false;
                    i += PASTE_END.len();
                } else if PASTE_END.starts_with(rest) {
                    self.held = rest.to_vec();
                    break;
                } else {
                    if !self.discard_paste {
                        if paste.len() == MAX_PASTE {
                            paste.clear();
                            self.discard_paste = true;
                            out.push(Out::Error(
                                "Text paste exceeds the 1 MiB limit; paste cancelled.".into(),
                            ));
                        } else {
                            paste.push(rest[0]);
                        }
                    }
                    i += 1;
                }
                continue;
            }
            let len = match sequence(rest) {
                Seq::Partial => {
                    self.held = rest.to_vec();
                    break;
                }
                Seq::Whole(len) => len,
                Seq::No => 1,
            };
            let seq = &rest[..len];
            i += len;
            let kind = self.kind(seq);
            if !matches!(kind, Kind::Bytes | Kind::Report | Kind::Swallow) && !pane.is_empty() {
                out.push(Out::Pane(std::mem::take(&mut pane)));
            }
            let pending = std::mem::take(&mut self.pending);
            match kind {
                Kind::Swallow => self.pending = pending,
                Kind::Paste => self.paste = Some(Vec::new()),
                Kind::Prefix if pending => pane.push(PREFIX),
                Kind::Prefix => self.pending = true,
                Kind::Escape if pending => {}
                Kind::Image if pending => out.push(Out::Chord(b'v')),
                Kind::Image => out.push(Out::Clipboard(seq.to_vec())),
                Kind::Report => {
                    self.pending = pending;
                    pane.extend_from_slice(seq);
                }
                Kind::Bytes if pending => {
                    if !pane.is_empty() {
                        out.push(Out::Pane(std::mem::take(&mut pane)));
                    }
                    out.push(Out::Chord(
                        kitty_key(seq).and_then(|key| key.chord()).unwrap_or(seq[0]),
                    ));
                }
                Kind::Bytes | Kind::Escape => pane.extend_from_slice(seq),
            }
        }
        if !pane.is_empty() {
            out.push(Out::Pane(pane));
        }
        out
    }

    /// A lone Escape must not wait indefinitely for a possible CSI sequence.
    pub fn flush(&mut self) -> Vec<Out> {
        if self.held.is_empty() || self.paste.is_some() {
            Vec::new()
        } else if std::mem::take(&mut self.pending) {
            self.held.clear();
            Vec::new()
        } else {
            vec![Out::Pane(std::mem::take(&mut self.held))]
        }
    }

    pub fn discard(&mut self) {
        if self.discard_input() {
            unsafe {
                libc::tcflush(libc::STDIN_FILENO, libc::TCIFLUSH);
            }
        }
    }

    /// Preserve an unfinished paste's end delimiter while discarding its
    /// payload. Flushing the tty mid-paste could otherwise lose that delimiter.
    pub fn discard_input(&mut self) -> bool {
        self.pending = false;
        self.down = false;
        if let Some(paste) = &mut self.paste {
            paste.clear();
            self.discard_paste = true;
            false
        } else {
            self.held.clear();
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pane(b: &[u8]) -> Out {
        Out::Pane(b.to_vec())
    }

    #[test]
    fn plain_bytes_pass_through_untouched() {
        let mut p = Prefix::default();
        let input = b"ls -la\r\x1b[A\x1b\x03\xc3\xa9";
        assert_eq!(p.feed(input), [pane(input)]);
    }

    #[test]
    fn prefix_then_key_is_a_chord() {
        let mut p = Prefix::default();
        assert_eq!(
            p.feed(b"ab\x1ddcd"),
            [pane(b"ab"), Out::Chord(b'd'), pane(b"cd")]
        );
        assert_eq!(p.feed(b"\x1b[93;5ub"), [Out::Chord(b'b')]);
    }

    #[test]
    fn doubled_prefix_is_a_literal() {
        let mut p = Prefix::default();
        assert_eq!(p.feed(b"\x1d\x1d"), [pane(b"\x1d")]);
        assert_eq!(p.feed(b"\x1b[93;5u\x1b[93;5u"), [pane(b"\x1d")]);
    }

    #[test]
    fn kitty_release_and_repeat_are_swallowed() {
        let bytes = b"\x1b[93;5u\x1b[93;5:2u\x1b[93;5:3ud\x1b[93;69:1u\x1b[93;1:3ub";
        for split in 0..=bytes.len() {
            let mut p = Prefix::default();
            let mut out = p.feed(&bytes[..split]);
            out.extend(p.feed(&bytes[split..]));
            assert_eq!(out, [Out::Chord(b'd'), Out::Chord(b'b')], "split {split}");
        }
        let mut p = Prefix::default();
        let other = b"\x1b[93;1:3u\x1b[93;2u\x1b[93;5:9u";
        assert_eq!(p.feed(other), [pane(other)]);
    }

    #[test]
    fn a_paste_after_the_prefix_is_still_a_paste() {
        let mut p = Prefix::default();
        assert_eq!(
            p.feed(b"\x1d\x1b[200~ls\nrm x\n\x1dd\x1b[201~d"),
            [Out::Paste(b"ls\nrm x\n\x1dd".to_vec()), pane(b"d")]
        );
    }

    #[test]
    fn escape_cancels_the_prefix() {
        let mut p = Prefix::default();
        assert_eq!(p.feed(b"\x1d"), []);
        assert_eq!(p.feed(b"\x1b"), []);
        assert_eq!(p.flush(), []);
        assert_eq!(p.feed(b"d"), [pane(b"d")]);
        assert_eq!(p.feed(b"\x1d\x1b[27ud"), [pane(b"d")]);
        assert_eq!(
            p.feed(b"\x1d\x1b[27;1:3ud"),
            [pane(b"\x1b[27;1:3u"), Out::Chord(b'd')]
        );
    }

    #[test]
    fn a_sequence_between_the_prefix_and_its_key_is_not_split() {
        for seq in [
            &b"\x1b[97;1:3u"[..],
            b"\x1b[<35;10;5M",
            b"\x1b[<0;10;5m",
            b"\x1b[I",
            b"\x1b[M !!",
        ] {
            let bytes = [b"\x1d", seq, b"d"].concat();
            for split in 0..=bytes.len() {
                let mut p = Prefix::default();
                let mut out = p.feed(&bytes[..split]);
                out.extend(p.feed(&bytes[split..]));
                assert_eq!(out, [pane(seq), Out::Chord(b'd')], "{seq:?} split {split}");
            }
        }
    }

    #[test]
    fn a_key_sequence_after_the_prefix_uses_it_up() {
        for key in [&b"\x1b[A"[..], b"\x1bOP", b"\x1b[1;5C", b"\x1b[15~"] {
            let mut p = Prefix::default();
            assert_eq!(p.feed(b"\x1d"), []);
            assert_eq!(p.feed(key), [Out::Chord(0x1b)], "{key:?}");
            assert_eq!(p.feed(b"d"), [pane(b"d")]);
        }
        let mut p = Prefix::default();
        assert_eq!(p.feed(b"\x1d\x1b[100u"), [Out::Chord(b'd')]);
        let release = b"\x1b[100;1:3u";
        assert_eq!(p.feed(release), [pane(release)]);
        assert_eq!(p.feed(b"\x1d\x1b[118;2u"), [Out::Chord(b'v')]);
    }

    #[test]
    fn shifted_kitty_question_mark_opens_help() {
        for report in [&b"\x1b[47:63;2u"[..], b"\x1b[47;2u", b"\x1b[44:63;2;63u"] {
            let mut p = Prefix::default();
            assert!(p.feed(b"\x1b[93;5u").is_empty());
            assert_eq!(p.feed(report), [Out::Chord(b'?')]);
        }
    }

    #[test]
    fn the_prefix_then_an_image_key_pastes_an_image() {
        let mut p = Prefix::default();
        assert_eq!(p.feed(b"\x1d\x16"), [Out::Chord(b'v')]);
        assert_eq!(p.feed(b"\x1d\x1b[118;5u"), [Out::Chord(b'v')]);
        assert_eq!(p.flush(), []);
        assert_eq!(p.feed(b"x"), [pane(b"x")]);
    }

    #[test]
    fn other_layouts_and_a_stale_press() {
        let mut p = Prefix::default();
        assert_eq!(p.feed(b"\x1b[1494::93;5ud"), [Out::Chord(b'd')]);
        assert_eq!(p.feed(b"\x1b[93:125;5ub"), [Out::Chord(b'b')]);
        let plain = b"\x1b[93u\x1b[93;1:2u\x1b[93;1:3u";
        assert_eq!(p.feed(plain), [pane(plain)]);
        assert_eq!(p.feed(b"\x1b[93;5u"), []);
        assert!(p.discard_input());
        let release = b"\x1b[93;1:3u";
        assert_eq!(p.feed(release), [pane(release)]);
    }

    #[test]
    fn prefix_split_across_reads() {
        let mut p = Prefix::default();
        assert_eq!(p.feed(b"x\x1d"), [pane(b"x")]);
        assert_eq!(p.feed(b"h"), [Out::Chord(b'h')]);
        assert_eq!(p.feed(b"y\x1b[93"), [pane(b"y")]);
        assert_eq!(p.feed(b";5u"), []);
        assert_eq!(p.feed(b"d"), [Out::Chord(b'd')]);
        assert_eq!(p.feed(b"\x1b[9"), []);
        assert_eq!(p.feed(b"1~"), [pane(b"\x1b[91~")]);
    }

    #[test]
    fn bracketed_paste_is_literal_at_every_split() {
        let payload = "hello\nשלום\u{1d}d\u{16}\u{1b}[A".as_bytes();
        let bytes = [PASTE_START, payload, PASTE_END].concat();
        for split in 0..=bytes.len() {
            let mut parser = Prefix::default();
            let mut out = parser.feed(&bytes[..split]);
            out.extend(parser.feed(&bytes[split..]));
            assert_eq!(out, [Out::Paste(payload.to_vec())], "split {split}");
        }
    }

    #[test]
    fn clipboard_shortcuts_keep_fallback_bytes() {
        for key in IMAGE_KEYS {
            for split in 0..=key.len() {
                let mut parser = Prefix::default();
                let mut out = parser.feed(&key[..split]);
                out.extend(parser.feed(&key[split..]));
                assert_eq!(out, [Out::Clipboard(key.to_vec())]);
            }
        }
        let mut parser = Prefix::default();
        assert_eq!(parser.feed(b"\x1dv"), [Out::Chord(b'v')]);
        assert_eq!(parser.feed(b"\x1b[118;5:3u"), [pane(b"\x1b[118;5:3u")]);
        assert_eq!(parser.feed(b"\x1b"), []);
        assert_eq!(parser.flush(), [pane(b"\x1b")]);
    }

    #[test]
    fn oversized_paste_is_discarded_through_its_end() {
        let mut parser = Prefix::default();
        let mut bytes = [PASTE_START, &vec![b'x'; MAX_PASTE + 1]].concat();
        bytes.extend_from_slice(b"\x1dd\r\x16");
        bytes.extend_from_slice(PASTE_END);
        bytes.extend_from_slice(b"ok");
        assert!(
            matches!(parser.feed(&bytes).as_slice(), [Out::Error(_), Out::Pane(v)] if v == b"ok")
        );
    }

    #[test]
    fn cancellation_preserves_the_unfinished_paste_delimiter() {
        let mut parser = Prefix::default();
        assert!(parser.feed(b"\x1b[200~part\x1b[20").is_empty());
        assert!(!parser.discard_input());
        assert_eq!(parser.feed(b"1~next"), [pane(b"next")]);
        assert!(parser.discard_input());
    }
}
