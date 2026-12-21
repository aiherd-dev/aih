/// What the pane's program asked the terminal (cursor position, device
/// attributes, DECRQM), answered from the herd's own emulator so one reply
/// reaches the pty however many clients are watching.
#[derive(Default)]
pub(crate) struct Replies(pub(crate) Vec<u8>);

impl vt100::Callbacks for Replies {
    fn unhandled_csi(
        &mut self,
        screen: &mut vt100::Screen,
        i1: Option<u8>,
        i2: Option<u8>,
        params: &[&[u16]],
        c: char,
    ) {
        let p0 = params.first().and_then(|p| p.first()).copied().unwrap_or(0);
        let (row, col) = screen.cursor_position();
        let reply = match (i1, i2, c, p0) {
            (None, None, 'n', 5) => "\x1b[0n".to_string(),
            (None, None, 'n', 6) => format!("\x1b[{};{}R", row + 1, col + 1),
            (Some(b'?'), None, 'n', 6) => format!("\x1b[?{};{};1R", row + 1, col + 1),
            (None, None, 'c', 0) => "\x1b[?62;22c".to_string(),
            (Some(b'>'), None, 'c', 0) => "\x1b[>1;0;0c".to_string(),
            (Some(b'?'), Some(b'$'), 'p', m) => {
                use vt100::{MouseProtocolEncoding as E, MouseProtocolMode as M};
                let set = match m {
                    1 => Some(screen.application_cursor()),
                    25 => Some(!screen.hide_cursor()),
                    47 | 1047 | 1049 => Some(screen.alternate_screen()),
                    66 => Some(screen.application_keypad()),
                    1000 => Some(screen.mouse_protocol_mode() == M::PressRelease),
                    1002 => Some(screen.mouse_protocol_mode() == M::ButtonMotion),
                    1003 => Some(screen.mouse_protocol_mode() == M::AnyMotion),
                    1006 => Some(screen.mouse_protocol_encoding() == E::Sgr),
                    2004 => Some(screen.bracketed_paste()),
                    _ => None,
                };
                let state = match set {
                    Some(true) => 1,
                    Some(false) => 2,
                    None => 0,
                };
                format!("\x1b[?{m};{state}$y")
            }
            _ => return,
        };
        self.0.extend_from_slice(reply.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answers(bytes: &[u8]) -> String {
        let mut p = vt100::Parser::new_with_callbacks(24, 80, 0, Replies::default());
        p.process(bytes);
        String::from_utf8(std::mem::take(&mut p.callbacks_mut().0)).unwrap()
    }

    #[test]
    fn the_emulator_answers_what_the_program_asks() {
        assert_eq!(answers(b"\x1b[6n"), "\x1b[1;1R");
        assert_eq!(answers(b"\x1b[3;5H\x1b[6n"), "\x1b[3;5R");
        assert_eq!(answers(b"\x1b[3;5H\x1b[?6n"), "\x1b[?3;5;1R");
        assert_eq!(answers(b"\x1b[5n"), "\x1b[0n");
        assert_eq!(answers(b"\x1b[c"), "\x1b[?62;22c");
        assert_eq!(answers(b"\x1b[0c"), "\x1b[?62;22c");
        assert_eq!(answers(b"\x1b[>c"), "\x1b[>1;0;0c");
        assert_eq!(answers(b"\x1b[?2004$p"), "\x1b[?2004;2$y");
        assert_eq!(answers(b"\x1b[?2004h\x1b[?2004$p"), "\x1b[?2004;1$y");
        assert_eq!(answers(b"\x1b[?1049h\x1b[?1049$p"), "\x1b[?1049;1$y");
        assert_eq!(answers(b"\x1b[?9999$p"), "\x1b[?9999;0$y");
        assert_eq!(answers(b"\x1b[?25l\x1b[?25$p"), "\x1b[?25;2$y");
        assert_eq!(answers(b"hello\x1b[31m\x1b[2J"), "");
    }
}
