use super::OwnedPane;
use crate::terminal::{sgr_line, Color, Sgr};

fn cell_sgr(cell: &vt100::Cell) -> Sgr {
    let color = |c: vt100::Color| match c {
        vt100::Color::Default => Color::Default,
        vt100::Color::Idx(i) => Color::Idx(i),
        vt100::Color::Rgb(r, g, b) => Color::Rgb(r, g, b),
    };
    Sgr {
        fg: color(cell.fgcolor()),
        bg: color(cell.bgcolor()),
        bold: cell.bold(),
        faint: cell.dim(),
        italic: cell.italic(),
        underline: cell.underline(),
        inverse: cell.inverse(),
        strikethrough: false,
    }
}

// Keep the same row boundaries as the ANSI capture. vt100's contents() joins
// soft wraps, so the dashboard's per-line limit can discard whole visible rows
// before they reach the watcher, saved snapshots and terminal shares.
fn plain_screen(screen: &vt100::Screen) -> String {
    let mut text = screen
        .rows(0, screen.size().1)
        .collect::<Vec<_>>()
        .join("\n");
    text.truncate(text.trim_end_matches('\n').len());
    text
}

impl OwnedPane {
    pub fn screen_now(&self) -> String {
        plain_screen(self.emu().parser.screen())
    }

    pub fn screen_ansi_now(&self) -> String {
        let emu = self.emu();
        let screen = emu.parser.screen();
        let (rows, cols) = screen.size();
        let mut lines = Vec::with_capacity(usize::from(rows));
        for row in 0..rows {
            let mut runs: Vec<(Sgr, String)> = Vec::new();
            for col in 0..cols {
                let Some(cell) = screen.cell(row, col) else {
                    continue;
                };
                if cell.is_wide_continuation() {
                    continue;
                }
                let style = cell_sgr(cell);
                let text = if cell.has_contents() {
                    cell.contents()
                } else {
                    " "
                };
                match runs.last_mut() {
                    Some((last, run)) if *last == style => run.push_str(text),
                    _ => runs.push((style, text.to_string())),
                }
            }
            if let Some((style, run)) = runs.last_mut() {
                if *style == Sgr::default() {
                    run.truncate(run.trim_end().len());
                }
            }
            lines.push(sgr_line(runs.iter().map(|(s, t)| (*s, t.as_str()))));
        }
        while lines.last().is_some_and(|l| l.is_empty()) {
            lines.pop();
        }
        lines.join("\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn soft_wraps_keep_visible_rows_even_past_the_dashboard_line_limit() {
        let rows = (1..=22)
            .map(|i| format!("{i:02}{}", ".".repeat(78)))
            .collect::<Vec<_>>();
        let mut parser = vt100::Parser::new(24, 80, 0);
        parser.process(rows.concat().as_bytes());
        assert_eq!(plain_screen(parser.screen()), rows.join("\n"));
    }

    #[test]
    fn preserve_spaces_blank_rows_and_wide_cells_without_blank_tail() {
        let mut parser = vt100::Parser::new(10, 12, 0);
        parser.process("A  B \r\n\r\n界\x1b[2Cx\r\nx\ty\r\nabc\x1b[2D\x1b[X".as_bytes());
        assert_eq!(
            plain_screen(parser.screen()),
            "A  B \n\n界  x\nx       y\na c"
        );
        parser.process(b"\x1b[2J");
        assert_eq!(plain_screen(parser.screen()), "");
    }
}
