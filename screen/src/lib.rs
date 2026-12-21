//! Tables in a terminal screen: where they are, and what is in their cells.
//!
//! The rules here were not guessed. They come from the corpus in
//! `docs/tables-example/` — the same two prompts put to claude, codex and
//! cursor-agent, plus a capture of the Claude Code TUI — and each one was
//! added because it killed a false positive found by running the detector over
//! 21,224 stored pane screens (1.1M lines) and ~54k transcript messages.
//! `docs/tables-example/README.md` has the measurements; `detect.mjs` there is
//! the same algorithm in JavaScript, and the fixtures are shared, so the two
//! stay honest about each other.
//!
//! A table is a **block**, never a line: what makes a row a row is the row
//! above it. Three shapes turn up in real agent output and one set of rules
//! covers all three:
//!
//! ```text
//! markdown   | Python | 1991 | Dynamic |      (pipes, cells not aligned)
//! box grid   │ Python │ 1991 │ Dynamic │      (aligned, ├─┼─┤ rules)
//! ascii grid | Python | 1991 | Dynamic |      (+---+---+ rules)
//! ```

/// One recognised table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Table {
    /// 0-based first and last screen line of the block, inclusive.
    pub first_line: u32,
    pub last_line: u32,
    /// Physical rows in the block (before wrapped rows are joined).
    pub rows_seen: u32,
    /// Rule lines (`├──┼──┤`, `| --- |`) inside the block.
    pub rules: u32,
    /// Empty when the header scrolled off the top of the screen.
    pub header: Vec<String>,
    pub rows: Vec<Vec<String>>,
    /// Worth showing a human unprompted. A block with a rule line is a table
    /// ~94% of the time against ~33% for one held together by alignment alone,
    /// and block-element art in a cell means a splash screen rather than data
    /// (Claude Code's own welcome box is a two-column grid with an inner rule,
    /// and would otherwise light up on every freshly opened pane).
    pub confident: bool,
}

fn is_sep(c: char) -> bool {
    matches!(c, '|' | '│' | '┃' | '║')
}

fn is_dash(c: char) -> bool {
    matches!(c, '-' | '─' | '━' | '═')
}

fn is_junction(c: char) -> bool {
    matches!(
        c,
        '├' | '┤'
            | '└'
            | '┘'
            | '┌'
            | '┐'
            | '┬'
            | '┴'
            | '┼'
            | '┣'
            | '┫'
            | '┗'
            | '┛'
            | '┏'
            | '┓'
            | '┳'
            | '┻'
            | '╋'
            | '╠'
            | '╣'
            | '╚'
            | '╝'
            | '╔'
            | '╗'
            | '╦'
            | '╩'
            | '╬'
            | '╪'
            | '╫'
            | '╞'
            | '╡'
    )
}

/// Block elements and the quadrant/shade glyphs an agent's logo is drawn with.
fn is_block_art(c: char) -> bool {
    ('\u{2580}'..='\u{259f}').contains(&c)
}

/// Separator positions, in characters rather than bytes: the columns are what
/// two rows have to agree on.
fn sep_cols(line: &str) -> Vec<usize> {
    line.chars()
        .enumerate()
        .filter(|(_, c)| is_sep(*c))
        .map(|(i, _)| i)
        .collect()
}

/// A line of nothing but grid glyphs, with enough dashes to be a rule. It
/// extends a block but never starts one — a lone `+---+` is a box.
pub fn is_rule(line: &str) -> bool {
    let t = line.trim();
    t.chars().count() >= 3
        && t.chars()
            .all(|c| is_dash(c) || is_junction(c) || is_sep(c) || c == '+' || c == ':' || c == ' ')
        && t.chars().filter(|c| is_dash(*c)).count() >= 3
}

/// A row needs two separators and one of them strictly inside the text — the
/// rule that tells a table from everything else drawn with vertical bars. A
/// box, a quote gutter, an input prompt and a diagram node all put their bars
/// at the two extremes and nothing between; a table has cell walls.
pub fn is_row(line: &str) -> bool {
    let chars: Vec<char> = line.chars().collect();
    let mut dash_run = 0;
    let mut prev_sep = false;
    for &c in &chars {
        // A dash run inside the line is drawing: it is how a diagram connects
        // two boxes, and how a wide flow chart ends up with as many aligned
        // vertical bars as a table has cell walls.
        dash_run = if is_dash(c) { dash_run + 1 } else { 0 };
        if dash_run >= 3 {
            return false;
        }
        // `||` is a zero-width cell, which no table has and every language
        // with a boolean or does. Those chains are indented to exactly the
        // same column on every line, so alignment cannot tell them apart.
        if is_sep(c) && prev_sep {
            return false;
        }
        prev_sep = is_sep(c);
        // A junction inside a line means a tree (`├── dep`) or a box nested in
        // a pane, not a row of cells.
        if is_junction(c) {
            return false;
        }
    }
    let cols = sep_cols(line);
    if cols.len() < 2 {
        return false;
    }
    let Some(first) = chars.iter().position(|c| !c.is_whitespace()) else {
        return false;
    };
    let last = chars.iter().rposition(|c| !c.is_whitespace()).unwrap_or(0);
    cols.iter().any(|&c| c > first && c < last)
}

/// Two rows belong to the same table if they carve the line up the same way:
/// the same number of cells (markdown, whose pipes don't line up), or the same
/// separator columns (a drawn grid, where they do).
fn rows_agree(a: &[usize], b: &[usize]) -> bool {
    a.len() == b.len() || a.iter().filter(|c| b.contains(c)).count() >= 2
}

/// A cell wall stands in whitespace. Code puts a bar flush against its
/// neighbours (`|v|`, `s|a|b|`), which is how a column of aligned closures or
/// sed expressions survives everything above.
fn has_padded_sep(line: &str) -> bool {
    let chars: Vec<char> = line.chars().collect();
    chars
        .windows(3)
        .any(|w| w[0] == ' ' && is_sep(w[1]) && w[2] == ' ')
}

struct Run {
    start: usize,
    end: usize,
    cols: Vec<Vec<usize>>,
    lines: Vec<String>,
    rules: u32,
}

/// Every table on the screen, in screen order.
pub fn detect_tables(screen: &str) -> Vec<Table> {
    let lines: Vec<&str> = screen.split('\n').collect();
    let mut out = Vec::new();
    let mut run: Option<Run> = None;

    // Two rows and a rule between them is a table. Two rows and no rule has to
    // earn it: three aligned rows, each with a padded separator.
    let close = |run: &mut Option<Run>, out: &mut Vec<Table>| {
        let Some(r) = run.take() else { return };
        if r.cols.len() < 2 {
            return;
        }
        let shared = r
            .cols
            .iter()
            .skip(1)
            .fold(r.cols[0].clone(), |acc, next| {
                acc.into_iter().filter(|c| next.contains(c)).collect()
            })
            .len();
        let padded = r.lines.iter().all(|l| has_padded_sep(l));
        if !(r.rules > 0 || (shared >= 2 && r.cols.len() >= 3 && padded)) {
            return;
        }
        out.push(cells(&lines[r.start..=r.end], r.start, r.end, r.rules));
    };

    for (i, line) in lines.iter().enumerate() {
        if is_rule(line) {
            if let Some(r) = run.as_mut() {
                r.end = i;
                r.rules += 1;
            }
            continue;
        }
        if is_row(line) {
            let cols = sep_cols(line);
            match run.as_mut() {
                Some(r) if rows_agree(r.cols.last().unwrap(), &cols) => {
                    r.cols.push(cols);
                    r.lines.push((*line).to_string());
                    r.end = i;
                }
                _ => {
                    close(&mut run, &mut out);
                    run = Some(Run {
                        start: i,
                        end: i,
                        cols: vec![cols],
                        lines: vec![(*line).to_string()],
                        rules: 0,
                    });
                }
            }
            continue;
        }
        close(&mut run, &mut out);
    }
    close(&mut run, &mut out);
    out
}

/// The block's text as cells. Splitting on the separators is most of it — a
/// leading or trailing one is the frame, not a cell. Three things are not:
/// a grid that rules every row spreads one logical row over several physical
/// ones; a cell too wide for its column wraps onto the next line, whose other
/// cells are blank; and a block starting on a blank row is a table whose
/// header scrolled off the top, so no row may be promoted into it.
fn cells(block: &[&str], start: usize, end: usize, rules: u32) -> Table {
    // Physical rows, grouped by the rules between them; each entry is one or
    // more lines that already belong together (a wrapped cell).
    let mut groups: Vec<Vec<Vec<Vec<String>>>> = Vec::new();
    let mut cur: Vec<Vec<Vec<String>>> = Vec::new();
    for line in block {
        if is_rule(line) {
            if !cur.is_empty() {
                groups.push(std::mem::take(&mut cur));
            }
            continue;
        }
        let mut row: Vec<String> = line
            .split(|c| is_sep(c))
            .map(|c| c.trim().to_string())
            .collect();
        // The TUI's own gutter sits outside the frame — a selection caret or an
        // agent bullet in front of the first bar, which is not a cell.
        if matches!(
            row.first().map(String::as_str),
            Some("❯" | "›" | "⏺" | "▎" | "*" | "·")
        ) {
            row.remove(0);
        }
        if row.first().is_some_and(|c| c.is_empty()) {
            row.remove(0);
        }
        if row.last().is_some_and(|c| c.is_empty()) {
            row.pop();
        }
        match cur.last_mut() {
            // A blank first cell means the row above wrapped into this line.
            Some(prev) if row.first().is_some_and(|c| c.is_empty()) => prev.push(row),
            _ => cur.push(vec![row]),
        }
    }
    if !cur.is_empty() {
        groups.push(cur);
    }

    let headless = groups
        .first()
        .and_then(|g| g.first())
        .and_then(|phys| phys.first())
        .is_some_and(|row| row.iter().all(String::is_empty));

    // Only rules *between* rows say "one row per group" — a frame contributes
    // three rules to a grid whose body has none, and grouping on those merges
    // the whole body into a single row.
    let first_row = block.iter().position(|l| is_row(l)).unwrap_or(0);
    let last_row = block.iter().rposition(|l| is_row(l)).unwrap_or(0);
    let interior_rules = block
        .iter()
        .enumerate()
        .filter(|(i, l)| *i > first_row && *i < last_row && is_rule(l))
        .count();

    let mut rows: Vec<Vec<String>> = Vec::new();
    for group in groups {
        // With a rule between every row, each group *is* one row and the
        // physical rows in it continue each other.
        let logical: Vec<Vec<Vec<String>>> = if interior_rules >= 2 {
            vec![group.into_iter().flatten().collect()]
        } else {
            group
        };
        for phys in logical {
            let width = phys.iter().map(Vec::len).max().unwrap_or(0);
            let row: Vec<String> = (0..width)
                .map(|i| {
                    phys.iter()
                        .filter_map(|p| p.get(i))
                        .filter(|c| !c.is_empty())
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .collect();
            if row.iter().any(|c| !c.is_empty()) {
                rows.push(row);
            }
        }
    }

    let art = rows.iter().flatten().any(|c| c.chars().any(is_block_art));
    let header = if headless || rows.is_empty() {
        Vec::new()
    } else {
        rows.remove(0)
    };
    Table {
        first_line: start as u32,
        last_line: end as u32,
        rows_seen: block.iter().filter(|l| is_row(l)).count() as u32,
        rules,
        confident: rules > 0 && !art,
        header,
        rows,
    }
}

/// A link found on a screen, with the wrap undone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub url: String,
    /// 0-based first and last screen line the URL's text occupies.
    pub first_line: u32,
    pub last_line: u32,
    /// True when the terminal broke it across lines and this put it back
    /// together — the case a per-line scan truncates or misses outright.
    pub wrapped: bool,
}

const SCHEMES: [&str; 2] = ["https://", "http://"];

fn is_url_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "._~:/?#[]@!$&'()*+,;=%-".contains(c)
}

/// A URL ends before the punctuation that ended the sentence around it. A
/// closing bracket counts only when it has no opener inside the URL.
fn trim_url_end(url: &str) -> &str {
    let mut end = url.len();
    while end > 0 {
        let c = url[..end].chars().next_back().unwrap();
        let unbalanced = |open: char, close: char| {
            c == close && url[..end].matches(open).count() < url[..end].matches(close).count()
        };
        if ".,;:!?'\"`>".contains(c) || unbalanced('(', ')') || unbalanced('[', ']') {
            end -= c.len_utf8();
        } else {
            break;
        }
    }
    &url[..end]
}

/// The gutter a renderer puts in front of a continuation line: indentation, a
/// pane border, an agent's bullet, the prompt caret.
fn strip_gutter(line: &str) -> &str {
    let mut rest = line.trim_start_matches([' ', '\t']);
    while let Some(next) = rest
        .strip_prefix(['│', '┃', '▎', '⏺', '❯'])
        .map(|s| s.trim_start_matches([' ', '\t']))
    {
        rest = next;
    }
    rest
}

/// The run of URL characters a continuation line starts with, after its gutter.
fn leading_run(line: &str) -> &str {
    let s = strip_gutter(line);
    &s[..s.find(|c: char| !is_url_char(c)).unwrap_or(s.len())]
}

/// URL structure in a continuation run. A renderer that wraps a few columns
/// short of the edge is only believed when the next line carries some: without
/// this, Claude Code's own notice — `--transport http` ending one line and
/// `data-mcp https://…` starting the next — joins into `httpdata-mcp`.
fn structural(run: &str) -> bool {
    run.contains(['/', '.', '-', '_', '=', '?', '&', '%', '#', ':'])
        || run.chars().any(|c| c.is_ascii_digit())
}

/// One line of text as it was before the terminal wrapped it, and the screen
/// lines it came from.
struct Logical {
    text: String,
    /// (byte offset in `text`, screen line) for each piece joined in.
    parts: Vec<(usize, usize)>,
}

/// Undo the wrapping. A line as wide as the pane was cut there by the pty —
/// mid-token, mid-URL, even mid-scheme (`https:/` + `/docs.rs/…`) — so joining
/// it with the next line is simply reading the text back. A line any distance
/// short was laid out by something that wraps on purpose (an agent's own text,
/// its input box), which breaks at spaces; there the join needs evidence that
/// what follows continues a URL.
fn unwrap_lines(lines: &[&str], width: usize, paths: bool) -> Vec<Logical> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let mut text = lines[i].to_string();
        let mut parts = vec![(0usize, i)];
        while i + 1 < lines.len() && width > 0 {
            let len = lines[i].chars().count();
            let next = lines[i + 1];
            // The middle of a URL never starts with a scheme: a line that does
            // is its own link, however full the line above it was. Two long
            // URLs printed one per line joined into one without this.
            let fresh = SCHEMES.iter().any(|sc| next.trim_start().starts_with(sc));
            // Agent prose wraps paths with a continuation indent. Only join a
            // path-shaped tail to a path-shaped continuation; the herd still
            // verifies the resulting spelling against the filesystem.
            let path_tail = paths
                && text
                    .rsplit(|c: char| !is_path_char(c))
                    .next()
                    .is_some_and(|tail| tail.contains('/') && !tail.contains("://"));
            let path_wrap = path_tail
                && next.starts_with([' ', '\t'])
                && next.trim_start().chars().next().is_some_and(is_path_char)
                && structural(next.trim_start().split_whitespace().next().unwrap_or(""));
            let joinable = !fresh
                && if len >= width {
                    // Exactly as wide as the pane: the cut is the pane's, not the
                    // text's, so the whole next line continues this one. A cut at a
                    // space is a word boundary, and an indented next line is new
                    // content — neither is a continuation.
                    !next.is_empty()
                        && text.chars().next_back().is_some_and(is_url_char)
                        && (!next.starts_with([' ', '\t']) || path_wrap)
                } else {
                    // Short of the edge: something wrapped on purpose.
                    // Such a wrapper is greedy, so it only breaks when the next word
                    // could not have fitted — which is what separates a split token
                    // from two lines that were always two lines. Without it, a
                    // framed `curl … http://herd/api/http-backend` followed by
                    // `-H 'content-type: …'` joins into `…http-backend-H`.
                    let word = next.trim_start().split_whitespace().next().unwrap_or("");
                    len + 1 + word.chars().count() > width
                        && text
                            .rsplit([' ', '\t', '\'', '"', '(', '<'])
                            .next()
                            .is_some_and(|tail| tail.contains(':') || path_tail)
                        && structural(leading_run(next))
                };
            if !joinable {
                break;
            }
            // The whole continuation line, minus its gutter: a second URL may
            // start on it, and appending only the run that continues the first
            // one glued the two together.
            let add = if path_wrap {
                next.trim_start()
            } else if len >= width {
                next
            } else {
                strip_gutter(next)
            };
            parts.push((text.len(), i + 1));
            text.push_str(add);
            i += 1;
        }
        out.push(Logical { text, parts });
        i += 1;
    }
    out
}

/// Every http(s) URL on the screen, in screen order, with hard wraps undone.
///
/// A per-line scan is what the phones did before this, and it misses exactly
/// the links worth having: anything long enough to reach the edge of the pane.
/// `docs/links-example/` holds captures of each wrap shape.
pub fn detect_links(screen: &str) -> Vec<Link> {
    let lines: Vec<&str> = screen.split('\n').collect();
    // The pane's width is the longest line it managed to fill.
    let width = lines.iter().map(|l| l.chars().count()).max().unwrap_or(0);
    let mut out = Vec::new();
    for logical in unwrap_lines(&lines, width, false) {
        let t = &logical.text;
        let mut at = 0;
        while at < t.len() {
            let Some(start) = SCHEMES
                .iter()
                .filter_map(|s| t[at..].find(s).map(|p| at + p))
                .min()
            else {
                break;
            };
            let end = t[start..]
                .find(|c: char| !is_url_char(c))
                .map_or(t.len(), |p| start + p);
            let url = trim_url_end(&t[start..end]);
            // A bare scheme is a line that ended in "https://" and nothing else.
            if url.len() > 8 {
                let line_of = |off: usize| {
                    logical
                        .parts
                        .iter()
                        .rev()
                        .find(|(o, _)| *o <= off)
                        .map_or(0, |(_, l)| *l)
                };
                let first = line_of(start);
                let last = line_of(start + url.len() - 1);
                out.push(Link {
                    url: url.to_string(),
                    first_line: first as u32,
                    last_line: last as u32,
                    wrapped: last > first,
                });
            }
            at = end.max(start + 1);
        }
    }
    out
}

/// An RFC a screen named, and the section it pointed at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RfcRef {
    pub number: u32,
    /// Dotted section number — `4.14.2` — when the text named one.
    pub section: Option<String>,
}

/// Every RFC named on the screen, in screen order, deduplicated.
///
/// The spellings are the ones agents actually write, counted over a year of
/// Claude Code transcripts: `RFC 9458` dwarfs everything, then `RFC 9458
/// §4.3`, `RFC3339`, `RFC 3986, section 3.1`, and the odd datatracker URL.
/// The URL needs no rule of its own — `…/rfc9700#section-4.14.2` is the same
/// number followed by an anchor, and the anchor is read as the section.
///
/// ponytail: no wrap-undoing, unlike `detect_links`. These are short enough
/// never to reach the edge of a pane; a URL that does loses its anchor and
/// still gives the number.
pub fn detect_rfcs(screen: &str) -> Vec<RfcRef> {
    let b = screen.as_bytes();
    let mut out: Vec<RfcRef> = Vec::new();
    let mut i = 0;
    while i + 3 <= b.len() {
        if !ci(b, i, b"rfc") {
            i += 1;
            continue;
        }
        // A word boundary in front, or `Surfc3986` would be an RFC.
        if i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_') {
            i += 1;
            continue;
        }
        let mut at = i + 3;
        if matches!(b.get(at), Some(b' ' | b'-')) {
            at += 1;
        }
        let start = at;
        while b.get(at).is_some_and(u8::is_ascii_digit) {
            at += 1;
        }
        let digits = at - start;
        if !(3..=5).contains(&digits) {
            i += 3;
            continue;
        }
        let number: u32 = screen[start..at].parse().unwrap_or(0);
        let (section, end) = section_after(b, at);
        let r = RfcRef { number, section };
        if !out.contains(&r) {
            out.push(r);
        }
        i = end;
    }
    out
}

/// The section spelling that follows a number, if any: a URL's `#section-N`
/// anchor, a `§N`, or a written-out `, section N`.
fn section_after(b: &[u8], at: usize) -> (Option<String>, usize) {
    let dotted = |from: usize| -> (Option<String>, usize) {
        let mut end = from;
        while b.get(end).is_some_and(u8::is_ascii_digit) {
            end += 1;
            // A trailing dot is the end of the sentence, not another level.
            if b.get(end) == Some(&b'.') && b.get(end + 1).is_some_and(u8::is_ascii_digit) {
                end += 1;
            }
        }
        if end == from {
            return (None, from);
        }
        (
            Some(String::from_utf8_lossy(&b[from..end]).into_owned()),
            end,
        )
    };
    if ci(b, at, b"#section-") {
        return dotted(at + 9);
    }
    let mut p = at;
    while matches!(b.get(p), Some(b' ' | b',')) {
        p += 1;
    }
    // U+00A7, two bytes.
    if b.get(p) == Some(&0xc2) && b.get(p + 1) == Some(&0xa7) {
        p += 2;
    } else if ci(b, p, b"sections") {
        p += 8;
    } else if ci(b, p, b"section") {
        p += 7;
    } else if ci(b, p, b"sect") {
        p += 4;
    } else {
        return (None, at);
    }
    if b.get(p) == Some(&b'.') {
        p += 1;
    }
    while b.get(p) == Some(&b' ') {
        p += 1;
    }
    dotted(p)
}

/// Case-insensitive ASCII prefix match at `at`.
fn ci(b: &[u8], at: usize, want: &[u8]) -> bool {
    b.len() >= at + want.len() && b[at..at + want.len()].eq_ignore_ascii_case(want)
}

/// A path-shaped token on a screen, with the wrap undone. Whether it names
/// anything real is the filesystem's question, asked where the filesystem is —
/// this is only the reading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRef {
    pub text: String,
    /// The `:NUM` a compiler or an agent appended, already off `text`.
    pub line: Option<u32>,
    pub first_line: u32,
    pub last_line: u32,
    pub wrapped: bool,
}

fn is_path_char(c: char) -> bool {
    c.is_alphanumeric() || "._-/~+@%#:".contains(c)
}

/// `src/lib.rs:42:5` -> (`src/lib.rs`, 42). The column is dropped; nothing
/// downstream has a use for it.
fn split_line_number(tok: &str) -> (&str, Option<u32>) {
    let (mut rest, mut line) = (tok, None);
    for _ in 0..2 {
        let Some((head, tail)) = rest.rsplit_once(':') else {
            break;
        };
        let Ok(n) = tail.parse::<u32>() else { break };
        (rest, line) = (head, Some(n));
    }
    (rest, line)
}

/// A dot that reads as an extension: `lib.rs`, `.env`, but not a sentence's
/// full stop and not `1.5`.
fn has_extension(name: &str) -> bool {
    let Some((stem, ext)) = name.rsplit_once('.') else {
        return false;
    };
    (1..=10).contains(&ext.chars().count())
        && ext.chars().all(|c| c.is_ascii_alphanumeric())
        && !ext.chars().all(|c| c.is_ascii_digit())
        && (!stem.is_empty() || ext.chars().count() > 1)
}

/// The candidate budget for one live screen. Small on purpose: a screen is
/// ~50 lines, and a caller re-scans it often.
pub const CANDIDATES_PER_SCREEN: usize = 64;

/// Every path-shaped token on the screen, in screen order, with hard wraps
/// undone — the same unwrap the links use, because a pane cuts a path in the
/// middle exactly as happily as it cuts a URL.
///
/// Deliberately generous: it costs a `stat` to be wrong here, and the caller
/// throws away everything that does not exist.
pub fn file_candidates(screen: &str) -> Vec<FileRef> {
    file_candidates_capped(screen, CANDIDATES_PER_SCREEN)
}

/// [`file_candidates`] with a caller-chosen budget. The screen default keeps
/// one pane scan cheap; a stitched-history document is thousands of lines and
/// names far more than 64 paths, so its caller passes a larger cap.
pub fn file_candidates_capped(screen: &str, cap: usize) -> Vec<FileRef> {
    let lines: Vec<&str> = screen.split('\n').collect();
    let width = lines.iter().map(|l| l.chars().count()).max().unwrap_or(0);
    let mut out: Vec<FileRef> = Vec::new();
    for logical in unwrap_lines(&lines, width, true) {
        let t = &logical.text;
        let mut at = 0;
        while at < t.len() {
            let Some(start) = t[at..].find(is_path_char).map(|p| at + p) else {
                break;
            };
            let end = t[start..]
                .find(|c: char| !is_path_char(c))
                .map_or(t.len(), |p| start + p);
            at = end.max(start + 1);
            // Prose's `file:` + `/abs/path`, glued when the unwrap joins a wrapped line.
            let mut start = start;
            if let Some(i) = t[start..end].find(':') {
                let (word, rest) = (&t[start..start + i], &t[start + i + 1..end]);
                if !word.is_empty()
                    && word.chars().all(|c| c.is_ascii_alphabetic())
                    && ((rest.starts_with('/') && !rest.starts_with("//"))
                        || rest.starts_with("~/"))
                {
                    start += i + 1;
                }
            }
            let tok = t[start..end].trim_end_matches(['.', ',', ':', ';']);
            let (path, line) = split_line_number(tok);
            let path = path.trim_end_matches(['.', ',', ':', ';']);
            let name = path.rsplit('/').next().unwrap_or(path);
            let shaped = path.contains('/') || has_extension(name) || line.is_some();
            if !shaped
                || path.len() < 3
                || path.contains("://")
                || path.contains("::")
                || path.starts_with('-')
                || path.chars().all(|c| !c.is_alphanumeric())
            {
                continue;
            }
            let line_of = |off: usize| {
                logical
                    .parts
                    .iter()
                    .rev()
                    .find(|(o, _)| *o <= off)
                    .map_or(0, |(_, l)| *l)
            };
            let first = line_of(start) as u32;
            let last = line_of(start + path.len().saturating_sub(1)) as u32;
            out.push(FileRef {
                text: path.to_string(),
                line,
                first_line: first,
                last_line: last,
                wrapped: last > first,
            });
            if out.len() >= cap {
                return out;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(screen: &str) -> Table {
        let mut t = detect_tables(screen);
        assert_eq!(t.len(), 1, "expected exactly one table in\n{screen}");
        t.remove(0)
    }

    #[test]
    fn markdown() {
        let t = one("| Language | Year |\n| --- | --- |\n| Rust | 2015 |\n| C | 1972 |");
        assert_eq!(t.header, ["Language", "Year"]);
        assert_eq!(t.rows, [["Rust", "2015"], ["C", "1972"]]);
        assert!(t.confident);
    }

    #[test]
    fn box_grid_with_a_rule_between_every_row() {
        let t = one("│ Language │ Year │\n\
             ├──────────┼──────┤\n\
             │ Rust     │ 2015 │\n\
             ├──────────┼──────┤\n\
             │ C        │ 1972 │\n\
             └──────────┴──────┘");
        assert_eq!(t.header, ["Language", "Year"]);
        assert_eq!(t.rows, [["Rust", "2015"], ["C", "1972"]]);
    }

    #[test]
    fn heavy_and_double_frames() {
        let t = one("┏━━━━━━━┳━━━━━━━┓\n\
             ┃ key   ┃ value ┃\n\
             ┣━━━━━━━╋━━━━━━━┫\n\
             ┃ ttl   ┃ 120s  ┃\n\
             ┗━━━━━━━┻━━━━━━━┛");
        assert_eq!(t.header, ["key", "value"]);
        assert_eq!(t.rows, [["ttl", "120s"]]);
        let t = one("╔═══════╦═══════╗\n\
             ║ key   ║ value ║\n\
             ╠═══════╬═══════╣\n\
             ║ ttl   ║ 1200s ║\n\
             ╚═══════╩═══════╝");
        assert_eq!(t.rows, [["ttl", "1200s"]]);
    }

    #[test]
    fn ascii_grid() {
        let t = one("+----------+------+\n\
             | Language | Year |\n\
             +----------+------+\n\
             | Rust     | 2015 |\n\
             +----------+------+");
        assert_eq!(t.header, ["Language", "Year"]);
        assert_eq!(t.rows, [["Rust", "2015"]]);
    }

    #[test]
    fn a_wide_cell_wraps_onto_the_next_line() {
        let t = one("│ when     │ what                    │\n\
             ├──────────┼─────────────────────────┤\n\
             │ 11:51:59 │ …1400 serves again, the │\n\
             │          │ others never came back  │\n\
             └──────────┴─────────────────────────┘");
        assert_eq!(
            t.rows,
            [["11:51:59", "…1400 serves again, the others never came back"]]
        );
    }

    #[test]
    fn a_scrolled_table_has_no_header() {
        let t = one("│          │                    │\n\
             ├──────────┼────────────────────┤\n\
             │ 11:51:59 │ …1400 serves again │\n\
             └──────────┴────────────────────┘");
        assert!(t.header.is_empty());
        assert_eq!(t.rows.len(), 1);
    }

    #[test]
    fn rule_less_but_aligned_and_padded() {
        let t = one("  │ +       │ unmerged │ to the Vault KV mount │\n\
             \x20 │ 8eab7ad │          │                       │\n\
             \x20 │ -       │ merged   │ nothing               │");
        assert_eq!(t.header, ["+", "unmerged", "to the Vault KV mount"]);
        assert_eq!(t.rows.len(), 2);
        // No rule line, so not worth lighting a bulb for on its own.
        assert!(!t.confident);
    }

    #[test]
    fn the_tui_gutter_is_not_a_cell() {
        let t = one("  ❯ │ Language │ Year │\n\
             \x20   ├──────────┼──────┤\n\
             \x20   │ Rust     │ 2015 │");
        assert_eq!(t.header, ["Language", "Year"]);
    }

    /// Each of these was a false positive on real screens; the comment names
    /// the rule that killed it.
    #[test]
    fn not_tables() {
        for (what, text) in [
            (
                "boolean-or chain (zero-width cell)",
                "        || m.contains(\"connection reset\")\n\
                 \x20       || m.contains(\"failed to write\")\n\
                 \x20       || m.contains(\"socket closed\")",
            ),
            (
                "closures (no padded separator)",
                "  4055: serve_restore::update(|c| c.ssh = Some(x));\n\
                 \x20 4066: serve_restore::update(|c| c.ssh = None);\n\
                 \x20 4105: serve_restore::update(|c| {",
            ),
            (
                "sed expressions (no padded separator)",
                "  -e \"s|^  version \\\"[^\\\"]*\\\"|  version \\\"$V\\\"|\" \\\n\
                 \x20 -e \"s|arm:   \\\"[0-9a-f]*\\\"|arm:   \\\"$A\\\"|\" \\\n\
                 \x20 -e \"s|intel: \\\"[0-9a-f]*\\\"|intel: \\\"$I\\\"|\" \\",
            ),
            (
                "a wrapped status line (two rows, no rule)",
                "  [OMC#4.14.1] | Model: Opus 5 | spent:$101.30 | thinking\n\
                 \x20 session:927m | skill:dataviz | ctx:32% | 🔧169 ⚡1",
            ),
            (
                "a dependency tree (junction glyph)",
                "│   │   ├── crypto-common v0.1.7\n\
                 │   │   │   ├── generic-array v0.14.7\n\
                 │   │   └── typenum v1.20.1",
            ),
            (
                "a flow diagram (dash runs)",
                "┌─────────┐      ┌──────────┐    ┌────────────┐\n\
                 │ Browser │─────▶│   Load   │───▶│  Database  │\n\
                 └─────────┘      └──────────┘    └────────────┘",
            ),
        ] {
            assert!(
                detect_tables(text).is_empty(),
                "{what} was recognised as a table:\n{text}"
            );
        }
    }

    /// The Claude Code welcome box is a real two-column grid with a rule inside
    /// one of its cells, so it is found — but it is a splash, not data.
    #[test]
    fn the_welcome_splash_is_not_confident() {
        let t = one(
            "│              ▐▛███▜▌              │ Tips for getting started        │\n\
             │        Welcome back Taylor!       │ Run /init to create a CLAUDE.md │\n\
             │                                   │ ─────────────────────────────── │\n\
             │             ▝▜█████▛▘             │ What's new                      │\n\
             │   Opus 5 with high effort         │ Bug fixes and reliability work  │\n\
             │             ~/tasks               │ /release-notes for more         │",
        );
        assert!(t.rules > 0);
        assert!(
            !t.confident,
            "block-element art means a splash, not a table"
        );
    }

    #[test]
    fn ordinary_links_still_work() {
        let links = detect_links(
            "see https://example.com/a for the docs\n             ⏺ opened (https://example.com/b), then\n             plain text, https://example.com/c.\n             not a link: main.rs:42 www.nope https://",
        );
        assert_eq!(
            links.iter().map(|l| l.url.as_str()).collect::<Vec<_>>(),
            [
                "https://example.com/a",
                "https://example.com/b",
                "https://example.com/c"
            ]
        );
        assert!(links.iter().all(|l| !l.wrapped));
    }

    fn cands(screen: &str) -> Vec<String> {
        file_candidates(screen)
            .into_iter()
            .map(|f| f.text)
            .collect()
    }

    /// The same four spellings `aih mock rfc` prints, and the same three
    /// decoys — the TypeScript twin in `frontend/.../rfcs.ts` is fed these too.
    #[test]
    fn rfcs_in_every_spelling_agents_write() {
        let screen = "\
RFC 9458 is Oblivious HTTP; the request encapsulation is RFC 9458 \u{a7}4.3.
Timestamps are RFC3339, and URI syntax is RFC 3986, section 3.1.
https://datatracker.ietf.org/doc/html/rfc9700#section-4.14.2

and three numbers that are not RFCs, however much they look like one:
STD 66  BCP 14  rfc-editor.org";
        let got: Vec<(u32, Option<String>)> = detect_rfcs(screen)
            .into_iter()
            .map(|r| (r.number, r.section))
            .collect();
        assert_eq!(
            got,
            vec![
                (9458, None),
                (9458, Some("4.3".into())),
                (3339, None),
                (3986, Some("3.1".into())),
                (9700, Some("4.14.2".into())),
            ]
        );
    }

    #[test]
    fn a_sentence_ending_dot_is_not_another_level() {
        assert_eq!(
            detect_rfcs("see RFC 9110 section 9.3.1.")[0]
                .section
                .as_deref(),
            Some("9.3.1")
        );
    }

    #[test]
    fn a_line_number_comes_off_the_path() {
        let f = file_candidates("edited src/lib.rs:42:5 just now");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].text, "src/lib.rs");
        assert_eq!(f[0].line, Some(42));
        assert!(!f[0].wrapped);
    }

    /// The pane cut the path mid-name; the unwrap the links use puts it back.
    #[test]
    fn a_pty_wrapped_path_arrives_whole() {
        let f = file_candidates("see android/app/src/main/java/dev/aiherd/app/De\ntail.kt for it");
        assert!(f
            .iter()
            .any(|c| c.text == "android/app/src/main/java/dev/aiherd/app/Detail.kt"));
        assert!(
            f.iter()
                .find(|c| c.text.ends_with("Detail.kt"))
                .unwrap()
                .wrapped
        );
    }

    #[test]
    fn a_colon_ending_the_line_above_stays_off_the_path() {
        let screen = "  The generated sample report is only available in the following file:\n  /private/tmp/sandbox/session-1/-Users-developer-demo-files/00000000-0000-4000-8000-000000\n  000000/scratchpad/example-report.md\n";
        let f = file_candidates(screen);
        let want = "/private/tmp/sandbox/session-1/-Users-developer-demo-files/00000000-0000-4000-8000-000000000000/scratchpad/example-report.md";
        let hit = f
            .iter()
            .find(|c| c.text == want)
            .unwrap_or_else(|| panic!("{f:?}"));
        assert_eq!((hit.first_line, hit.last_line), (1, 2));
    }

    #[test]
    fn prose_and_code_are_not_paths() {
        let c = cands("the build failed after 1.5 s, see std::fs and --no-verify");
        assert!(c.is_empty(), "{c:?}");
    }

    #[test]
    fn a_url_is_not_a_path() {
        assert!(cands("https://docs.rs/tokio/latest/index.html").is_empty());
    }

    #[test]
    fn a_bare_name_needs_an_extension_or_a_line() {
        assert_eq!(cands("look in docs for Detail.kt"), ["Detail.kt"]);
    }
}
