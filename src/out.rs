//! Terminal output shaped like Laravel's console components (info/warn/error
//! lines, two-column details, tasks) and Symfony's table, so `kv` prints what
//! the PHP version printed. Colours only on a terminal, and never with NO_COLOR
//! (`--ansi` / `--no-ansi` force them on/off).

use std::io::IsTerminal;

pub struct Out {
    color: bool,
    width: usize,
}

const RESET: &str = "\x1b[0m";

impl Out {
    pub fn new(force_color: Option<bool>) -> Self {
        let color = match force_color {
            Some(forced) => {
                if forced {
                    enable_ansi();
                }
                forced
            }
            None => {
                std::io::stdout().is_terminal()
                    && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty())
                    && enable_ansi()
            }
        };
        let width = std::env::var("COLUMNS")
            .ok()
            .and_then(|c| c.parse().ok())
            .or_else(|| terminal_size::terminal_size().map(|(w, _)| w.0 as usize))
            .unwrap_or(80);
        Self { color, width }
    }

    fn paint(&self, code: &str, s: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{s}{RESET}")
        } else {
            s.to_string()
        }
    }

    /// Render `<comment>...</comment>` highlights (yellow).
    fn markup(&self, s: &str) -> String {
        let (open, close) = if self.color {
            ("\x1b[33m", RESET)
        } else {
            ("", "")
        };
        s.replace("<comment>", open).replace("</comment>", close)
    }

    fn line(&self, label: &str, code: &str, message: &str) {
        println!("{}", self.format_line(label, code, message));
    }

    fn format_line(&self, label: &str, code: &str, message: &str) -> String {
        let mut message = message.to_string();
        if !message.ends_with(['.', '?', '!', ':']) {
            message.push('.');
        }
        format!(
            "\n  {} {}\n",
            self.paint(code, &format!(" {label} ")),
            self.markup(&message)
        )
    }

    /// An uncaught failure (the PHP version threw): ERROR line on stderr.
    pub fn fail(&self, message: &str) {
        eprintln!("{}", self.format_line("ERROR", "41;37", message));
    }

    pub fn info(&self, message: &str) {
        self.line("INFO", "44;37", message);
    }

    pub fn warn(&self, message: &str) {
        self.line("WARN", "43;30", message);
    }

    pub fn error(&self, message: &str) {
        self.line("ERROR", "41;37", message);
    }

    /// Run a step, then print `  description ...... 12ms DONE` (or FAIL).
    pub fn task<T, E>(&self, description: &str, f: impl FnOnce() -> Result<T, E>) -> Result<T, E> {
        let start = std::time::Instant::now();
        let result = f();
        let ms = start.elapsed().as_millis();
        let status = if result.is_ok() {
            self.paint("1;32", "DONE")
        } else {
            self.paint("1;31", "FAIL")
        };
        let time = format!("{ms}ms");
        let room = self.width.min(150).saturating_sub(4);
        let dots = room.saturating_sub(len(description) + time.len() + 4 + 3);
        println!(
            "  {description} {} {} {status}",
            self.paint("90", &".".repeat(dots.max(1))),
            self.paint("90", &time)
        );
        result
    }

    /// Symfony console table, default style. A cell with line breaks spans
    /// several lines of its row, like Symfony.
    pub fn table(&self, headers: &[&str], rows: &[Vec<String>]) {
        let rows: Vec<Vec<String>> = rows
            .iter()
            .flat_map(|r| {
                let cells: Vec<Vec<&str>> = r.iter().map(|c| c.split('\n').collect()).collect();
                let height = cells.iter().map(Vec::len).max().unwrap_or(1);
                (0..height)
                    .map(|i| {
                        cells
                            .iter()
                            .map(|c| c.get(i).unwrap_or(&"").trim_end_matches('\r').to_string())
                            .collect()
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        let rows = &rows;
        let widths: Vec<usize> = (0..headers.len())
            .map(|i| {
                rows.iter()
                    .map(|r| len(&r[i]))
                    .chain([len(headers[i])])
                    .max()
                    .unwrap_or(0)
            })
            .collect();
        let border = widths.iter().fold("+".to_string(), |acc, w| {
            format!("{acc}{}+", "-".repeat(w + 2))
        });
        let row = |cells: Vec<String>, header: bool| {
            cells
                .iter()
                .zip(&widths)
                .fold("|".to_string(), |acc, (cell, w)| {
                    let padded = format!("{cell}{}", " ".repeat(w - len(cell)));
                    let padded = if header {
                        self.paint("32", &padded)
                    } else {
                        padded
                    };
                    format!("{acc} {padded} |")
                })
        };
        println!("{border}");
        println!(
            "{}",
            row(headers.iter().map(|h| h.to_string()).collect(), true)
        );
        println!("{border}");
        for r in rows {
            println!("{}", row(r.clone(), false));
        }
        println!("{border}");
    }
}

fn len(s: &str) -> usize {
    s.chars().count()
}

/// Colours need virtual-terminal processing on the Windows console.
#[cfg(windows)]
fn enable_ansi() -> bool {
    use windows_sys::Win32::System::Console::{
        ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode, GetStdHandle, STD_OUTPUT_HANDLE,
        SetConsoleMode,
    };
    // SAFETY: plain console API calls on this process's own stdout handle.
    unsafe {
        let handle = GetStdHandle(STD_OUTPUT_HANDLE);
        let mut mode = 0;
        GetConsoleMode(handle, &mut mode) != 0
            && SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0
    }
}

#[cfg(not(windows))]
fn enable_ansi() -> bool {
    true
}
