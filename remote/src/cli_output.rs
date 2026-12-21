//! Fallible CLI output. Command callers can unwind normally on a closed pipe,
//! release leases and terminal guards, then choose their exit status at main.
use std::fmt;
use std::io::{self, Write};

pub fn stdout(arguments: fmt::Arguments<'_>) -> io::Result<()> {
    io::stdout()
        .lock()
        .write_fmt(arguments)
        .map_err(stdout_error)
}

#[derive(Debug)]
struct StdoutFailure(io::Error);
impl fmt::Display for StdoutFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}
impl std::error::Error for StdoutFailure {}

fn stdout_error(error: io::Error) -> io::Error {
    io::Error::new(error.kind(), StdoutFailure(error))
}

/// Preserve the origin of output errors even in generic protocol writers.
pub struct OutputWriter<W>(pub W);
impl<W: Write> Write for OutputWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.write(bytes).map_err(stdout_error)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush().map_err(stdout_error)
    }
}

pub struct DiagnosticWriter<W>(pub W);
impl<W: Write> Write for DiagnosticWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.write(bytes).map_err(io::Error::other)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush().map_err(io::Error::other)
    }
}

pub fn stderr(arguments: fmt::Arguments<'_>) -> io::Result<()> {
    // A failed prompt/diagnostic is not a successful downstream consumer exit.
    io::stderr()
        .lock()
        .write_fmt(arguments)
        .map_err(io::Error::other)
}

/// Diagnostics must not panic when stderr itself is unavailable.
pub fn report_error(error: impl fmt::Display) {
    let _ = stderr(format_args!("Error: {error}\n"));
}

pub fn exit_code(error: &crate::error::AppError) -> i32 {
    match error {
        crate::error::AppError::Io(error)
            if error.kind() == io::ErrorKind::BrokenPipe
                && error
                    .get_ref()
                    .is_some_and(|source| source.is::<StdoutFailure>()) =>
        {
            0
        }
        _ => 1,
    }
}

#[macro_export]
macro_rules! cli_print {
    ($($argument:tt)*) => { $crate::cli_output::stdout(format_args!($($argument)*)) };
}

#[macro_export]
macro_rules! cli_println {
    () => { $crate::cli_output::stdout(format_args!("\n")) };
    ($($argument:tt)*) => {
        $crate::cli_output::stdout(format_args!("{}\n", format_args!($($argument)*)))
    };
}

#[macro_export]
macro_rules! cli_eprint {
    ($($argument:tt)*) => { $crate::cli_output::stderr(format_args!($($argument)*)) };
}

#[macro_export]
macro_rules! cli_eprintln {
    () => { $crate::cli_output::stderr(format_args!("\n")) };
    ($($argument:tt)*) => {
        $crate::cli_output::stderr(format_args!("{}\n", format_args!($($argument)*)))
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_broken_pipe_is_a_successful_early_consumer_exit() {
        assert_eq!(
            exit_code(&stdout_error(io::Error::from(io::ErrorKind::BrokenPipe)).into()),
            0
        );
        // A broken IPC or diagnostic pipe must not hide an unsuccessful operation.
        assert_eq!(
            exit_code(&io::Error::from(io::ErrorKind::BrokenPipe).into()),
            1
        );
        assert_eq!(
            exit_code(&io::Error::from(io::ErrorKind::WriteZero).into()),
            1
        );
        assert_eq!(
            exit_code(&io::Error::from(io::ErrorKind::PermissionDenied).into()),
            1
        );
    }

    #[test]
    fn generic_writers_distinguish_data_output_from_failed_diagnostics() {
        struct Gone;
        impl Write for Gone {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
        }
        let output = OutputWriter(Gone).write_all(b"data").unwrap_err();
        assert_eq!(exit_code(&output.into()), 0);
        let diagnostic = DiagnosticWriter(Gone)
            .write_all(b"acknowledged")
            .unwrap_err();
        assert_eq!(exit_code(&diagnostic.into()), 1);
    }
}
