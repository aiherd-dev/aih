pub(super) fn paint(message: Option<&str>) {
    if let Some(m) = message {
        eprintln!("{m}");
    }
}
pub(super) struct Terminal;
impl Terminal {
    pub(super) fn new() -> std::io::Result<Self> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "terminal overlay is unavailable on Windows",
        ))
    }
    pub(super) fn configure(&self, _: &mut std::process::Command) {}
    pub(super) fn forward(
        &self,
        mut output: std::process::ChildStdout,
    ) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            let _ = std::io::copy(&mut output, &mut std::io::stdout());
        })
    }
}
