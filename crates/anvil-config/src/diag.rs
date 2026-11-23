use std::path::PathBuf;

/// A config error tied to a file and, when known, a 1-based line.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{}", self.render())]
pub struct Diagnostic {
    pub file: PathBuf,
    pub line: Option<usize>,
    pub message: String,
}

impl Diagnostic {
    fn render(&self) -> String {
        match self.line {
            Some(line) => format!("error: {}:{}: {}", self.file.display(), line, self.message),
            None => format!("error: {}: {}", self.file.display(), self.message),
        }
    }
}
