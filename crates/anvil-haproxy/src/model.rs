//! The parsed form of an haproxy.cfg. Nothing here is interpreted: the model keeps
//! every word and its line so a later mapping pass can report what it cannot translate.
//!
//! The words hold passwords and tokens, so `Debug` shows keywords, section names, line
//! numbers and counts of the rest, never arguments or file paths.

use std::fmt;
use std::path::PathBuf;

/// A whole parsed configuration, in file order within each list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HaproxyConfig {
    pub sections: Vec<Section>,
    /// Every place a file is named. The parser reads none of them.
    pub referenced_files: Vec<ReferencedFile>,
    /// `.if` blocks, ordered by their opening line.
    pub conditional_blocks: Vec<ConditionalBlock>,
    /// Every line starting with a dot (`.if`, `.elif`, `.else`, `.endif`, `.notice`,
    /// `.warning`, `.alert`, `.diag`, `.include`). They belong to no section and none is evaluated.
    pub preprocessor: Vec<Directive>,
    /// First physical line of every logical line that spanned more than one, in file order,
    /// including preprocessor lines and lines that hold no words. The HAProxy manual
    /// documents no backslash continuation, so HAProxy may read those physical lines
    /// separately: a section header or `.if` swallowed this way changes what the
    /// following lines belong to.
    pub continuation_lines: Vec<usize>,
}

/// The keyword that opens a section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SectionKind {
    Global,
    Defaults,
    Frontend,
    Backend,
    Listen,
    /// Any other HAProxy section (`userlist`, `resolvers`, `peers`, ...), by keyword.
    Other(String),
}

#[derive(Clone, PartialEq, Eq)]
pub struct Section {
    pub kind: SectionKind,
    pub name: Option<String>,
    /// The defaults section named after `from`.
    pub from: Option<String>,
    /// Header words that are neither the keyword, the name nor `from <name>`,
    /// for example a bind address on a `listen` line.
    pub extra_args: Vec<String>,
    /// Line of the section header.
    pub line: usize,
    /// The header is inside a `.if` block. Every directive of such a section is marked
    /// conditional too, including those after the `.endif`: which section they belong
    /// to depends on a condition that is not evaluated.
    pub inside_conditional: bool,
    /// The header line has a `$` inside double quotes (kept verbatim).
    pub env_expansion: bool,
    /// The header spanned more than one physical line, joined by a trailing backslash.
    pub continued: bool,
    pub directives: Vec<Directive>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Directive {
    /// The first word of the line.
    pub name: String,
    /// The remaining words, with quotes and escapes resolved.
    pub args: Vec<String>,
    /// First physical line of the directive, counted from 1.
    pub line: usize,
    /// Inside a `.if` block, or in a section opened inside one.
    pub inside_conditional: bool,
    /// HAProxy would have expanded an environment variable somewhere on this line: there is
    /// an unescaped `$` inside double quotes. The text is kept verbatim. With `${NAME[*]}`
    /// the number of arguments would differ as well.
    pub env_expansion: bool,
    /// The line spanned more than one physical line, joined by a trailing backslash.
    /// See [`HaproxyConfig::continuation_lines`].
    pub continued: bool,
}

/// One `.if` ... `.endif` block. Its condition words are in the matching
/// [`HaproxyConfig::preprocessor`] entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConditionalBlock {
    /// Line of the `.if`.
    pub line: usize,
    /// Line of the matching `.endif`.
    pub end_line: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    /// A `map*()` converter, or `-f` after `-M`.
    MapFile,
    /// `-f` in an ACL or an anonymous `{ }` condition.
    ListFile,
    /// `crt-list` on a `bind` or `default-bind` line.
    CrtList,
    /// `.include`.
    Include,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ReferencedFile {
    pub kind: FileKind,
    /// As written, without a `file@` or `opt@` prefix. Not resolved or checked.
    pub path: PathBuf,
    pub referenced_from_line: usize,
    /// Written with `opt@`: HAProxy accepts a missing file.
    pub optional: bool,
}

impl fmt::Debug for Section {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Section")
            .field("kind", &self.kind)
            .field("name", &self.name)
            .field("from", &self.from)
            .field("extra_args", &self.extra_args.len())
            .field("line", &self.line)
            .field("directives", &self.directives)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Directive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Directive")
            .field("name", &self.name)
            .field("args", &self.args.len())
            .field("line", &self.line)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for ReferencedFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReferencedFile")
            .field("kind", &self.kind)
            .field("line", &self.referenced_from_line)
            .field("optional", &self.optional)
            .finish_non_exhaustive()
    }
}
