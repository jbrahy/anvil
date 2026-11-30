//! Groups logical lines into sections and finds the files they name.

use crate::model::{
    ConditionalBlock, Directive, FileKind, HaproxyConfig, ReferencedFile, Section, SectionKind,
};
use crate::token::{LogicalLine, ParseError, ParseErrorKind, tokenize};
use std::path::PathBuf;

/// Larger input is refused before it is read further.
pub const MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;

/// Deepest accepted nesting of `.if` blocks.
pub const MAX_CONDITIONAL_DEPTH: usize = 100;

/// An `.if` still waiting for its `.endif`.
struct OpenBlock {
    /// Index into [`HaproxyConfig::conditional_blocks`].
    block: usize,
    seen_else: bool,
}

/// Parse the text of an haproxy.cfg. No file it names is read, no condition is
/// evaluated and no environment variable is expanded.
pub fn parse(text: &str) -> Result<HaproxyConfig, ParseError> {
    if text.len() > MAX_INPUT_BYTES {
        return Err(ParseError {
            line: 0,
            kind: ParseErrorKind::InputTooLarge,
        });
    }
    let mut config = HaproxyConfig::default();
    let mut open = Vec::new();
    for LogicalLine {
        line,
        mut words,
        env_expansion,
        continued,
    } in tokenize(text)?
    {
        if continued {
            config.continuation_lines.push(line);
        }
        if words.is_empty() {
            continue;
        }
        let fail = |kind| ParseError { line, kind };
        let args = words.split_off(1);
        let name = words.pop().unwrap_or_default();
        let mut directive = Directive {
            name,
            args,
            line,
            inside_conditional: !open.is_empty(),
            env_expansion,
            continued,
        };
        if directive.name.starts_with('.') {
            preprocessor(directive, &mut open, &mut config).map_err(fail)?;
        } else if let Some(kind) = section_kind(&directive.name) {
            config
                .sections
                .push(section(kind, directive).map_err(fail)?);
        } else {
            let section = config
                .sections
                .last_mut()
                .ok_or(fail(ParseErrorKind::DirectiveOutsideSection))?;
            directive.inside_conditional |= section.inside_conditional;
            references(&directive, &mut config.referenced_files);
            section.directives.push(directive);
        }
    }
    match open.last() {
        Some(unclosed) => Err(ParseError {
            line: config.conditional_blocks[unclosed.block].line,
            kind: ParseErrorKind::UnterminatedConditional,
        }),
        None => Ok(config),
    }
}

/// Record a line starting with a dot and track `.if` nesting. Nothing is evaluated.
fn preprocessor(
    mut directive: Directive,
    open: &mut Vec<OpenBlock>,
    config: &mut HaproxyConfig,
) -> Result<(), ParseErrorKind> {
    use ParseErrorKind::*;
    let has_args = !directive.args.is_empty();
    match directive.name.as_str() {
        ".if" => {
            if !has_args {
                return Err(MalformedConditional);
            }
            if open.len() >= MAX_CONDITIONAL_DEPTH {
                return Err(ConditionalTooDeep);
            }
            open.push(OpenBlock {
                block: config.conditional_blocks.len(),
                seen_else: false,
            });
            // `end_line` is set by the `.endif`; without one parsing fails.
            config.conditional_blocks.push(ConditionalBlock {
                line: directive.line,
                end_line: 0,
            });
        }
        word @ (".elif" | ".else") => {
            let is_else = word == ".else";
            // `.elif` needs a condition and `.else` takes none.
            if has_args == is_else {
                return Err(MalformedConditional);
            }
            let top = open
                .last_mut()
                .filter(|top| !top.seen_else)
                .ok_or(StrayConditional)?;
            top.seen_else = is_else;
            directive.inside_conditional = open.len() > 1;
        }
        ".endif" => {
            if has_args {
                return Err(MalformedConditional);
            }
            let closed = open.pop().ok_or(StrayConditional)?;
            config.conditional_blocks[closed.block].end_line = directive.line;
            directive.inside_conditional = !open.is_empty();
        }
        ".notice" | ".warning" | ".alert" | ".diag" => {}
        ".include" => {
            if !has_args {
                return Err(MissingIncludePath);
            }
            for path in &directive.args {
                config.referenced_files.push(ReferencedFile {
                    kind: FileKind::Include,
                    path: PathBuf::from(path),
                    referenced_from_line: directive.line,
                    optional: false,
                });
            }
        }
        _ => return Err(UnknownPreprocessor),
    }
    config.preprocessor.push(directive);
    Ok(())
}

fn section_kind(keyword: &str) -> Option<SectionKind> {
    Some(match keyword {
        "global" => SectionKind::Global,
        "defaults" => SectionKind::Defaults,
        "frontend" => SectionKind::Frontend,
        "backend" => SectionKind::Backend,
        "listen" => SectionKind::Listen,
        "userlist" | "resolvers" | "peers" | "mailers" | "cache" | "http-errors" | "program"
        | "ring" | "log-forward" | "fcgi-app" | "crt-store" | "traces" | "log-profile" | "acme"
        | "namespace_list" => SectionKind::Other(keyword.to_string()),
        _ => return None,
    })
}

fn section(kind: SectionKind, header: Directive) -> Result<Section, ParseErrorKind> {
    let proxy = matches!(
        kind,
        SectionKind::Frontend | SectionKind::Backend | SectionKind::Listen
    );
    let defaults = kind == SectionKind::Defaults;
    let mut words = header.args.into_iter().peekable();
    let name = match kind {
        SectionKind::Global => None,
        SectionKind::Defaults => words.next_if(|word| word != "from"),
        _ => words.next(),
    };
    if proxy && name.is_none() {
        return Err(ParseErrorKind::MissingSectionName);
    }
    let from = if (proxy || defaults) && words.next_if(|word| word == "from").is_some() {
        Some(words.next().ok_or(ParseErrorKind::MissingFromName)?)
    } else {
        None
    };
    Ok(Section {
        kind,
        name,
        from,
        extra_args: words.collect(),
        line: header.line,
        inside_conditional: header.inside_conditional,
        env_expansion: header.env_expansion,
        continued: header.continued,
        directives: Vec::new(),
    })
}

/// Add every file `directive` names to `found`.
fn references(directive: &Directive, found: &mut Vec<ReferencedFile>) {
    let line = directive.line;
    let args = &directive.args;
    // `acl <name> <criterion> [flags] [values]`
    if directive.name == "acl" {
        acl_flags(args.get(2..).unwrap_or_default(), line, found);
    }
    // An anonymous ACL in a condition: `{ <criterion> [flags] [values] }`
    for (at, word) in args.iter().enumerate() {
        if word.trim_start_matches('!') == "{" {
            acl_flags(args.get(at + 2..).unwrap_or_default(), line, found);
        }
    }
    if matches!(directive.name.as_str(), "bind" | "default-bind") {
        for pair in args.windows(2) {
            if pair[0] == "crt-list" {
                add_file(FileKind::CrtList, &pair[1], line, found);
            }
        }
    }
    for arg in args {
        for path in map_converter_paths(arg) {
            add_file(FileKind::MapFile, path, line, found);
        }
    }
}

/// Read the flags at the start of an ACL, stopping at `--` or the first value.
fn acl_flags(words: &[String], line: usize, found: &mut Vec<ReferencedFile>) {
    // Never past the next anonymous ACL: it is read on its own, and a long line is
    // then read once rather than once per `{`.
    let mut words = words
        .iter()
        .take_while(|word| word.trim_start_matches('!') != "{");
    let mut kind = FileKind::ListFile;
    while let Some(word) = words.next() {
        match word.as_str() {
            "-f" => match words.next() {
                Some(path) if path != "}" => add_file(kind, path, line, found),
                _ => break,
            },
            // Later `-f` files are loaded as maps.
            "-M" => kind = FileKind::MapFile,
            // These take an argument.
            "-m" | "-u" => {
                words.next();
            }
            "--" => break,
            flag if flag.starts_with('-') => {}
            _ => break,
        }
    }
}

/// The first argument of every `map*()` converter in `expression`. A converter follows a comma.
fn map_converter_paths(expression: &str) -> impl Iterator<Item = &str> {
    expression.match_indices("map").filter_map(|(at, word)| {
        if !expression[..at].trim_end().ends_with(',') {
            return None;
        }
        let rest = &expression[at + word.len()..];
        // `map(` or `map_<match>[_<output>](`
        if !rest.starts_with(['(', '_']) {
            return None;
        }
        let body = rest
            .trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_')
            .strip_prefix('(')?
            .trim_start();
        match body.chars().next()? {
            quote @ ('"' | '\'') => body[1..].split_once(quote).map(|(path, _)| path),
            _ => body.find([',', ')']).map(|end| body[..end].trim_end()),
        }
    })
}

fn add_file(kind: FileKind, name: &str, line: usize, found: &mut Vec<ReferencedFile>) {
    // `virt@` and `ref@` name entries held in memory, not files.
    if name.starts_with("virt@") || name.starts_with("ref@") {
        return;
    }
    let (path, optional) = match name.strip_prefix("opt@") {
        Some(path) => (path, true),
        None => (name.strip_prefix("file@").unwrap_or(name), false),
    };
    if !path.is_empty() {
        found.push(ReferencedFile {
            kind,
            path: PathBuf::from(path),
            referenced_from_line: line,
            optional,
        });
    }
}
