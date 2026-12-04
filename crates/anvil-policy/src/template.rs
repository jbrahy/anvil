//! Header and redirect templates. Values expand once and are never re-parsed.

use crate::RequestFacts;
use crate::matcher::EvalState;

#[derive(Debug, Clone, PartialEq)]
enum Part {
    Lit(String),
    Host,
    Path,
    Query,
    Uri,
    SrcIp,
    Method,
}

/// A parsed template. Placeholders: `{host}` `{path}` `{query}` `{uri}` `{src_ip}`
/// `{method}`. `{uri}` is the raw path, then `?` and the raw query when the request
/// target had a `?` (an empty query keeps its `?`). `{{` and `}}` are literal braces.
#[derive(Debug, Clone, PartialEq)]
pub struct Template {
    parts: Vec<Part>,
    /// The text the template was built from.
    src: String,
}

impl Template {
    pub fn parse(src: &str) -> Result<Template, String> {
        let mut parts = Vec::new();
        let mut lit = String::new();
        let mut chars = src.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '{' if chars.peek() == Some(&'{') => {
                    chars.next();
                    lit.push('{');
                }
                '}' if chars.peek() == Some(&'}') => {
                    chars.next();
                    lit.push('}');
                }
                '}' => return Err("unmatched '}' in template (use \"}}\" for a literal)".into()),
                '{' => {
                    let mut name = String::new();
                    loop {
                        match chars.next() {
                            Some('}') => break,
                            Some(c) => name.push(c),
                            None => return Err("unterminated '{' in template".into()),
                        }
                    }
                    let part = match name.as_str() {
                        "host" => Part::Host,
                        "path" => Part::Path,
                        "query" => Part::Query,
                        "uri" => Part::Uri,
                        "src_ip" => Part::SrcIp,
                        "method" => Part::Method,
                        other => return Err(format!("unknown placeholder {{{other}}}")),
                    };
                    if !lit.is_empty() {
                        parts.push(Part::Lit(std::mem::take(&mut lit)));
                    }
                    parts.push(part);
                }
                c => lit.push(c),
            }
        }
        if !lit.is_empty() {
            parts.push(Part::Lit(lit));
        }
        Ok(Template {
            parts,
            src: src.to_owned(),
        })
    }

    /// A template that renders to exactly `s`, with no placeholders.
    pub(crate) fn literal(s: String) -> Template {
        Template {
            parts: vec![Part::Lit(s.clone())],
            src: s,
        }
    }

    /// The placeholder that puts the raw request path into the value: `{path}`, else
    /// `{uri}`, else `None`.
    pub(crate) fn raw_path_placeholder(&self) -> Option<&'static str> {
        if self.parts.contains(&Part::Path) {
            Some("{path}")
        } else if self.parts.contains(&Part::Uri) {
            Some("{uri}")
        } else {
            None
        }
    }

    /// The template text as written in the config. For a value that was
    /// already rendered (request header ops), the rendered value itself.
    pub fn as_str(&self) -> &str {
        &self.src
    }

    /// The literal (non-placeholder) text, with `{{` and `}}` already unescaped.
    pub(crate) fn literals(&self) -> impl Iterator<Item = &str> {
        self.parts.iter().filter_map(|p| match p {
            Part::Lit(s) => Some(s.as_str()),
            _ => None,
        })
    }

    pub fn render(&self, req: &RequestFacts, state: &EvalState) -> String {
        self.render_marked(req, state).0
    }

    /// Renders a redirect `Location` (or `Content-Location`). Slashes a placeholder value
    /// helped make never start an authority:
    ///
    /// - A leading run of two or more `/` and `\` (with any tabs or spaces among them)
    ///   collapses to one `/`, so a client path like `//evil.example` never becomes a
    ///   protocol-relative redirect to another host.
    /// - After a literal `scheme:`, a run of one or more such slashes is replaced, scheme
    ///   included, by one `/`: `https:/evil.example` still names the host `evil.example`
    ///   to a browser on a page of another scheme.
    ///
    /// A run written wholly in the template's literal text, such as `//other.example/x`
    /// or `https://other.example{path}`, is kept as written.
    pub fn render_location(&self, req: &RequestFacts, state: &EvalState) -> String {
        let (out, first_sub) = self.render_marked(req, state);
        let Some(sub) = first_sub else {
            return out;
        };
        let scheme = scheme_len(&out).filter(|&n| n <= sub);
        let start = scheme.unwrap_or(0);
        let rest = &out[start..];
        let run = rest
            .bytes()
            .take_while(|b| matches!(b, b'/' | b'\\' | b'\t' | b' '))
            .count();
        let slashes = rest[..run]
            .bytes()
            .filter(|b| matches!(b, b'/' | b'\\'))
            .count();
        let min = if scheme.is_some() { 1 } else { 2 };
        if slashes >= min && start + run > sub {
            format!("/{}", &rest[run..])
        } else {
            out
        }
    }

    /// Whether `{query}` comes before any literal `?`, where it could form a scheme,
    /// host or path rather than a query. `{uri}` is no `?` here: it holds one only when
    /// the request had one.
    pub(crate) fn query_before_question_mark(&self) -> bool {
        for p in &self.parts {
            match p {
                Part::Lit(s) if s.contains('?') => return false,
                Part::Query => return true,
                _ => {}
            }
        }
        false
    }

    /// Whether the template has any placeholder.
    pub(crate) fn has_placeholders(&self) -> bool {
        self.parts.iter().any(|p| !matches!(p, Part::Lit(_)))
    }

    /// The rendered text and the byte offset where the first non-empty placeholder
    /// value starts, if any.
    fn render_marked(&self, req: &RequestFacts, state: &EvalState) -> (String, Option<usize>) {
        let mut out = String::new();
        let mut first_sub = None;
        for p in &self.parts {
            let start = out.len();
            match p {
                Part::Lit(s) => {
                    out.push_str(s);
                    continue;
                }
                Part::Host => out.push_str(req.host.as_str()),
                Part::Path => out.push_str(req.path.raw()),
                Part::Query => out.push_str(req.query.unwrap_or("")),
                Part::Uri => {
                    out.push_str(req.path.raw());
                    if let Some(q) = req.query {
                        out.push('?');
                        out.push_str(q);
                    }
                }
                Part::SrcIp => out.push_str(&state.client_ip.to_string()),
                Part::Method => out.push_str(req.method.as_str()),
            }
            if first_sub.is_none() && out.len() > start {
                first_sub = Some(start);
            }
        }
        (out, first_sub)
    }
}

/// The length of a leading URL scheme and its `:` (`https:` is 6), if `s` starts with one.
fn scheme_len(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    if !b.first()?.is_ascii_alphabetic() {
        return None;
    }
    let n = b
        .iter()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
        .count();
    (b.get(n) == Some(&b':')).then_some(n + 1)
}
