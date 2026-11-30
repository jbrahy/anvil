//! Header and redirect templates. Values expand once and are never re-parsed.

use crate::RequestFacts;
use crate::matcher::EvalState;

#[derive(Debug, Clone, PartialEq)]
enum Part {
    Lit(String),
    Host,
    Path,
    Query,
    SrcIp,
    Method,
}

/// A parsed template. Placeholders: `{host}` `{path}` `{query}` `{src_ip}`
/// `{method}`. `{{` and `}}` are literal braces.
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

    /// Renders a redirect `Location`. A leading run of `/` and `\` (with any tabs or
    /// spaces among them) that a placeholder value helped make collapses to one `/`, so
    /// a client path like `//evil.example` never becomes a protocol-relative redirect
    /// to another host. A run written wholly in the template's literal text, such as
    /// `//other.example/x`, is kept as written.
    pub fn render_location(&self, req: &RequestFacts, state: &EvalState) -> String {
        let (out, first_sub) = self.render_marked(req, state);
        let run = out
            .bytes()
            .take_while(|b| matches!(b, b'/' | b'\\' | b'\t' | b' '))
            .count();
        let slashes = out[..run]
            .bytes()
            .filter(|b| matches!(b, b'/' | b'\\'))
            .count();
        match first_sub {
            Some(at) if slashes >= 2 && at < run => format!("/{}", &out[run..]),
            _ => out,
        }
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
