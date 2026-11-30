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

    /// True when the template holds `{path}`, the raw request path.
    pub(crate) fn reads_path(&self) -> bool {
        self.parts.contains(&Part::Path)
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
        let mut out = String::new();
        for p in &self.parts {
            match p {
                Part::Lit(s) => out.push_str(s),
                Part::Host => out.push_str(req.host.as_str()),
                Part::Path => out.push_str(req.path.raw()),
                Part::Query => out.push_str(req.query.unwrap_or("")),
                Part::SrcIp => out.push_str(&state.client_ip.to_string()),
                Part::Method => out.push_str(req.method.as_str()),
            }
        }
        out
    }
}
