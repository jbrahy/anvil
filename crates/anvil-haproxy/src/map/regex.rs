//! Regexes passed to anvil as HAProxy wrote them. Only what HAProxy's PCRE and anvil's
//! engine (the Rust `regex` crate) read alike passes, and every refusal names the
//! construct. What passes is then checked by anvil-policy's own validator for the
//! matcher or op that holds it, so the limits are always anvil's.

use std::collections::BTreeSet;
use std::iter::Peekable;
use std::str::Chars;

/// The most PCRE repeats: a larger count is an error there.
const MAX_REPEAT: u32 = 65_535;

const MISSING: &str = "which anvil's regex engine does not have";
const NOT_TRANSLATED: &str = "which is not translated";

/// The refusal of a regex holding `what`.
fn holds(what: impl std::fmt::Display, why: &str) -> String {
    format!("the regex holds {what}, {why}")
}

/// What `vet` learned of a regex.
#[derive(Debug, Default)]
pub(crate) struct Vetted {
    /// How many capture groups it has.
    pub groups: usize,
    /// The capture groups that may match more than once (quantified with a maximum
    /// above one, or inside a group that is): PCRE and Rust may keep a different last
    /// value for them.
    pub repeated: BTreeSet<usize>,
}

/// What `pattern` holds, when HAProxy's PCRE and anvil's engine read it alike: plain
/// characters, `.`, classes, groups, anchors and repetition, with the escapes `\.`,
/// `\d`, `\w`, `\s` and a backslash before ASCII punctuation, and `(?i)`, `(?i:` or
/// `(?:` as the only group flags. Refused besides, by name:
///
/// - a character outside ASCII, which the engines may class otherwise;
/// - a backreference, lookaround, an atomic group, recursion, a conditional, a named
///   group or a verb, which anvil's engine does not have or which is not translated;
/// - a possessive quantifier (`a++`), which anvil reads as a repetition;
/// - a quantifier on a quantifier (`a**`, `a{2}{3}`, `a???`), or one with nothing to
///   repeat (at the start, or after `^`, `$`, `(`, `|` or a flag group), which PCRE2
///   refuses, so HAProxy would not load the config;
/// - every other escape: `\K`, `\R`, `\h`, `\v`, `\z`, `\Q`, `\x`, `\p`, `\b`, octal...;
/// - inline flags other than `i`, POSIX classes, class set operations (`&&`) and a
///   class starting with `]` (PCRE reads `[]-a]` as a range, Rust as three characters).
pub(crate) fn vet(pattern: &str) -> Result<Vetted, String> {
    /// What the last token outside a class was.
    #[derive(Clone, Copy, PartialEq)]
    enum Last {
        /// Nothing a quantifier may follow.
        Edge,
        Atom,
        Quantifier,
        /// A quantifier made lazy by `?`.
        Lazy,
    }
    if let Some(c) = pattern.chars().find(|c| !c.is_ascii()) {
        return Err(holds(
            format!("the character {c:?} outside ASCII"),
            "which the engines may class otherwise",
        ));
    }
    let mut out = Vetted::default();
    // The capture groups inside each open group, innermost last.
    let mut open: Vec<Vec<usize>> = Vec::new();
    // Those of the group the last token closed, if it closed one.
    let mut closed: Option<Vec<usize>> = None;
    let mut last = Last::Edge;
    let mut chars = pattern.chars().peekable();
    while let Some(c) = chars.next() {
        let just_closed = closed.take();
        last = match c {
            '*' | '+' | '?' | '{' => match (last, c) {
                (Last::Atom, _) => {
                    let many = match c {
                        '{' => repetition(&mut chars)?,
                        '?' => false,
                        _ => true,
                    };
                    if many {
                        out.repeated.extend(just_closed.into_iter().flatten());
                    }
                    Last::Quantifier
                }
                (Last::Quantifier, '?') => Last::Lazy,
                (Last::Quantifier, '+') => {
                    return Err(holds(
                        "a possessive quantifier (a quantifier followed by +)",
                        "which anvil reads as a repetition of a repetition",
                    ));
                }
                (Last::Quantifier | Last::Lazy, _) => {
                    return Err(holds("a quantifier on a quantifier", "which PCRE refuses"));
                }
                (Last::Edge, _) => {
                    return Err(holds(
                        format!("a quantifier with nothing to repeat ({c})"),
                        "which PCRE refuses",
                    ));
                }
            },
            '\\' => {
                escape(chars.next(), false)?;
                Last::Atom
            }
            '[' => {
                class(&mut chars)?;
                Last::Atom
            }
            '(' => {
                if chars.next_if_eq(&'?').is_some() {
                    if group(&mut chars)? {
                        open.push(Vec::new());
                    }
                } else if chars.peek() == Some(&'*') {
                    return Err(holds("the verb or option (*", MISSING));
                } else {
                    out.groups += 1;
                    open.push(vec![out.groups]);
                }
                Last::Edge
            }
            ')' => {
                // An unbalanced `)` is left to the validator, which refuses it.
                if let Some(inner) = open.pop() {
                    if let Some(outer) = open.last_mut() {
                        outer.extend(&inner);
                    }
                    closed = Some(inner);
                }
                Last::Atom
            }
            '^' | '$' | '|' => Last::Edge,
            _ => Last::Atom,
        };
    }
    Ok(out)
}

/// The rest of `{n}`, `{n,}` or `{n,m}` (anything else is literal in PCRE): whether it
/// allows more than one.
fn repetition(chars: &mut Peekable<Chars>) -> Result<bool, String> {
    let malformed = || {
        holds(
            "a { that does not start a repetition {n}, {n,} or {n,m}",
            "which PCRE reads as a literal and anvil may not",
        )
    };
    let count = |chars: &mut Peekable<Chars>| {
        let mut digits = String::new();
        while let Some(d) = chars.next_if(char::is_ascii_digit) {
            digits.push(d);
        }
        (!digits.is_empty()).then(|| digits.parse::<u32>().unwrap_or(u32::MAX))
    };
    let least = count(chars).ok_or_else(malformed)?;
    // `None` when there is no upper bound.
    let most = if chars.next_if_eq(&',').is_some() {
        count(chars)
    } else {
        Some(least)
    };
    if chars.next() != Some('}') {
        return Err(malformed());
    }
    if least.max(most.unwrap_or(0)) > MAX_REPEAT {
        return Err(holds(
            format!("a repetition count above {MAX_REPEAT}"),
            "which PCRE refuses",
        ));
    }
    Ok(most.is_none_or(|m| m > 1))
}

/// The escape after a backslash, inside a class or not.
fn escape(c: Option<char>, in_class: bool) -> Result<(), String> {
    let Some(c) = c else {
        return Err("the regex ends in a backslash".to_string());
    };
    let (what, why) = match c {
        '.' | 'd' | 'w' | 's' => return Ok(()),
        '<' | '>' => (
            format!("the escape \\{c}"),
            "a word boundary in anvil and a literal in PCRE",
        ),
        // Both read a backslash before other ASCII punctuation as the character itself.
        c if c.is_ascii_punctuation() => return Ok(()),
        '1'..='9' => (format!("the backreference \\{c}"), MISSING),
        'g' | 'k' => (format!("a backreference \\{c}"), MISSING),
        '0' | 'o' => (format!("the octal escape \\{c}"), NOT_TRANSLATED),
        'x' => (format!("the hex escape \\{c}"), NOT_TRANSLATED),
        'p' | 'P' => (format!("the Unicode property \\{c}"), NOT_TRANSLATED),
        'K' => ("the escape \\K (match start reset)".to_string(), MISSING),
        'R' => ("the escape \\R (any line break)".to_string(), MISSING),
        'h' | 'H' => (format!("the escape \\{c} (horizontal space)"), MISSING),
        'V' => ("the escape \\V (not vertical space)".to_string(), MISSING),
        'v' => (
            "the escape \\v".to_string(),
            "vertical space in PCRE and a vertical tab in anvil",
        ),
        'z' | 'Z' | 'A' | 'G' => (
            format!("the anchor \\{c}"),
            "and only ^ and $ are translated",
        ),
        'Q' | 'E' => (format!("the quoting escape \\{c}"), MISSING),
        'b' if in_class => (
            "the escape \\b in a class".to_string(),
            "a backspace in PCRE, which anvil refuses",
        ),
        'B' if in_class => (
            "the escape \\B in a class".to_string(),
            "which PCRE refuses",
        ),
        'b' | 'B' => (
            format!("the word boundary \\{c}"),
            "Unicode in anvil and ASCII in PCRE",
        ),
        _ => (
            format!("the escape \\{c}"),
            "which anvil may read otherwise than PCRE, or not at all",
        ),
    };
    Err(holds(what, why))
}

/// The rest of a class after its `[`.
fn class(chars: &mut Peekable<Chars>) -> Result<(), String> {
    chars.next_if_eq(&'^');
    // PCRE reads a leading `]` as a literal that may start a range (`[]-a]` is `]` to
    // `a`), Rust reads `]-a` as three characters. `\]` reads alike.
    if chars.peek() == Some(&']') {
        return Err(holds(
            "a ] first in a class",
            "which PCRE may read as the start of a range and anvil does not; write \\] for \
             a literal ]",
        ));
    }
    loop {
        match chars.next() {
            None => return Err(holds("a class without its closing ]", "which PCRE refuses")),
            Some('[') => {
                return Err(holds(
                    "a [ inside a class, as in a POSIX class [:alpha:]",
                    "which anvil reads as a nested class",
                ));
            }
            Some(']') => return Ok(()),
            Some('\\') => escape(chars.next(), true)?,
            Some(c @ ('&' | '-' | '~')) if chars.peek() == Some(&c) => {
                return Err(holds(
                    format!("the class operator {c}{c}"),
                    "which anvil reads as a set operation and PCRE as two characters",
                ));
            }
            Some(_) => {}
        }
    }
}

/// The rest of a group after its `(?`: only `(?:`, `(?i)` and `(?i:` pass. Whether it
/// opens a group (`(?i)` does not).
fn group(chars: &mut Peekable<Chars>) -> Result<bool, String> {
    let Some(c) = chars.next() else {
        return Err(holds("a group (? left open", "which PCRE refuses"));
    };
    let named = |what: &str| holds(format!("the named group {what}"), NOT_TRANSLATED);
    let recursion =
        |what: String| holds(format!("the recursion or subroutine call {what}"), MISSING);
    match c {
        ':' => Ok(true),
        '=' | '!' => Err(holds(format!("the lookahead (?{c}"), MISSING)),
        '<' => match chars.peek().copied() {
            Some(n @ ('=' | '!')) => Err(holds(format!("the lookbehind (?<{n}"), MISSING)),
            _ => Err(named("(?<")),
        },
        '>' => Err(holds("the atomic group (?>", MISSING)),
        '|' => Err(holds("the branch reset group (?|", MISSING)),
        '#' => Err(holds("the comment (?#", MISSING)),
        '(' => Err(holds("the conditional group (?(", MISSING)),
        'C' => Err(holds("the callout (?C", MISSING)),
        '\'' => Err(named("(?'")),
        'P' => match chars.peek().copied() {
            Some('<') => Err(named("(?P<")),
            Some('=') => Err(holds("the backreference (?P=", MISSING)),
            _ => Err(recursion("(?P>".to_string())),
        },
        'R' | '0'..='9' | '+' | '&' => Err(recursion(format!("(?{c}"))),
        '-' if chars.peek().is_some_and(char::is_ascii_digit) => Err(recursion("(?-".to_string())),
        c if c.is_ascii_alphabetic() || c == '-' || c == '^' => {
            let mut flags = String::from(c);
            while let Some(f) = chars.next_if(|f| f.is_ascii_alphabetic() || *f == '-') {
                flags.push(f);
            }
            match chars.next() {
                Some(end @ (':' | ')')) if flags == "i" => Ok(end == ':'),
                Some(end @ (':' | ')')) => Err(holds(
                    format!("the inline flags (?{flags}{end}"),
                    "and only (?i) is translated",
                )),
                _ => Err(holds(format!("the group (?{flags}"), NOT_TRANSLATED)),
            }
        }
        _ => Err(holds(format!("the group (?{c}"), NOT_TRANSLATED)),
    }
}

/// anvil-policy's refusal of a regex, in the converter's words. The pattern is never
/// part of it: one compared with a credential header can hold the credential, and the
/// reason is printed and written to unsupported.txt.
fn refused(result: Result<(), String>) -> Result<(), String> {
    result.map_err(|e| {
        if e.contains("compiles larger") {
            "the regex compiles larger than anvil allows".to_string()
        } else if let Some(kind) = e.strip_prefix("bad regex: ") {
            format!("anvil's regex engine refuses the regex: {kind}")
        } else {
            // The length limit, or the replacement's group references: anvil-policy
            // quotes neither pattern nor replacement.
            e
        }
    })
}

/// `pattern` with `(?i)` before it when `fold`.
fn folded(pattern: &str, fold: bool) -> String {
    if fold {
        format!("(?i){pattern}")
    } else {
        pattern.to_string()
    }
}

/// A regex on a header value (`hdr(host) -m reg`), as anvil's `header` matcher holds it.
pub(crate) fn header(pattern: &str, fold: bool) -> Result<String, String> {
    vet(pattern)?;
    let out = folded(pattern, fold);
    refused(anvil_policy::check_header_regex(&out))?;
    Ok(out)
}

/// A regex on a whole header value other than the Host (`req.fhdr(<name>) -m reg`),
/// read as bytes: HAProxy's PCRE runs without UTF mode, so `.`, `\w`, `\d`, `\s` and
/// case folding work on single bytes and ASCII, as anvil's do with `(?-u)`.
pub(crate) fn header_bytes(pattern: &str, fold: bool) -> Result<String, String> {
    vet(pattern)?;
    let flags = if fold { "(?i-u)" } else { "(?-u)" };
    let out = format!("{flags}{pattern}");
    refused(anvil_policy::check_header_regex(&out))?;
    Ok(out)
}

/// A regex on the path (`path_reg`, `path -m reg`), as anvil's `path` matcher holds it.
pub(crate) fn path(pattern: &str, fold: bool) -> Result<String, String> {
    vet(pattern)?;
    if pattern.contains('%') {
        return Err(holds(
            "a %",
            "and HAProxy reads the path with its % escapes where anvil reads it decoded",
        ));
    }
    let out = folded(pattern, fold);
    refused(anvil_policy::check_path_regex(&out))?;
    Ok(out)
}

/// The regex matching `value` without case, whole or as a prefix (`path -i`,
/// `path_beg -i`). `value` holds only printable ASCII.
pub(crate) fn path_folded(value: &str, prefix: bool) -> Result<String, String> {
    let mut out = String::from("(?i)^");
    for c in value.chars() {
        if "\\.+*?()|[]{}^$#&-~".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    if !prefix {
        out.push('$');
    }
    refused(anvil_policy::check_path_regex(&out))?;
    Ok(out)
}

/// `http-response replace-header <name> <pattern> <replacement>` as anvil's regex and
/// replacement.
///
/// HAProxy searches each value of the header for `pattern` and, where it is found,
/// replaces the whole value with `replacement`, its `\N` standing for group N. anvil
/// replaces every match: the regex is widened to span the value, the first match of
/// `pattern` inside it (`.*?` keeps it the leftmost), so the two give the same value,
/// as far as the groups the replacement uses hold the same text in both engines. A
/// group that can match more than once may not (PCRE keeps the empty last iteration of
/// `^([a-z]*,?)*$` on `a,b`, Rust the `b`), so the replacement may not use one.
pub(crate) fn replace_header(pattern: &str, replacement: &str) -> Result<(String, String), String> {
    let vetted = vet(pattern)?;
    // Alone first: an unbalanced pattern could close the group around it.
    refused(anvil_policy::check_replace_header(pattern, ""))?;
    let replace = replacement_of(replacement, &vetted)?;
    let regex = format!("^.*?(?:{pattern}).*$");
    refused(anvil_policy::check_replace_header(&regex, &replace))?;
    Ok((regex, replace))
}

/// HAProxy's replacement in the regex crate's syntax: `\N` becomes `${N}`, `$` becomes
/// `$$`. HAProxy reads the text as a log-format string first, then one digit after each
/// backslash.
fn replacement_of(text: &str, vetted: &Vetted) -> Result<String, String> {
    if text.contains('%') {
        return Err(
            "the replacement holds a log-format expression (%), which anvil cannot evaluate"
                .to_string(),
        );
    }
    if let Some(c) = text.chars().find(|c| !(' '..='~').contains(c)) {
        return Err(format!(
            "the replacement holds {c:?}, outside printable ASCII, which anvil does not put \
             in a header value"
        ));
    }
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                None => {
                    return Err(
                        "the replacement ends in a backslash, which HAProxy refuses when the \
                         rule runs"
                            .to_string(),
                    );
                }
                Some('0') => {
                    return Err(
                        "the replacement refers to the whole match (\\0), which is not \
                         translated"
                            .to_string(),
                    );
                }
                Some(d @ '1'..='9') => {
                    let n = usize::from(d as u8 - b'0');
                    if n > vetted.groups {
                        return Err(format!(
                            "the replacement refers to group {n} (\\{n}), which the regex \
                             does not have"
                        ));
                    }
                    if vetted.repeated.contains(&n) {
                        return Err(format!(
                            "the replacement refers to group {n} (\\{n}), which can repeat, \
                             and PCRE and anvil may keep a different last value for it"
                        ));
                    }
                    out.push_str(&format!("${{{n}}}"));
                }
                Some(e) => {
                    return Err(format!(
                        "the replacement holds the escape \\{e}, which is not translated"
                    ));
                }
            },
            '$' => out.push_str("$$"),
            c => out.push(c),
        }
    }
    Ok(out)
}
