//! Splits configuration text into logical lines of words.

/// Why the text could not be parsed. No variant carries input text, because
/// configuration lines can hold credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ParseErrorKind {
    #[error("expected at most 16 MiB of configuration")]
    InputTooLarge,
    #[error("expected text without NUL bytes")]
    Nul,
    #[error("expected a closing quote")]
    UnterminatedQuote,
    #[error("expected another line after the trailing backslash")]
    UnterminatedContinuation,
    #[error("expected two hexadecimal digits after \\x")]
    BadHexEscape,
    #[error("expected escapes that form valid UTF-8")]
    InvalidUtf8,
    #[error("expected a section header before this directive")]
    DirectiveOutsideSection,
    #[error("expected a section name")]
    MissingSectionName,
    #[error("expected a defaults section name after 'from'")]
    MissingFromName,
    #[error("expected a matching .endif")]
    UnterminatedConditional,
    #[error("expected an open .if block without an earlier .else")]
    StrayConditional,
    #[error("expected a condition after .if or .elif, and nothing after .else or .endif")]
    MalformedConditional,
    #[error("expected fewer nested .if blocks")]
    ConditionalTooDeep,
    #[error("expected a known preprocessor directive")]
    UnknownPreprocessor,
    #[error("expected a file name after .include")]
    MissingIncludePath,
}

/// A parse failure at a line, counted from 1. Line 0 means the input as a whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("line {line}: {kind}")]
pub struct ParseError {
    pub line: usize,
    pub kind: ParseErrorKind,
}

/// The words of one line, after joining continuations.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct LogicalLine {
    /// First physical line, counted from 1.
    pub line: usize,
    /// Empty only for a continued line that holds no words.
    pub words: Vec<String>,
    pub env_expansion: bool,
    /// More than one physical line was joined.
    pub continued: bool,
}

/// The words can be credentials: only their number is shown.
impl std::fmt::Debug for LogicalLine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogicalLine")
            .field("line", &self.line)
            .field("words", &self.words.len())
            .finish_non_exhaustive()
    }
}

/// Split `text` into logical lines, following HAProxy's quoting and escaping rules.
/// Blank and comment-only lines are dropped unless a continuation joined them.
///
/// A backslash ending a line, outside single quotes and comments, joins it to the next
/// one: the backslash and the line break are removed and nothing is put in their place.
pub(crate) fn tokenize(text: &str) -> Result<Vec<LogicalLine>, ParseError> {
    let mut lines = Vec::new();
    let mut pending = Pending::default();
    // The number of the last line, while it still awaits its continuation.
    let mut dangling = None;
    for (index, physical) in text.split_inclusive('\n').enumerate() {
        let number = index + 1;
        let physical = physical.strip_suffix('\n').unwrap_or(physical);
        let physical = physical.strip_suffix('\r').unwrap_or(physical);
        if physical.contains('\0') {
            return Err(error(number, ParseErrorKind::Nul));
        }
        if dangling.is_none() {
            pending.line = number;
        }
        if pending.scan(physical.as_bytes(), number)? {
            dangling = Some(number);
            continue;
        }
        dangling = None;
        if let Some((_, opened)) = pending.quote {
            return Err(error(opened, ParseErrorKind::UnterminatedQuote));
        }
        pending.end_word()?;
        let words = std::mem::take(&mut pending.words);
        let env_expansion = std::mem::take(&mut pending.env_expansion);
        let continued = number > pending.line;
        if continued || !words.is_empty() {
            lines.push(LogicalLine {
                line: pending.line,
                words,
                env_expansion,
                continued,
            });
        }
    }
    match dangling {
        Some(number) => Err(error(number, ParseErrorKind::UnterminatedContinuation)),
        None => Ok(lines),
    }
}

fn error(line: usize, kind: ParseErrorKind) -> ParseError {
    ParseError { line, kind }
}

/// The logical line being assembled.
#[derive(Default)]
struct Pending {
    line: usize,
    words: Vec<String>,
    /// Bytes, because `\xNN` escapes may spell a character one byte at a time.
    word: Option<Vec<u8>>,
    /// The open quote character and the line it was opened on.
    quote: Option<(u8, usize)>,
    env_expansion: bool,
}

impl Pending {
    /// Consume one physical line. True means it continues on the next one.
    fn scan(&mut self, bytes: &[u8], number: usize) -> Result<bool, ParseError> {
        let mut at = 0;
        while let Some(&byte) = bytes.get(at) {
            at += 1;
            if matches!(self.quote, Some((b'\'', _))) {
                if byte == b'\'' {
                    self.quote = None;
                } else {
                    self.push(byte);
                }
                continue;
            }
            // Only a double quote can be open from here on.
            let quoted = self.quote.is_some();
            match byte {
                b'\\' => {
                    let Some(&next) = bytes.get(at) else {
                        return Ok(true);
                    };
                    at += 1;
                    match next {
                        b' ' | b'\t' | b'#' | b'\\' | b'"' | b'\'' | b'$' => self.push(next),
                        b't' => self.push(b'\t'),
                        b'n' => self.push(b'\n'),
                        b'r' => self.push(b'\r'),
                        b'x' => {
                            let value = bytes
                                .get(at..at + 2)
                                .and_then(hex_byte)
                                .ok_or(error(number, ParseErrorKind::BadHexEscape))?;
                            if value == 0 {
                                return Err(error(number, ParseErrorKind::Nul));
                            }
                            self.push(value);
                            at += 2;
                        }
                        // Not an escape: both characters stay (regular expressions).
                        _ => {
                            self.push(b'\\');
                            at -= 1;
                        }
                    }
                }
                b'"' => {
                    self.quote = if quoted { None } else { Some((byte, number)) };
                    self.word.get_or_insert_default();
                }
                b'\'' if !quoted => {
                    self.quote = Some((byte, number));
                    self.word.get_or_insert_default();
                }
                b'#' if !quoted => break,
                // ASCII space, tab, line feed, vertical tab, form feed, carriage return.
                b' ' | b'\t'..=b'\r' if !quoted => self.end_word()?,
                b'$' if quoted => {
                    self.env_expansion = true;
                    self.push(byte);
                }
                _ => self.push(byte),
            }
        }
        Ok(false)
    }

    fn push(&mut self, byte: u8) {
        self.word.get_or_insert_default().push(byte);
    }

    fn end_word(&mut self) -> Result<(), ParseError> {
        if let Some(bytes) = self.word.take() {
            let word = String::from_utf8(bytes)
                .map_err(|_| error(self.line, ParseErrorKind::InvalidUtf8))?;
            self.words.push(word);
        }
        Ok(())
    }
}

fn hex_byte(digits: &[u8]) -> Option<u8> {
    let digit = |b: u8| char::from(b).to_digit(16);
    match *digits {
        [high, low] => u8::try_from(digit(high)? * 16 + digit(low)?).ok(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(text: &str) -> Vec<Vec<String>> {
        tokenize(text)
            .unwrap()
            .into_iter()
            .map(|l| l.words)
            .collect()
    }

    fn error(text: &str) -> (usize, ParseErrorKind) {
        let e = tokenize(text).unwrap_err();
        (e.line, e.kind)
    }

    #[test]
    fn tokenize_quoted_argument_with_spaces() {
        assert_eq!(
            words("  a \"b  c\"\t'd e' f\"g h\"i \"\" ''\n"),
            [["a", "b  c", "d e", "fg hi", "", ""]]
        );
        assert_eq!(
            words("a \"it's\" 'say \"x\"'"),
            [["a", "it's", "say \"x\""]]
        );
    }

    #[test]
    fn tokenize_line_continuation() {
        let lines = tokenize("one\ntwo a \\\n    b\\\nc \"d \\\ne\" \\\r\n f\nthree\n").unwrap();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[1].line, 2);
        assert_eq!(lines[1].words, ["two", "a", "bc", "d e", "f"]);
        assert_eq!(lines[2].line, 7);
    }

    #[test]
    fn tokenize_escaped_backslash_at_end_is_not_a_continuation() {
        assert_eq!(words("a b\\\\\nc"), [vec!["a", "b\\"], vec!["c"]]);
    }

    #[test]
    fn tokenize_backslash_in_comment_does_not_continue() {
        assert_eq!(words("a # note \\\nb"), [["a"], ["b"]]);
    }

    #[test]
    fn tokenize_comment_ends_a_continued_line() {
        assert_eq!(words("a \\\n # note \\\nb"), [["a"], ["b"]]);
    }

    #[test]
    fn tokenize_comment_after_hash_outside_quotes() {
        assert_eq!(
            words("# only\na b # c d\ne#f g\n   \n"),
            [vec!["a", "b"], vec!["e"]]
        );
    }

    #[test]
    fn tokenize_hash_inside_quotes_is_literal() {
        assert_eq!(
            words("a \"b # c\" '# d' e\\#f # real"),
            [["a", "b # c", "# d", "e#f"]]
        );
    }

    #[test]
    fn tokenize_escapes_outside_single_quotes() {
        assert_eq!(
            words(r#"a b\ c \\ \" \' \x41 \$ "\"q\" \$ \x23" \t\r\n"#),
            [["a", "b c", "\\", "\"", "'", "A", "$", "\"q\" $ #", "\t\r\n"]]
        );
        assert_eq!(words("a b\\\tc"), [["a", "b\tc"]]);
        assert_eq!(words(r"a \xc3\xa9 é"), [["a", "é", "é"]]);
    }

    #[test]
    fn tokenize_unknown_escapes_keep_the_backslash() {
        assert_eq!(
            words(r#"a ^x\.y$ "\d+" \é"#),
            [["a", r"^x\.y$", r"\d+", r"\é"]]
        );
    }

    #[test]
    fn tokenize_single_quotes_are_literal() {
        assert_eq!(
            words(r#"a '\ \# \\ "$X" \x41'"#),
            [["a", r#"\ \# \\ "$X" \x41"#]]
        );
    }

    #[test]
    fn tokenize_flags_only_double_quoted_dollar() {
        let flag = |text: &str| tokenize(text).unwrap()[0].env_expansion;
        assert!(flag(r#"a "$HOME""#));
        assert!(flag(r#"a "x${V-d}y""#));
        assert!(flag(r#"a "${V[*]}""#));
        assert!(flag("a \\\n \"$V\""));
        assert!(!flag("a $HOME"));
        assert!(!flag("a '$HOME'"));
        assert!(!flag(r#"a "\$HOME" "\x24HOME""#));
        assert!(!flag(r#"a b # "$HOME""#));
        // Kept verbatim.
        assert_eq!(words(r#"a "${V-d}""#), [["a", "${V-d}"]]);
        let lines = tokenize("a \"$V\"\nb").unwrap();
        assert!(!lines[1].env_expansion);
    }

    #[test]
    fn tokenize_splits_only_on_ascii_whitespace() {
        assert_eq!(words("a\u{a0}b\u{b}c\u{c}d"), [["a\u{a0}b", "c", "d"]]);
    }

    #[test]
    fn tokenize_rejects_unterminated_input() {
        use ParseErrorKind::*;
        assert_eq!(error("a\nb \"c\nd"), (2, UnterminatedQuote));
        assert_eq!(error("a 'c"), (1, UnterminatedQuote));
        // The quote's own line, not the logical line's first line.
        assert_eq!(error("a \\\n 'c"), (2, UnterminatedQuote));
        // Single quotes are literal, so this backslash does not continue the line.
        assert_eq!(error("a 'c\\\nd'"), (1, UnterminatedQuote));
        assert_eq!(error("a\\"), (1, UnterminatedContinuation));
        assert_eq!(error("x\na \\\n"), (2, UnterminatedContinuation));
        assert_eq!(error("a \\\n b \\\n"), (2, UnterminatedContinuation));
        assert_eq!(error("a \"b\\\n"), (1, UnterminatedContinuation));
    }

    // Regression: dropping the NUL check lets a NUL, raw or escaped, into a word
    // that C code (HAProxy itself) would have truncated.
    #[test]
    fn tokenize_rejects_nul() {
        use ParseErrorKind::*;
        assert_eq!(error("a\nb\0c"), (2, Nul));
        assert_eq!(error("# \0"), (1, Nul));
        assert_eq!(error("a \\x00"), (1, Nul));
    }

    #[test]
    fn tokenize_rejects_bad_escapes() {
        use ParseErrorKind::*;
        assert_eq!(error("a \\x4"), (1, BadHexEscape));
        assert_eq!(error("a \\xzz"), (1, BadHexEscape));
        assert_eq!(error("a \\x+1"), (1, BadHexEscape));
        assert_eq!(error("a\nb \\xff"), (2, InvalidUtf8));
    }

    /// Regression: a derived `Debug` prints the words of a line, credentials included.
    #[test]
    fn debug_shows_a_line_without_its_words() {
        let lines = tokenize("password pl4nteds3cret\n").unwrap();
        for text in [format!("{lines:?}"), format!("{lines:#?}")] {
            assert!(!text.contains("pl4nteds3cret"), "{text}");
            assert!(!text.contains("password"), "{text}");
            assert!(text.contains("words: 2"), "{text}");
        }
    }
}
