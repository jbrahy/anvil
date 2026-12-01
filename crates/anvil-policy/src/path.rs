/// A request path that passed strict validation. `raw` is what the client
/// sent; `decoded` is percent-decoded exactly once, with runs of `/` collapsed.
/// `unparamed` is `decoded` with every segment's `;` parameters removed, kept
/// only when `decoded` holds a `;`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedPath {
    raw: String,
    decoded: String,
    unparamed: Option<String>,
}

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum PathError {
    #[error("path does not start with '/'")]
    NotAbsolute,
    #[error("malformed percent escape")]
    BadEscape,
    #[error("path contains an encoded slash")]
    EncodedSlash,
    #[error("path contains an encoded backslash")]
    EncodedBackslash,
    /// `%3B`: Tomcat, Spring and Jetty keep it in the segment name, while a `;` cut
    /// after decoding would drop it, so the two could route the path differently.
    #[error("path contains an encoded semicolon")]
    EncodedSemicolon,
    #[error("path contains a backslash")]
    Backslash,
    #[error("path contains an encoded NUL")]
    Nul,
    #[error("path contains a control character")]
    ControlChar,
    #[error("path contains a '.' or '..' segment")]
    DotSegment,
    #[error("decoded path is not valid UTF-8")]
    InvalidUtf8,
}

impl NormalizedPath {
    /// `raw` must not include a query string; the caller splits on the first `?`.
    pub fn parse(raw: &str) -> Result<NormalizedPath, PathError> {
        if !raw.starts_with('/') {
            return Err(PathError::NotAbsolute);
        }
        let bytes = raw.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' => return Err(PathError::Backslash),
                b if is_control(b) => return Err(PathError::ControlChar),
                b'%' => {
                    let hi = bytes.get(i + 1).copied().and_then(hex_val);
                    let lo = bytes.get(i + 2).copied().and_then(hex_val);
                    let (Some(hi), Some(lo)) = (hi, lo) else {
                        return Err(PathError::BadEscape);
                    };
                    let b = hi << 4 | lo;
                    match b {
                        b'/' => return Err(PathError::EncodedSlash),
                        b';' => return Err(PathError::EncodedSemicolon),
                        b'\\' => return Err(PathError::EncodedBackslash),
                        0 => return Err(PathError::Nul),
                        b if is_control(b) => return Err(PathError::ControlChar),
                        _ => out.push(b),
                    }
                    i += 3;
                }
                b => {
                    out.push(b);
                    i += 1;
                }
            }
        }
        let decoded = String::from_utf8(out).map_err(|_| PathError::InvalidUtf8)?;
        if decoded
            .split('/')
            .any(|seg| matches!(seg.split(';').next(), Some("." | "..")))
        {
            return Err(PathError::DotSegment);
        }
        // Matching sees runs of '/' as one, so `//admin` cannot slip past a
        // rule for `/admin`. The raw form, forwarded upstream, is unchanged.
        let collapsed = collapse_slashes(decoded.split('/'), decoded.len());
        let unparamed = collapsed.contains(';').then(|| {
            collapse_slashes(
                collapsed
                    .split('/')
                    .map(|seg| seg.split_once(';').map_or(seg, |(name, _)| name)),
                collapsed.len(),
            )
        });
        Ok(NormalizedPath {
            raw: raw.to_owned(),
            decoded: collapsed,
            unparamed,
        })
    }

    /// Exactly as received; forwarded upstream and used by the `{path}` template.
    pub fn raw(&self) -> &str {
        &self.raw
    }

    /// Percent-decoded once, runs of `/` collapsed to one; used by every path matcher.
    pub fn decoded(&self) -> &str {
        &self.decoded
    }

    /// `decoded` with the `;` parameters of every segment removed and runs of `/`
    /// collapsed again, as Tomcat, Spring and Jetty route it: `/a;x/b;y` is `/a/b`.
    /// `None` when `decoded` has no `;`. Those servers cut the raw segments before
    /// decoding; since a `%3B` is refused, cutting after decoding gives the same path.
    pub fn unparamed(&self) -> Option<&str> {
        self.unparamed.as_deref()
    }

    /// Every view of the path: `decoded`, then `unparamed` when there is one. The
    /// policy evaluates a rule that reads the path on each and refuses the request
    /// when the answers differ.
    pub fn views(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.decoded.as_str()).chain(self.unparamed.as_deref())
    }
}

/// Join segments with `/`, keeping one `/` where several meet.
/// `len` is the length of the text the segments came from, an upper bound on the result.
fn collapse_slashes<'a>(segments: impl Iterator<Item = &'a str>, len: usize) -> String {
    let mut out = String::with_capacity(len);
    for (i, seg) in segments.enumerate() {
        if i > 0 && !out.ends_with('/') {
            out.push('/');
        }
        out.push_str(seg);
    }
    out
}

fn is_control(b: u8) -> bool {
    b < 0x20 || b == 0x7f
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
