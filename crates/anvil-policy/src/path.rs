/// A request path that passed strict validation. `raw` is what the client
/// sent; `decoded` is percent-decoded exactly once, with runs of `/` collapsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedPath {
    raw: String,
    decoded: String,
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
        let mut collapsed = String::with_capacity(decoded.len());
        for c in decoded.chars() {
            if c == '/' && collapsed.ends_with('/') {
                continue;
            }
            collapsed.push(c);
        }
        Ok(NormalizedPath {
            raw: raw.to_owned(),
            decoded: collapsed,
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
