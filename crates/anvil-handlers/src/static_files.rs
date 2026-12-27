//! `static_files`: answers a request with a file under a configured directory.
//!
//! The request path (already percent-decoded once, with every `.`/`..` segment, encoded
//! or literal slash and backslash, and control character refused before this handler is
//! reached, see `anvil_policy::path::NormalizedPath`) is opened beneath `root` one segment
//! at a time, each relative to the directory opened before it, starting from a handle on
//! the root taken when the handler is built. No symbolic link below the root is ever
//! followed (every segment is opened with `O_NOFOLLOW`), so what is checked is what is
//! read: there is no window between a check and an open for a swapped-in link to use.
//! The root itself was resolved when the config was loaded, so a root that is a link (a
//! release `current` link) is followed once, then, and not again until a reload.
//!
//! A path without a trailing `/` that names a directory redirects to add one (matching
//! every web server's own default), percent-encoded, with the query string kept; a path
//! with a trailing `/` that names a directory serves the first of that directory's
//! [`index`](StaticFilesConfig) names (default `index.html`) that is a regular file, and one
//! that names a regular file is a 404 that never falls back. With `try_files` set the lookup is
//! [`try_files`] instead: no redirect, no `index`, each template tried in order. A path that
//! names nothing falls back to the configured `fallback` name (opened the same way, without a second fallback or
//! redirect) when one is set. Only a regular file is served, and only up to
//! [`MAX_FILE_LEN`] bytes, counted as they are read.
//!
//! A path is refused, a 404 that never falls back, when any segment is [hidden or a
//! backup](is_hidden) (a dotfile or dot directory such as `.env` or `.git/config`, except
//! a segment that is exactly `.well-known`; an editor or backup copy, ending in `~` or in one of
//! [`BACKUP_SUFFIXES`], or such a copy compressed, `site.bak.gz`), or holds a [default-ignorable](is_default_ignorable) code
//! point; and when opening it meets a link, a FIFO, a socket, a device, or a file where a
//! directory was expected. The checks run on the decoded path, so `/%2eenv` is `/.env`
//! here.
//!
//! Validators: a weak `ETag` and a `Last-Modified`, both taken from the open handle. A file
//! whose mtime `Last-Modified` cannot name (before 1970 or after year 9999) is served
//! without one, `ETag` only. A pre-1970 mtime enters the `ETag` as the two's complement
//! of its negative nanosecond count in hex, not as a signed hex number. A request with
//! only `If-Modified-Since` compares whole seconds, so a file changed within the same
//! second as the date it was last served is answered 304; that is inherent to the header,
//! and `If-None-Match` (which also carries the length) is the exact check.
//!
//! A file that changes while it is read: the validators and the length are the open
//! handle's, and the bytes come from a read that ends later, so the handle is `fstat`ed
//! again after the read ([`read_stable`]). When the two do not agree nothing from that
//! read is sent: the file is opened and read once more, and a second disagreement is a
//! 500 without validators. A sidecar that changed is passed over for the file itself, and
//! an error page that changed twice is left out. Files are to be replaced by rename.
//!
//! Preconditions: `If-Match` and, without it, `If-Unmodified-Since` are judged first
//! (RFC 9110 section 13.2.2), and one that fails is a 412 with the validators and no body.
//! Every `ETag` here is weak and `If-Match` compares strongly, so only `If-Match: *` holds.
//!
//! Pre-compressed sidecars: with `precompressed` set, a file that resolved (directly, as
//! an `index`, through `try_files` or as the `fallback`) may be answered with a sibling
//! named after it plus `.br`, `.zst` or `.gz`, when the request's `Accept-Encoding`
//! allows that coding (see [`sidecar`] for when a sibling is used). The sibling is chosen
//! by its name alone, its bytes are never inspected, and it is sent with
//! `Content-Encoding` and the media type of the original's name. Its validators, length
//! and any range are its own: they describe the handle that was read. Every answer about
//! such a file carries `Vary: Accept-Encoding`, whichever representation was sent.
//!
//! `deny` adds name endings to the refusals above and can take none of them away: a name
//! with a segment ending in an entry ([`is_denied`], same folding as the backup suffixes,
//! and the same look past `.gz`, `.br` and `.zst`) is never opened, on every way to a
//! file. A typed path that is denied is a 404 that never falls back. A denied `index`
//! name or `try_files` candidate is skipped, and the next entry (then the `fallback`)
//! answers, as for a hidden candidate. A denied sidecar is skipped and the next coding or
//! the file itself answers. A denied `fallback` or error page is refused when the config
//! is built.
//!
//! Error pages: a 404, 405 or 500 from this handler is sent with the file `error_pages`
//! names for that status as its body ([`error_page`]), opened beneath the root when the
//! error is answered. A page that cannot be sent then leaves the status with an empty
//! body, and a warning in the log when that starts. No other status has a page, and a page is never revalidated, ranged or swapped
//! for a sidecar. HEAD opens the page and checks its length, twice, but does not read it.
//!
//! HEAD: `Range` is ignored (it is defined for GET alone), the answer holds no body, and states the length of the body a GET of the same
//! request gets as a [`HeadLength`] (the file's, the sidecar's or the error page's, from
//! the handle that was opened), which anvil sends as `Content-Length`. A 304 states none.

use crate::http_cache::{self, Conditional, RangeOutcome};
use crate::{Handler, HandlerFuture, HandlerRequest, HeadLength, Response};
use anvil_config::schema::{Precompressed, StaticFiles};
use bytes::Bytes;
use http::header::{
    ACCEPT_RANGES, ALLOW, CONTENT_ENCODING, CONTENT_RANGE, CONTENT_TYPE, ETAG, LAST_MODIFIED,
    LOCATION, VARY,
};
use http::{HeaderValue, Method, StatusCode};
use rustix::fs::{Mode, OFlags};
use std::collections::BTreeMap;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// The largest file served; matches the handler response cap (`MAX_RESPONSE_BODY`), so a
/// larger file is refused here with a clear reason instead of read in full and then
/// rejected by the runner.
const MAX_FILE_LEN: u64 = crate::MAX_RESPONSE_BODY as u64;

/// A validated `[handlers.static_files.<name>]`.
#[derive(Debug, Clone)]
pub struct StaticFilesConfig {
    /// The `<name>` of `[handlers.static_files.<name>]`, for log lines.
    name: String,
    /// The root directory, opened once at build time; every request is opened beneath it.
    root_fd: Arc<OwnedFd>,
    fallback: Option<String>,
    /// Names tried, in order, for a directory named with a trailing `/`.
    index: Arc<[String]>,
    /// Templates tried in order for a request path; empty keeps the directory redirect
    /// and `index`.
    try_files: Arc<[String]>,
    /// Sidecar codings looked for, in order of preference; empty for none.
    precompressed: Arc<[Precompressed]>,
    /// Status to the page's path beneath the root. Each was opened and checked at build
    /// and is opened again for every answer that sends it (see [`error_page`]).
    error_pages: BTreeMap<u16, String>,
    /// Extra name endings never served, folded to lowercase (see [`is_denied`]).
    deny: Arc<[String]>,
}

/// A plain file name for `index`: not empty, no `/` or NUL, not hidden or a backup, no
/// invisible character.
fn plain_name_ok(n: &str) -> bool {
    !n.is_empty()
        && !n.contains(['/', '\0'])
        && !has_hidden_segment(n)
        && !n.chars().any(is_default_ignorable)
}

/// `{path}` alone, or `{path}` plus a literal suffix of at most 32 characters from
/// `[A-Za-z0-9._/-]`, with no `..` and no `//`. A suffix that ends in `/` or
/// [adds no name](adds_no_name) is refused apart, with its own message.
fn try_files_ok(t: &str) -> bool {
    let Some(suffix) = t.strip_prefix("{path}") else {
        return false;
    };
    suffix.len() <= 32
        && suffix
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | '-'))
        && !suffix.contains("..")
        && !suffix.contains("//")
}

/// Whether the `try_files` template `t` adds no name of its own to the request path:
/// its suffix is empty or holds only `/` and `.` (`{path}`, `{path}/`, `{path}.`). Such a
/// template opens the file the path itself names, or that name with a dot or an empty
/// segment after it, which [`open_beneath`] drops and some filesystems ignore. All but
/// the bare `{path}` are refused when the config is built; [`try_files`] judges by this
/// function, not by a spelling, so its guard does not rest on that refusal.
fn adds_no_name(t: &str) -> bool {
    t.strip_prefix("{path}")
        .unwrap_or(t)
        .trim_matches(['/', '.'])
        .is_empty()
}

/// Whether the `try_files` template `t` (already [`try_files_ok`]) expands to a name
/// that is [never served](never_served) for every request path, because of its suffix
/// alone: a hidden segment, a backup ending or a `deny` entry. Judged on the suffix
/// behind a character that no backup ending and no `deny` entry can hold (`@`), standing
/// for the end of any path: a refusal found there lies in the suffix, so it holds for
/// every path. A suffix that is refused only together with some paths (`{path}ak`,
/// which makes `site.bak` of `/site.b`) is not: that is judged per request.
fn try_files_never_serves(t: &str, deny: &[String]) -> bool {
    let suffix = t.strip_prefix("{path}").unwrap_or(t);
    never_served(&format!("@{suffix}"), deny)
}

impl StaticFilesConfig {
    pub fn from_schema(name: &str, s: &StaticFiles) -> Result<StaticFilesConfig, String> {
        // Opened once, following a root that is a link (resolved at load), then checked
        // to be the very directory the resolved path names: the one the config check
        // (no secret, broad or hidden directory) judged.
        let root_fd = rustix::fs::open(
            &s.root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            if e == rustix::io::Errno::NOTDIR {
                format!(
                    "[handlers.static_files.{name}] root {:?} is not a directory",
                    s.root
                )
            } else {
                format!("[handlers.static_files.{name}] root {:?}: {e}", s.root)
            }
        })?;
        let root = std::fs::canonicalize(&s.root)
            .map_err(|e| format!("[handlers.static_files.{name}] root {:?}: {e}", s.root))?;
        let same = same_directory(&root_fd, &root)
            .map_err(|e| format!("[handlers.static_files.{name}] root {:?}: {e}", s.root))?;
        if !same {
            return Err(format!(
                "[handlers.static_files.{name}] root {:?} changed while it was opened; \
                 try again",
                s.root
            ));
        }
        if let Some(fb) = &s.fallback
            && (fb.is_empty() || fb.starts_with('/') || fb.contains('\0'))
        {
            return Err(format!(
                "[handlers.static_files.{name}] fallback {fb:?} must be a plain file name"
            ));
        }
        if let Some(fb) = &s.fallback
            && (has_hidden_segment(fb) || fb.chars().any(is_default_ignorable))
        {
            return Err(format!(
                "[handlers.static_files.{name}] fallback {fb:?} is a hidden or backup file \
                 name, or holds an invisible character, so it is never served"
            ));
        }
        let key = |k: &str, why: String| format!("[handlers.static_files.{name}] {k} {why}");
        if s.deny.len() > 16 {
            return Err(key("deny", "must hold at most 16 entries".to_owned()));
        }
        if let Some(bad) = s.deny.iter().find(|d| {
            d.is_empty()
                || d.len() > 32
                || !d
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '~' | '-'))
        }) {
            return Err(key(
                "deny",
                format!("entry {bad:?} must be 1 to 32 characters from A-Z a-z 0-9 . _ ~ -"),
            ));
        }
        // A segment is judged [without its trailing dots and spaces](without_trailing), so
        // an entry is kept the same way: `.sql.` stays the refusal of `/dump.sql.`. An
        // entry of dots alone would be left empty, which every name ends in.
        if let Some(bad) = s.deny.iter().find(|d| without_trailing(d).is_empty()) {
            return Err(key(
                "deny",
                format!("entry {bad:?} holds only dots, so it names no ending"),
            ));
        }
        // ASCII only (checked above), so lowercase is the whole folding of an entry.
        let deny: Arc<[String]> = s
            .deny
            .iter()
            .map(|d| without_trailing(d).to_ascii_lowercase())
            .collect();
        // An `index` name that `deny` covers is not refused here (the default
        // `index.html` would make `deny = [".html"]` an error); it is skipped per request.
        if let Some(fb) = &s.fallback
            && is_denied(fb, &deny)
        {
            return Err(key(
                "fallback",
                format!("{fb:?} ends in a deny entry, so it is never served"),
            ));
        }
        if s.index.is_empty() || s.index.len() > 8 {
            return Err(key("index", "must hold 1 to 8 file names".to_owned()));
        }
        if let Some(bad) = s.index.iter().find(|n| !plain_name_ok(n)) {
            return Err(key(
                "index",
                format!("entry {bad:?} must be a plain, non-hidden file name"),
            ));
        }
        if s.try_files.len() > 8 {
            return Err(key("try_files", "must hold at most 8 entries".to_owned()));
        }
        if let Some(bad) = s.try_files.iter().find(|t| !try_files_ok(t)) {
            return Err(key(
                "try_files",
                format!(
                    "entry {bad:?} must be {{path}} or {{path}} plus a literal suffix of at \
                     most 32 characters from A-Z a-z 0-9 . _ / - without \"..\" or \"//\""
                ),
            ));
        }
        for (i, p) in s.precompressed.iter().enumerate() {
            if s.precompressed[..i].contains(p) {
                return Err(key(
                    "precompressed",
                    format!(
                        "lists {:?} twice",
                        match p {
                            Precompressed::Br => "br",
                            Precompressed::Zst => "zst",
                            Precompressed::Gz => "gz",
                        }
                    ),
                ));
            }
        }
        if let Some(bad) = s.try_files.iter().find(|t| t.ends_with('/')) {
            return Err(key(
                "try_files",
                format!(
                    "entry {bad:?} ends in \"/\", so it names no file of its own; use \
                     {{path}}/index.html to answer a directory"
                ),
            ));
        }
        if let Some(bad) = s
            .try_files
            .iter()
            .find(|t| t.as_str() != "{path}" && adds_no_name(t))
        {
            return Err(key(
                "try_files",
                format!(
                    "entry {bad:?} adds no name to the path; use {{path}} for the file \
                     itself and {{path}}/index.html to answer a directory"
                ),
            ));
        }
        if let Some(bad) = s
            .try_files
            .iter()
            .find(|t| try_files_never_serves(t, &deny))
        {
            return Err(key(
                "try_files",
                format!(
                    "entry {bad:?} can never be served: whatever the path, it names a \
                     hidden or backup file or one that ends in a deny entry"
                ),
            ));
        }
        let mut error_pages = BTreeMap::new();
        for (status, rel) in &s.error_pages {
            let k = format!("error_pages {status}");
            if !matches!(status, 404 | 405 | 500) {
                return Err(key(
                    "error_pages",
                    format!("key {status} must be 404, 405 or 500"),
                ));
            }
            if rel.is_empty()
                || rel.starts_with('/')
                || rel.contains('\0')
                || rel.split('/').any(|seg| seg == ".." || seg == ".")
                || has_hidden_segment(rel)
                || rel.chars().any(is_default_ignorable)
            {
                return Err(key(
                    &k,
                    format!(
                        "{rel:?} must be a plain relative path without \"..\" and with no \
                         hidden or backup name"
                    ),
                ));
            }
            if is_denied(rel, &deny) {
                return Err(key(
                    &k,
                    format!("{rel:?} ends in a deny entry, so it is never served"),
                ));
            }
            // Checked here so a wrong name is found at `validate`; the bytes are read
            // again for each answer, never kept.
            match open_beneath(&root_fd, rel) {
                Opened::File(file, meta) => match serve(file, meta, rel) {
                    Ok(Resolved::File { .. }) => {
                        error_pages.insert(*status, rel.clone());
                    }
                    Err(Changed) => {
                        return Err(key(
                            &k,
                            format!("{rel:?} changed while it was read; try again"),
                        ));
                    }
                    Ok(_) => {
                        return Err(key(
                            &k,
                            format!("{rel:?} is unreadable or larger than {MAX_FILE_LEN} bytes"),
                        ));
                    }
                },
                _ => {
                    return Err(key(
                        &k,
                        format!("{rel:?} is missing or not a regular file beneath the root"),
                    ));
                }
            }
        }
        Ok(StaticFilesConfig {
            name: name.to_owned(),
            root_fd: Arc::new(root_fd),
            fallback: s.fallback.clone(),
            index: s.index.clone().into(),
            try_files: s.try_files.clone().into(),
            precompressed: s.precompressed.clone().into(),
            error_pages,
            deny,
        })
    }
}

/// Whether `held` is the directory `path` names now (same device and inode).
fn same_directory(held: &OwnedFd, path: &Path) -> rustix::io::Result<bool> {
    let held = rustix::fs::fstat(held)?;
    let named = rustix::fs::stat(path)?;
    Ok(held.st_dev == named.st_dev && held.st_ino == named.st_ino)
}

pub struct StaticFilesHandler {
    config: StaticFilesConfig,
    /// One flag for each status with an error page: set while that page last could not
    /// be sent, so its failure is logged when it starts and not for every answer after.
    page_failing: BTreeMap<u16, AtomicBool>,
    /// Set while the last file answered was one that kept changing under both reads (a
    /// 500), so that state is logged when it starts and not for every such answer.
    changing: AtomicBool,
    /// Test seam: run on the blocking pool before the path is opened, to hold the blocking
    /// work the way a hung filesystem would.
    #[cfg(test)]
    before_open: Option<Arc<dyn Fn() + Send + Sync>>,
    /// Test seam: run on the blocking pool after the file is opened and before it is read,
    /// to change the path under an open handle.
    #[cfg(test)]
    after_open: Option<Arc<dyn Fn() + Send + Sync>>,
    /// Test seam: the same for an error page, run after the page is opened and before it
    /// is read (GET) or looked at again (HEAD).
    #[cfg(test)]
    after_page_open: Option<Arc<dyn Fn() + Send + Sync>>,
}

#[cfg(test)]
thread_local! {
    /// How many error pages this thread has read (not merely opened).
    static ERROR_PAGE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// The running request's `after_open` seam, set on the blocking thread that serves it.
    static AFTER_OPEN: std::cell::RefCell<Option<Arc<dyn Fn() + Send + Sync>>> =
        const { std::cell::RefCell::new(None) };
}

impl StaticFilesHandler {
    pub fn new(config: StaticFilesConfig) -> Self {
        let page_failing = config
            .error_pages
            .keys()
            .map(|status| (*status, AtomicBool::new(false)))
            .collect();
        StaticFilesHandler {
            config,
            page_failing,
            changing: AtomicBool::new(false),
            #[cfg(test)]
            before_open: None,
            #[cfg(test)]
            after_open: None,
            #[cfg(test)]
            after_page_open: None,
        }
    }
}

impl Handler for StaticFilesHandler {
    fn handle<'a>(&'a self, request: &'a HandlerRequest) -> HandlerFuture<'a> {
        Box::pin(self.run(request))
    }
}

/// Where a directory reached without a trailing `/` redirects: `path` with one added,
/// percent-encoded (every byte but an unreserved one, a sub-delimiter, `:`, `@` and the
/// `/` separators, so `%` itself and a literal `;` too: `%3B` is refused, R6) and always a
/// same-origin path starting with exactly one `/` (leading slashes are collapsed and `\`
/// is encoded, so never `//host` or `/\host`), then `?` and `query` when it is not empty,
/// with any byte a header may not hold encoded. The result is always a valid header value.
fn directory_location(path: &str, query: Option<&str>) -> String {
    fn push_encoded(out: &mut String, b: u8) {
        out.push_str(&format!("%{b:02X}"));
    }
    let mut out = String::from("/");
    for &b in path.trim_start_matches('/').as_bytes() {
        if b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/".contains(&b) {
            out.push(char::from(b));
        } else {
            push_encoded(&mut out, b);
        }
    }
    if !out.ends_with('/') {
        out.push('/');
    }
    if let Some(q) = query.filter(|q| !q.is_empty()) {
        out.push('?');
        for &b in q.as_bytes() {
            if b.is_ascii_graphic() && b != b'#' {
                out.push(char::from(b));
            } else {
                push_encoded(&mut out, b);
            }
        }
    }
    out
}

/// What resolving a request path found.
enum Resolved {
    File {
        content_type: &'static str,
        body: Bytes,
        /// Weak, from the open handle's length and mtime.
        etag: String,
        last_modified: SystemTime,
        /// The coding of `body` when it is a sidecar's; `None` for the file itself.
        encoding: Option<Precompressed>,
    },
    /// A directory, reached without a trailing `/`: redirect to the request's path with
    /// one added (see [`directory_location`]).
    Redirect,
    NotFound,
    TooBig,
    /// The file changed while it was read, and again when it was opened and read a second
    /// time: a server error with no validators, never bytes its headers do not describe.
    Changing,
    /// The blocking resolver did not finish (it panicked): a server error.
    Failed,
}

impl StaticFilesHandler {
    async fn run(&self, request: &HandlerRequest) -> Response {
        if !matches!(*request.method(), Method::GET | Method::HEAD) {
            let mut r = self.error(request, StatusCode::METHOD_NOT_ALLOWED).await;
            r.headers_mut()
                .insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
            return r;
        }
        match self.resolve(request).await {
            Resolved::File {
                content_type,
                body,
                etag,
                last_modified,
                encoding,
            } => {
                self.changing.store(false, Ordering::Relaxed);
                // Order is RFC 9110 13.2.2: the preconditions, then the conditional, then
                // `Range`. The slice is cut from the bytes of the open handle, never from
                // a second look at the path, so `Content-Range` always describes the body
                // it came with.
                let conditional = http_cache::evaluate(request.headers(), &etag, last_modified);
                // `Range` is defined for GET alone and must be ignored on any other method
                // (RFC 9110 section 14.2): a HEAD describes the whole representation.
                let range =
                    if conditional != Conditional::Proceed || *request.method() != Method::GET {
                        RangeOutcome::Ignore
                    } else {
                        http_cache::parse_range(request.headers(), body.len() as u64, &etag)
                    };
                let len = body.len();
                let (status_code, content_range, body) = match (conditional, range) {
                    // A 412 is this file's answer, not an error of the handler: the
                    // validators and no body, never an error page.
                    (Conditional::PreconditionFailed, _) => {
                        (StatusCode::PRECONDITION_FAILED, None, Bytes::new())
                    }
                    (Conditional::NotModified, _) => (StatusCode::NOT_MODIFIED, None, Bytes::new()),
                    (
                        Conditional::Proceed,
                        RangeOutcome::Partial {
                            start,
                            end_inclusive,
                        },
                    ) => {
                        // `parse_range` keeps `start <= end_inclusive < len`; both fit usize
                        // because `body` is in memory.
                        let (s, e) = (start as usize, end_inclusive as usize);
                        (
                            StatusCode::PARTIAL_CONTENT,
                            Some(format!("bytes {start}-{end_inclusive}/{len}")),
                            body.slice(s..=e),
                        )
                    }
                    (Conditional::Proceed, RangeOutcome::Unsatisfiable) => (
                        StatusCode::RANGE_NOT_SATISFIABLE,
                        Some(format!("bytes */{len}")),
                        Bytes::new(),
                    ),
                    (Conditional::Proceed, RangeOutcome::Ignore) => (StatusCode::OK, None, body),
                };
                // A HEAD is sent no body, so the length of the one a GET gets is stated
                // apart. A 304 has no length to state.
                let head_length = (*request.method() == Method::HEAD
                    && status_code != StatusCode::NOT_MODIFIED)
                    .then(|| HeadLength(body.len() as u64));
                let body = if *request.method() == Method::HEAD {
                    Bytes::new()
                } else {
                    body
                };
                let mut r = http::Response::new(body);
                *r.status_mut() = status_code;
                if let Some(length) = head_length {
                    r.extensions_mut().insert(length);
                }
                let h = r.headers_mut();
                // A 304 and a 416 describe no body, so they name no media type and no ranges.
                if matches!(status_code, StatusCode::OK | StatusCode::PARTIAL_CONTENT) {
                    h.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
                }
                if matches!(status_code, StatusCode::OK | StatusCode::PARTIAL_CONTENT) {
                    h.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
                }
                // The coding of the bytes sent (or, for HEAD, that GET would send).
                if let Some(encoding) = encoding
                    && matches!(status_code, StatusCode::OK | StatusCode::PARTIAL_CONTENT)
                {
                    h.insert(
                        CONTENT_ENCODING,
                        HeaderValue::from_static(http_cache::coding_name(encoding)),
                    );
                }
                // Which representation answers (its bytes, length, validators, and so the
                // 304 and 416 too) depends on `Accept-Encoding` whenever a sidecar could be
                // chosen, also when none was: a cache must not reuse this answer for a
                // request with another `Accept-Encoding`.
                if !self.config.precompressed.is_empty() {
                    h.insert(VARY, HeaderValue::from_static("Accept-Encoding"));
                }
                // Digits and ASCII only; were it not, the header is left off.
                if let Some(v) = content_range.and_then(|c| HeaderValue::from_str(&c).ok()) {
                    h.insert(CONTENT_RANGE, v);
                }
                // Both values are ASCII by construction; were one not, the header is left
                // off rather than a panic.
                if let Ok(v) = HeaderValue::from_str(&etag) {
                    h.insert(ETAG, v);
                }
                // An mtime outside the date range (see `http_date`) is served without one.
                if let Some(v) = http_cache::http_date(last_modified)
                    .and_then(|d| HeaderValue::from_str(&d).ok())
                {
                    h.insert(LAST_MODIFIED, v);
                }
                r
            }
            Resolved::Redirect => {
                let location = directory_location(request.path(), request.query());
                // Always valid (see `directory_location`); never a 301 without a target.
                match HeaderValue::from_str(&location) {
                    Ok(v) => {
                        let mut r = status(StatusCode::MOVED_PERMANENTLY);
                        r.headers_mut().insert(LOCATION, v);
                        r
                    }
                    Err(_) => self.error(request, StatusCode::NOT_FOUND).await,
                }
            }
            Resolved::NotFound => self.error(request, StatusCode::NOT_FOUND).await,
            Resolved::Changing => {
                // Logged when it starts, as for an error page: the handler and nothing
                // of the request. Cleared by the next file that is served.
                if !self.changing.swap(true, Ordering::Relaxed) {
                    tracing::warn!(
                        handler = self.config.name,
                        "static_files: a file kept changing while it was read, twice; \
                         answering 500 until a file is served again. Replace files by \
                         rename, never by writing them in place"
                    );
                }
                self.error(request, StatusCode::INTERNAL_SERVER_ERROR).await
            }
            Resolved::TooBig | Resolved::Failed => {
                self.error(request, StatusCode::INTERNAL_SERVER_ERROR).await
            }
        }
    }

    /// The answer for an error `code`: the status alone, or, when `error_pages` names a
    /// page for it and [`error_page`] can read it now, that page as the body with its own
    /// media type (for HEAD the media type and no body, the page opened but not read). The status is always `code`: a
    /// page that cannot be sent never changes it and never brings in another status's
    /// page; it is logged once, as a warning, each time it stops being sendable. Nothing of the request but its method is looked at, so the page is never
    /// answered 304 or 206, and it carries no validators.
    ///
    /// The read is on the blocking pool with the request's [slot](crate::Slot), as in
    /// [`resolve`](Self::resolve).
    async fn error(&self, request: &HandlerRequest, code: StatusCode) -> Response {
        let mut r = status(code);
        let Some(rel) = self.config.error_pages.get(&code.as_u16()).cloned() else {
            return r;
        };
        let root = Arc::clone(&self.config.root_fd);
        let deny = Arc::clone(&self.config.deny);
        let slot = request.slot();
        let read = *request.method() != Method::HEAD;
        #[cfg(test)]
        let after_page_open = self.after_page_open.clone();
        let page = tokio::task::spawn_blocking({
            let rel = rel.clone();
            move || {
                let _slot = slot;
                #[cfg(test)]
                AFTER_OPEN.with(|a| *a.borrow_mut() = after_page_open);
                error_page(&root, &rel, &deny, read)
            }
        })
        .await
        .ok()
        .flatten();
        // Logged when a page stops being sendable, not for each answer without it: a
        // scan of missing paths is one line, and a page that came back and broke again
        // is another.
        if let Some(failing) = self.page_failing.get(&code.as_u16()) {
            let was_failing = failing.swap(page.is_none(), Ordering::Relaxed);
            if page.is_none() && !was_failing {
                tracing::warn!(
                    handler = self.config.name,
                    status = code.as_u16(),
                    page = rel,
                    "static_files error page cannot be sent (missing, not a regular file, \
                     over 1 MiB, unreadable or changing); answering with an empty body \
                     until it can"
                );
            }
        }
        if let Some((content_type, body, len)) = page {
            r.headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
            *r.body_mut() = body;
            if !read {
                r.extensions_mut().insert(HeadLength(len));
            }
        }
        r
    }

    /// [`resolve_beneath`] on the blocking pool: opening and reading a file are blocking
    /// calls. The request's [slot](crate::Slot) goes with it, so a call given up on (the
    /// time limit, the client gone) keeps its in-flight slot until the blocking work ends.
    async fn resolve(&self, request: &HandlerRequest) -> Resolved {
        let root = Arc::clone(&self.config.root_fd);
        let fallback = self.config.fallback.clone();
        let index = Arc::clone(&self.config.index);
        let try_files = Arc::clone(&self.config.try_files);
        let deny = Arc::clone(&self.config.deny);
        let encodings = encoding_order(request.headers(), &self.config.precompressed);
        let path = request.path().to_owned();
        let slot = request.slot();
        #[cfg(test)]
        let before_open = self.before_open.clone();
        #[cfg(test)]
        let after_open = self.after_open.clone();
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            #[cfg(test)]
            if let Some(hold) = before_open {
                hold();
            }
            #[cfg(test)]
            AFTER_OPEN.with(|a| *a.borrow_mut() = after_open);
            let lookup = Lookup {
                fallback: fallback.as_deref(),
                index: &index,
                try_files: &try_files,
                encodings: &encodings,
                deny: &deny,
            };
            resolve_beneath(&root, &lookup, &path)
        })
        .await
        .unwrap_or(Resolved::Failed)
    }
}

/// How a request path is turned into a file: the `fallback`, the `index` names and the
/// `try_files` templates of one `static_files` handler.
struct Lookup<'a> {
    fallback: Option<&'a str>,
    index: &'a [String],
    try_files: &'a [String],
    /// The sidecar codings this request may be answered with, best first (see
    /// [`encoding_order`]); empty for none.
    encodings: &'a [Precompressed],
    /// The handler's folded `deny` entries (see [`is_denied`]).
    deny: &'a [String],
}

/// The body and media type of the error page `rel`, opened beneath `root` now, or `None`
/// when it cannot be sent: its name is one never served ([`never_served`]), it is not a
/// regular file any more (gone, a link, a directory, a FIFO), it cannot be opened or
/// read, it holds more than [`MAX_FILE_LEN`] bytes, or it changed while it was looked at,
/// both times ([`error_page_once`] is tried twice at most). Opened by [`open_beneath`] like
/// every other file; no sidecar is looked for.
///
/// With `read` false (a HEAD) every check but the read is made and the body is empty, so
/// the status and headers are GET's without a megabyte read to discard. The two differ
/// only for a page that opens and then fails to read or grows past the cap while read.
///
/// The last value is the page's length: of the bytes read, or with `read` false the
/// length its open handle's `fstat` gave, twice.
fn error_page(
    root: &OwnedFd,
    rel: &str,
    deny: &[String],
    read: bool,
) -> Option<(&'static str, Bytes, u64)> {
    if never_served(rel, deny) {
        return None;
    }
    // Twice at most: a page that changes under both looks is left out.
    for _ in 0..2 {
        if let Ok(page) = error_page_once(root, rel, read) {
            return page;
        }
    }
    None
}

/// One open of the error page `rel` (see [`error_page`]): the page, `None` when it cannot
/// be sent, or [`Changed`] when its length or times moved between the open and the end of
/// the read. For a HEAD nothing is read, so the handle is `fstat`ed a second time where
/// the read would end: the length stated is one the page held at both looks.
fn error_page_once(
    root: &OwnedFd,
    rel: &str,
    read: bool,
) -> Result<Option<(&'static str, Bytes, u64)>, Changed> {
    let Opened::File(file, meta) = open_beneath(root, rel) else {
        return Ok(None);
    };
    if meta.len > MAX_FILE_LEN {
        return Ok(None);
    }
    let media = content_type(Path::new(rel));
    if !read {
        after_open_seam();
        return match FileMeta::of(&file) {
            Some(again) if again == meta => Ok(Some((media, Bytes::new(), meta.len))),
            _ => Err(Changed),
        };
    }
    #[cfg(test)]
    ERROR_PAGE_READS.with(|n| n.set(n.get() + 1));
    match read_stable(&file, &meta) {
        Ok(Some(body)) => Ok(Some((media, Bytes::from(body), meta.len))),
        Ok(None) => Ok(None),
        Err(ReadError::Changed) => Err(Changed),
        Err(ReadError::Io) => Ok(None),
    }
}

/// The configured sidecar codings the request's `Accept-Encoding` allows, in the order
/// to try them: [`http_cache::pick_encoding`]'s pick, then its pick among the rest, and
/// so on. Empty when none is configured (the header is not read then) or none is allowed.
fn encoding_order(headers: &http::HeaderMap, configured: &[Precompressed]) -> Vec<Precompressed> {
    if configured.is_empty() {
        return Vec::new();
    }
    let accepted = http_cache::acceptable_encodings(headers);
    let mut left = configured.to_vec();
    let mut order = Vec::with_capacity(left.len());
    // Ends: every pick is one of `left`, and is taken out of it.
    while let Some(pick) = http_cache::pick_encoding(&accepted, &left) {
        left.retain(|e| *e != pick);
        order.push(pick);
    }
    order
}

/// `path` (decoded, no `.`/`..` segment, always starting with `/`) opened beneath `root`;
/// a miss falls back to `lookup.fallback`, when set, opened the same way and only once (a
/// fallback that is a directory or missing is a plain 404, never a second fallback or
/// redirect). A path that is [never served](never_served) or [refused](Opened::Refused),
/// or that names a regular file with a trailing `/`, is a 404 and never falls back.
///
/// With `try_files` set the lookup is [`try_files`] alone: no directory redirect, no
/// `index`, and a trailing `/` is trimmed rather than refused (the bare `{path}`
/// template then serves no file).
fn resolve_beneath(root: &OwnedFd, lookup: &Lookup<'_>, path: &str) -> Resolved {
    if never_served(path, lookup.deny) {
        return Resolved::NotFound;
    }
    if !lookup.try_files.is_empty() {
        return try_files(root, lookup, path);
    }
    let rel = path.trim_start_matches('/');
    match open_beneath(root, rel) {
        Opened::Refused => Resolved::NotFound,
        // `/file/`: a file is not a directory, and is served at one URL only.
        Opened::File(..) if path.ends_with('/') => Resolved::NotFound,
        Opened::File(file, meta) => serve_negotiated(root, rel, file, meta, lookup),
        Opened::Dir(_) if !path.ends_with('/') => Resolved::Redirect,
        Opened::Dir(dir) => index_of(&dir, lookup).unwrap_or_else(|| fall_back(root, lookup)),
        Opened::Missing => fall_back(root, lookup),
    }
}

/// The first of `index` that opens in `dir` as a regular file. A name that is a directory
/// or missing passes to the next; one that is refused (a link, a FIFO) is a 404 at once,
/// so a refused name never lets a later one answer in its place. A name `deny` covers is
/// skipped, never opened, as a `try_files` candidate is. `None` when no name served: the
/// fallback may answer.
fn index_of(dir: &OwnedFd, lookup: &Lookup<'_>) -> Option<Resolved> {
    for name in lookup.index {
        if is_denied(name, lookup.deny) {
            continue;
        }
        match open_beneath(dir, name) {
            Opened::File(file, meta) => {
                return Some(serve_negotiated(dir, name, file, meta, lookup));
            }
            Opened::Refused => return Some(Resolved::NotFound),
            Opened::Dir(_) | Opened::Missing => {}
        }
    }
    None
}

/// `try_files`: each template with `{path}` replaced by the typed path (its trailing `/`
/// trimmed), in order; the first that opens as a regular file is served, with its media
/// type taken from the name it expanded to. A candidate is checked for a hidden, backup,
/// denied or invisible-character name after expansion, so a template cannot reach a file the
/// typed path could not. A candidate that fails the check is skipped, never opened (the
/// root `/` expands `{path}.html` to `.html`), so the next entry or the fallback answers
/// as for any miss; a typed path that is itself hidden never gets this far. A
/// candidate that is a directory or missing passes to the next; one that is refused (a
/// link, a FIFO, a file where a directory was expected) is a 404 at once. When none
/// serves, the `fallback` answers, else a 404.
///
/// A template that [adds no name](adds_no_name), the bare `{path}` above all, never serves
/// a regular file to a path with a trailing `/`:
/// it passes to the next, as it does for a directory. `{path}.html` and
/// `{path}/index.html` answer `/about/` as they answer `/about`.
fn try_files(root: &OwnedFd, lookup: &Lookup<'_>, path: &str) -> Resolved {
    let typed = path.trim_end_matches('/');
    let slash = path.ends_with('/');
    for template in lookup.try_files {
        // The schema guarantees every template starts with `{path}`.
        let candidate = template.replacen("{path}", typed, 1);
        if never_served(&candidate, lookup.deny) {
            continue;
        }
        let rel = candidate.trim_start_matches('/');
        match open_beneath(root, rel) {
            // `/report.pdf/` is not the URL of `report.pdf`: a path rule on the file's
            // own URL (exact, or by its ending) does not match it. Only a template that
            // adds a name of its own answers a path with a trailing `/`.
            Opened::File(..) if slash && adds_no_name(template) => {}
            Opened::File(file, meta) => {
                return serve_negotiated(root, rel, file, meta, lookup);
            }
            Opened::Refused => return Resolved::NotFound,
            Opened::Dir(_) | Opened::Missing => {}
        }
    }
    fall_back(root, lookup)
}

/// The fallback file, when one is set and it opens beneath `root` as a regular file; a
/// 404 otherwise. A fallback `deny` covers is refused when the config is built; the check
/// here keeps that true of this function on its own.
fn fall_back(root: &OwnedFd, lookup: &Lookup<'_>) -> Resolved {
    match lookup.fallback {
        Some(fb) if is_denied(fb, lookup.deny) => Resolved::NotFound,
        Some(fb) => match open_beneath(root, fb) {
            Opened::File(file, meta) => serve_negotiated(root, fb, file, meta, lookup),
            Opened::Dir(_) | Opened::Refused | Opened::Missing => Resolved::NotFound,
        },
        None => Resolved::NotFound,
    }
}

/// The answer for an opened regular file `rel` beneath `dir`: the first of the request's
/// codings (`lookup.encodings`) that has a usable [`sidecar`], else the file itself
/// ([`serve`]). When a sidecar answers, the original's body is not read: only its open
/// handle's metadata is used.
///
/// The file's own length is checked first, so a file over [`MAX_FILE_LEN`] is the same
/// server error whatever the request accepts; a small sidecar never makes it servable
/// for some requests only.
///
/// A file that [changed](Changed) while it was read is opened again from `dir`, once, and
/// read as itself (no sidecar the second time: the pair is being replaced). If that read
/// is not stable either the answer is [`Resolved::Changing`]; if the name no longer opens
/// as a regular file, a 404.
fn serve_negotiated(
    dir: &OwnedFd,
    rel: &str,
    file: std::fs::File,
    meta: FileMeta,
    lookup: &Lookup<'_>,
) -> Resolved {
    if meta.len > MAX_FILE_LEN {
        return Resolved::TooBig;
    }
    lookup
        .encodings
        .iter()
        .find_map(|encoding| sidecar(dir, rel, &meta, *encoding, lookup.deny))
        .unwrap_or_else(|| {
            serve(file, meta, rel).unwrap_or_else(|Changed| match open_beneath(dir, rel) {
                Opened::File(file, meta) => serve(file, meta, rel).unwrap_or(Resolved::Changing),
                Opened::Dir(_) | Opened::Refused | Opened::Missing => Resolved::NotFound,
            })
        })
}

/// What a sidecar's file name adds to its original's.
fn sidecar_suffix(encoding: Precompressed) -> &'static str {
    match encoding {
        Precompressed::Br => "br",
        Precompressed::Zst => "zst",
        Precompressed::Gz => "gz",
    }
}

/// The pre-compressed sibling of the opened file `rel` beneath `dir` for one coding, read
/// in full, or `None` when there is none to use and the next coding or the file itself
/// answers. The sibling is `rel` plus `.br`, `.zst` or `.gz`, opened by [`open_beneath`]
/// from the same `dir`, so a link, a FIFO, a socket, a device or a directory under that
/// name is not used. It is used only when it is:
///
/// - a name that could be requested itself (the hidden, backup, `deny` and
///   invisible-character refusals, which the original's name has passed already); one
///   that could not is never opened;
/// - not older than the original (`original` is the open original's metadata), so one
///   left from an earlier version of the file is not sent in its place;
/// - not empty (no coding encodes anything as zero bytes; an empty one is a write that
///   has only begun) and within [`MAX_FILE_LEN`];
/// - read to exactly the length its own `fstat` gave, with that length and its times the
///   same after the read ([`read_stable`]), so one that is being written or rewritten in
///   place is not sent as a cut or mixed stream. It is not opened a second time: the
///   original is always a whole answer.
///
/// Its ETag carries the coding (`-br`, `-zst`, `-gz`) and, like its `Last-Modified` and
/// length, comes from the sibling's own handle. The media type is the original's.
fn sidecar(
    dir: &OwnedFd,
    rel: &str,
    original: &FileMeta,
    encoding: Precompressed,
    deny: &[String],
) -> Option<Resolved> {
    let suffix = sidecar_suffix(encoding);
    let name = format!("{rel}.{suffix}");
    if never_served(&name, deny) {
        return None;
    }
    let Opened::File(file, meta) = open_beneath(dir, &name) else {
        return None;
    };
    if meta.mtime < original.mtime || meta.len == 0 || meta.len > MAX_FILE_LEN {
        return None;
    }
    let body = read_stable(&file, &meta).ok()??;
    Some(Resolved::File {
        content_type: content_type(Path::new(rel)),
        body: Bytes::from(body),
        etag: http_cache::weak_etag(meta.len, mtime_nanos(meta.mtime), Some(suffix)),
        last_modified: meta.mtime,
        encoding: Some(encoding),
    })
}

/// An opened regular file read in full, refused past [`MAX_FILE_LEN`]: first on the
/// length `fstat` gave, then on the bytes actually read, so a file that grows while it is
/// read is refused rather than read past the cap. The file itself, never a sidecar.
/// [`Changed`] when the bytes read are not the file `meta` describes ([`read_stable`]):
/// nothing is answered from that read.
fn serve(file: std::fs::File, meta: FileMeta, name: &str) -> Result<Resolved, Changed> {
    if meta.len > MAX_FILE_LEN {
        return Ok(Resolved::TooBig);
    }
    match read_stable(&file, &meta) {
        Ok(Some(body)) => Ok(Resolved::File {
            content_type: content_type(Path::new(name)),
            body: Bytes::from(body),
            etag: http_cache::weak_etag(meta.len, mtime_nanos(meta.mtime), None),
            last_modified: meta.mtime,
            encoding: None,
        }),
        Ok(None) => Ok(Resolved::TooBig),
        Err(ReadError::Changed) => Err(Changed),
        Err(ReadError::Io) => Ok(Resolved::NotFound),
    }
}

/// The file changed between its open and the end of its read (see [`read_stable`]).
struct Changed;

/// Why [`read_stable`] gave no bytes.
enum ReadError {
    /// The read itself failed.
    Io,
    /// The bytes read are not the file the open described.
    Changed,
}

/// All of an opened file, when what was read is the file `meta` (the `fstat` taken at
/// its open) describes: `None` when it holds more than [`MAX_FILE_LEN`] bytes.
///
/// The validators and the length of an answer come from `meta`, and the bytes from a read
/// that ends later. A file rewritten in place in between (`cp -p`, an editor that does
/// not rename) would pair them wrongly: a body cut short under the finished file's ETag,
/// which a cache then keeps and every revalidation confirms. So after the read the same
/// handle is `fstat`ed again, and the bytes are used only when their count is `meta`'s
/// length and the length, mtime and change time are what they were. The change time is
/// what catches a rewrite to the same length that puts the mtime back: no caller can set
/// it. What this cannot see is a same-length rewrite inside one tick of the filesystem's
/// clock; files are to be replaced by rename, never written in place.
fn read_stable(file: &std::fs::File, meta: &FileMeta) -> Result<Option<Vec<u8>>, ReadError> {
    after_open_seam();
    let Some(body) = read_capped(file, meta.len, MAX_FILE_LEN).map_err(|_| ReadError::Io)? else {
        return Ok(None);
    };
    let same_length = u64::try_from(body.len()).ok() == Some(meta.len);
    if same_length && FileMeta::of(file).as_ref() == Some(meta) {
        Ok(Some(body))
    } else {
        Err(ReadError::Changed)
    }
}

/// Runs the test seam of the request this thread is serving, between an open and the read
/// that follows it. Nothing outside tests.
fn after_open_seam() {
    #[cfg(test)]
    if let Some(seam) = AFTER_OPEN.with(|a| a.borrow().clone()) {
        seam();
    }
}

/// Nanoseconds since the epoch, negative before it.
fn mtime_nanos(t: SystemTime) -> i128 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => i128::try_from(d.as_nanos()).unwrap_or(i128::MAX),
        Err(e) => -i128::try_from(e.duration().as_nanos()).unwrap_or(i128::MAX),
    }
}

/// All of `r` when it holds at most `cap` bytes; `None` when it holds more (reading stops
/// one byte past the cap, so an endless or growing source costs at most `cap + 1` bytes).
///
/// `expected` is the length the caller's `fstat` gave. The buffer is made that size at
/// once (never more than `cap`), so a file of the length it was said to have is held in
/// exactly its length: a buffer grown as it fills doubles, and would leave a file at the
/// cap in twice the cap. Only a source that holds more than `expected` makes the buffer
/// grow (to at most twice the `cap + 1` bytes read), and the caller then drops it: those
/// bytes are not the file it opened ([`read_stable`]).
fn read_capped(mut r: impl Read, expected: u64, cap: u64) -> std::io::Result<Option<Vec<u8>>> {
    use std::io::ErrorKind::Interrupted;
    // A length that does not fit the address space starts empty and grows as it is read.
    let want = usize::try_from(expected.min(cap)).unwrap_or(0);
    let mut body = vec![0; want];
    let mut filled = 0;
    while filled < want {
        match r.read(&mut body[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    body.truncate(filled);
    if filled < want {
        // The end came early: all of it is here, and it is within the cap.
        return Ok(Some(body));
    }
    // Exactly what was expected so far. One more byte tells whether that is all, without
    // growing the buffer to find out.
    let mut probe = [0u8; 1];
    loop {
        match r.read(&mut probe) {
            Ok(0) => return Ok(Some(body)),
            Ok(_) => break,
            Err(e) if e.kind() == Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    body.push(probe[0]);
    let read = u64::try_from(body.len()).unwrap_or(u64::MAX);
    r.take(cap.saturating_add(1).saturating_sub(read))
        .read_to_end(&mut body)?;
    if u64::try_from(body.len()).map_or(true, |n| n > cap) {
        Ok(None)
    } else {
        Ok(Some(body))
    }
}

/// What the `fstat` of an opened regular file said: the one source of the length checked
/// against the cap and of the validators, so they describe the handle that is read. Taken
/// again after the read and compared whole (see [`read_stable`]).
#[derive(PartialEq, Eq)]
struct FileMeta {
    len: u64,
    mtime: SystemTime,
    /// The inode's change time, seconds and nanoseconds: moved by every write and by
    /// setting the mtime, and not settable.
    ctime: (i64, i64),
}

impl FileMeta {
    /// The `fstat` of `file` now; `None` when it fails, is not of a regular file or has
    /// no mtime.
    fn of(file: &std::fs::File) -> Option<FileMeta> {
        use std::os::unix::fs::MetadataExt;
        let m = file.metadata().ok().filter(std::fs::Metadata::is_file)?;
        Some(FileMeta {
            len: m.len(),
            mtime: m.modified().ok()?,
            ctime: (m.ctime(), m.ctime_nsec()),
        })
    }
}

/// What opening a relative path beneath a directory found.
enum Opened {
    /// A regular file, and its metadata taken from the open handle.
    File(std::fs::File, FileMeta),
    Dir(OwnedFd),
    /// Something that must not be served: a link, a FIFO, socket or device, a file where
    /// a directory was expected, or anything else the open refused. A 404 with no
    /// fallback, so the answer does not differ from any other refused path.
    Refused,
    /// Nothing there: the fallback may answer.
    Missing,
}

/// `rel` (segments split on `/`, empty ones skipped, so an empty `rel` is `dir` itself)
/// opened beneath `dir` one segment at a time, each relative to the directory before it,
/// with `O_NOFOLLOW` on every one: a link anywhere below `dir` is refused, never followed.
/// The last segment is opened `O_NONBLOCK`, so a FIFO cannot block the open waiting for a
/// writer, and `O_NOCTTY`; it is then `fstat`ed on the handle, and anything other than a
/// regular file or a directory is refused.
fn open_beneath(dir: &OwnedFd, rel: &str) -> Opened {
    let segments: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
    if segments.iter().any(|s| *s == "." || *s == "..") {
        return Opened::Refused;
    }
    let Some((last, parents)) = segments.split_last() else {
        return match rustix::fs::openat(dir, ".", dir_flags(), Mode::empty()) {
            Ok(fd) => Opened::Dir(fd),
            Err(e) => refused_or_missing(e),
        };
    };
    let mut held: Option<OwnedFd> = None;
    for segment in parents {
        let at = held.as_ref().unwrap_or(dir);
        match rustix::fs::openat(at, *segment, dir_flags(), Mode::empty()) {
            Ok(fd) => held = Some(fd),
            Err(e) => return refused_or_missing(e),
        }
    }
    let at = held.as_ref().unwrap_or(dir);
    let leaf =
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOCTTY;
    let file = match rustix::fs::openat(at, *last, leaf, Mode::empty()) {
        Ok(fd) => std::fs::File::from(fd),
        Err(e) => return refused_or_missing(e),
    };
    match file.metadata() {
        Ok(m) if m.is_file() => match FileMeta::of(&file) {
            Some(meta) => Opened::File(file, meta),
            None => Opened::Refused,
        },
        Ok(m) if m.is_dir() => Opened::Dir(file.into()),
        _ => Opened::Refused,
    }
}

/// Flags for a directory on the way down: never through a link.
fn dir_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

/// Nothing there (`ENOENT`) is [missing](Opened::Missing); any other failure, a link
/// (`ELOOP`, or `EMLINK` on some systems) or a file where a directory was expected
/// (`ENOTDIR`) above all, is [refused](Opened::Refused).
fn refused_or_missing(e: rustix::io::Errno) -> Opened {
    if e == rustix::io::Errno::NOENT {
        Opened::Missing
    } else {
        Opened::Refused
    }
}

/// Whether `c` is a Unicode `Default_Ignorable_Code_Point`: invisible characters (zero
/// width spaces and joiners, bidirectional marks, variation selectors, tags) that a
/// case-insensitive filesystem may drop when it compares names (Linux ext4 and f2fs
/// casefolding on older kernels), so a request for `a.ba\u{200c}k` could open `a.bak`.
/// A path holding one is refused.
fn is_default_ignorable(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF0}'..='\u{FFF8}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E0FFF}'
    )
}

/// Suffixes of an editor, deploy or hand-made copy, never served (compared folded, and
/// behind any compressed ending, see [`is_hidden`]). A segment ending in `~` is the same kind of name.
const BACKUP_SUFFIXES: [&str; 7] = [".swp", ".swo", ".bak", ".orig", ".old", ".tmp", ".save"];

/// A path segment without the dots and spaces at its end. Some filesystems drop them
/// when they open a name (vfat, many SMB shares), so `dump.sql.` and `site.bak ` open
/// `dump.sql` and `site.bak` there. [`is_hidden`] and [`is_denied`] judge this form, so
/// such a spelling is refused on every filesystem, also on one where it is a name of its
/// own: that only refuses more. A name whose trimmed form nothing refuses (`report.pdf.`)
/// is opened under the name as it was sent.
fn without_trailing(segment: &str) -> &str {
    segment.trim_end_matches(['.', ' '])
}

/// Whether one decoded path segment names a file never served: a dotfile or dot directory
/// (except exactly `.well-known`, RFC 8615), or an editor or backup copy (ending in `~`, or
/// in one of [`BACKUP_SUFFIXES`] in any letter case or case folding, since a
/// case-insensitive filesystem serves `a.BAK` and `a.\u{17f}wp` as `a.bak` and `a.swp`),
/// or such a copy compressed, however many times (`a.bak.gz`, `a.txt~.gz.br`; see
/// [`compressed_forms`]). Dots and spaces at the end of the segment are
/// [left out](without_trailing) first. The check is here, not in a caller, so the `index`
/// and `fallback` names, which are judged by this function alone, are covered too.
fn is_hidden(segment: &str) -> bool {
    if segment.starts_with('.') {
        return segment != ".well-known";
    }
    let folded = fold(without_trailing(segment));
    compressed_forms(&folded)
        .any(|name| name.ends_with('~') || BACKUP_SUFFIXES.iter().any(|s| name.ends_with(s)))
}

/// A [folded](fold) segment, then the same with one compressed ending (`.br`, `.zst` or
/// `.gz`, the sidecar endings) taken off, and so on until none is left: `dump.sql.gz.br`,
/// `dump.sql.gz`, `dump.sql`. A name is judged by every form, so a compressed copy of a
/// file that is never served is not served either, under any stack of endings. Ends: each
/// form is shorter than the one before.
fn compressed_forms(folded: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(folded), |name| {
        [Precompressed::Br, Precompressed::Zst, Precompressed::Gz]
            .into_iter()
            .find_map(|e| name.strip_suffix(sidecar_suffix(e))?.strip_suffix('.'))
    })
}

/// `segment` folded to the one spelling every name a case-insensitive filesystem treats
/// as equal to it shares, as far as ASCII goes: letter case, and each non-ASCII code
/// point that such a filesystem compares equal to ASCII text, written as that text. So
/// `a.\u{17f}wp` is `a.swp` and `t.tf\u{fb06}ate` is `t.tfstate` here, as on disk.
///
/// The table is every code point whose canonical decomposition and full case folding
/// (what APFS and ext4 casefolding compare by) is ASCII alone: the sharp s, small and
/// capital (`ss`), the long s, the Kelvin sign, the Latin ligatures U+FB00 to U+FB06, and
/// the two canonical singletons that are punctuation (the Greek question mark for `;`,
/// the Greek varia for a backtick). The dotted capital and dotless small i are added
/// because a filesystem that compares in upper case (NTFS) or by Turkic rules folds them
/// to `i`. U+0149 is written as U+02BC and `n`, its full case folding, which APFS
/// compares by: the one entry here whose folded form is not ASCII alone, kept because it
/// ends in an ASCII letter a `deny` entry can match. Folding more than a given filesystem does only refuses more; nothing is
/// refused for holding one of these, so `stra\u{df}e.html` is served as it always was.
fn fold(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for c in segment.chars() {
        match c {
            '\u{df}' | '\u{1e9e}' => out.push_str("ss"),
            '\u{17f}' => out.push('s'),
            '\u{212a}' => out.push('k'),
            '\u{130}' | '\u{131}' => out.push('i'),
            '\u{fb00}' => out.push_str("ff"),
            '\u{fb01}' => out.push_str("fi"),
            '\u{fb02}' => out.push_str("fl"),
            '\u{fb03}' => out.push_str("ffi"),
            '\u{fb04}' => out.push_str("ffl"),
            '\u{fb05}' | '\u{fb06}' => out.push_str("st"),
            '\u{37e}' => out.push(';'),
            '\u{1fef}' => out.push('`'),
            '\u{149}' => out.push_str("\u{2bc}n"),
            _ => out.extend(c.to_lowercase()),
        }
    }
    out
}

/// Whether any segment of `path` (split on `/`) [is hidden](is_hidden).
fn has_hidden_segment(path: &str) -> bool {
    path.split('/').any(is_hidden)
}

/// Whether a handler's `deny` list covers `path`: some segment (split on `/`, so a
/// directory's name counts as a file's does), [folded](fold) as the backup suffixes are,
/// ends in one of the entries, or does in one of its [`compressed_forms`]. That keeps a
/// compressed copy of a denied file (`dump.sql.gz`, `dump.sql.gz.br` with
/// `deny = [".sql"]`) from being fetched under its own name. Dots and spaces at the end
/// of a segment are [left out](without_trailing) first. `deny` holds the entries
/// already lowercased (see [`StaticFilesConfig::from_schema`]).
fn is_denied(path: &str, deny: &[String]) -> bool {
    if deny.is_empty() {
        return false;
    }
    path.split('/').any(|segment| {
        let folded = fold(without_trailing(segment));
        compressed_forms(&folded).any(|name| deny.iter().any(|d| name.ends_with(d.as_str())))
    })
}

/// Whether `path` names something no request may reach: a [hidden or backup](is_hidden)
/// segment, a [default-ignorable](is_default_ignorable) code point, or a name the
/// handler's `deny` list [covers](is_denied). The one check every route to a file runs,
/// so `deny` only ever adds to the built-in refusals.
fn never_served(path: &str, deny: &[String]) -> bool {
    has_hidden_segment(path) || path.chars().any(is_default_ignorable) || is_denied(path, deny)
}

/// The most entries of a root read to tell whether its filesystem ignores letter case.
const CASE_PROBE_ENTRIES: usize = 64;

/// A file's device and inode: two names with the same pair are one file.
type FileId = (u64, u64);

/// The first [`CASE_PROBE_ENTRIES`] entries of `root` with their [`FileId`]s, links not
/// followed. Empty when the directory cannot be read; an entry whose name is not UTF-8
/// or that cannot be looked at is left out.
fn root_entries(root: &Path) -> Vec<(String, FileId)> {
    use std::os::unix::fs::MetadataExt;
    let Ok(dir) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    dir.take(CASE_PROBE_ENTRIES)
        .filter_map(|e| {
            let e = e.ok()?;
            let m = std::fs::symlink_metadata(e.path()).ok()?;
            Some((e.file_name().into_string().ok()?, (m.dev(), m.ino())))
        })
        .collect()
}

/// Whether the directory holding `entries` ignores letter case, told without writing to
/// it: the first entry whose name has an ASCII letter is looked up again with the case of
/// its letters swapped (`lookup`: `Some(None)` for nothing there, `None` when the lookup
/// failed). The same file answers: case is ignored. Nothing answers, or another file
/// does: it is kept. When the swapped name is itself one of `entries` the directory holds
/// both spellings, which only one that keeps case can (two hard links to one file would
/// otherwise look like folding). `None` when no entry can tell: none has a letter, or
/// every lookup failed.
fn folds_case(
    entries: &[(String, FileId)],
    lookup: impl Fn(&str) -> Option<Option<FileId>>,
) -> Option<bool> {
    for (name, id) in entries {
        if !name.bytes().any(|b| b.is_ascii_alphabetic()) {
            continue;
        }
        let swapped: String = name
            .chars()
            .map(|c| {
                if c.is_ascii_lowercase() {
                    c.to_ascii_uppercase()
                } else {
                    c.to_ascii_lowercase()
                }
            })
            .collect();
        if entries.iter().any(|(other, _)| *other == swapped) {
            return Some(false);
        }
        if let Some(found) = lookup(&swapped) {
            return Some(found == Some(*id));
        }
    }
    None
}

/// A warning for `[handlers.static_files.<name>]` when `root` is on a filesystem that
/// ignores letter case (APFS and NTFS by default, ext4 and f2fs with casefolding): a rule
/// that matches a request path compares bytes, the filesystem does not, so `/MEMBERS/`
/// opens `members/` while a rule on `/members/` does not match it. `None` when the root
/// keeps case, and also when nothing can be decided (see [`folds_case`]): an empty root,
/// no name with a letter among its first [`CASE_PROBE_ENTRIES`] entries, a root that
/// cannot be read. Only the root's own directory is looked at, so a directory beneath it
/// that folds case on its own (ext4 `chattr +F`) is not seen. Nothing is written.
pub fn case_insensitive_root_warning(name: &str, root: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let entries = root_entries(root);
    let lookup = |swapped: &str| match std::fs::symlink_metadata(root.join(swapped)) {
        Ok(m) => Some(Some((m.dev(), m.ino()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(None),
        Err(_) => None,
    };
    folds_case(&entries, lookup)?.then(|| {
        format!(
            "[handlers.static_files.{name}] root {root:?} is on a filesystem that ignores \
             letter case, so path rules do not protect the files under it: a rule that \
             matches `/members/` does not match `/MEMBERS/`, which opens the same files. \
             The hidden, backup and deny refusals of static_files allow for letter case \
             and for dots and spaces at the end of a name, and for nothing else: where a \
             file also has an 8.3 short name (vfat, an SMB share of a volume that keeps \
             them), `/GIT~1/config` opens `.git/config` and is not refused. Serve from a \
             filesystem that keeps names exactly as they are written"
        )
    })
}

/// [`case_insensitive_root_warning`] for every `[handlers.static_files.<name>]` of
/// `config` (roots already resolved, as a loaded config holds them): what `anvil
/// validate` prints as warnings.
pub fn root_warnings(config: &anvil_config::Config) -> Vec<String> {
    config
        .handlers
        .static_files
        .iter()
        .filter_map(|(name, s)| case_insensitive_root_warning(name, &s.root))
        .collect()
}

/// By extension, lowercase, matched exactly; `application/octet-stream` otherwise.
fn content_type(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase());
    match ext.as_deref() {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("json" | "map") => "application/json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("woff") => "font/woff",
        Some("woff2") => "font/woff2",
        Some("ttf") => "font/ttf",
        Some("otf") => "font/otf",
        Some("txt") => "text/plain; charset=utf-8",
        Some("xml") => "application/xml",
        Some("wasm") => "application/wasm",
        Some("pdf") => "application/pdf",
        _ => "application/octet-stream",
    }
}

fn status(code: StatusCode) -> Response {
    let mut r = http::Response::new(Bytes::new());
    *r.status_mut() = code;
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_cache;
    use anvil_config::schema::StaticFiles;
    use http::HeaderMap;
    use http::header::{
        ACCEPT_ENCODING, ACCEPT_RANGES, CONTENT_ENCODING, CONTENT_RANGE, ETAG, IF_MODIFIED_SINCE,
        IF_NONE_MATCH, IF_RANGE, LAST_MODIFIED, RANGE, VARY,
    };
    use std::net::{IpAddr, Ipv4Addr};

    use tempfile::TempDir;

    fn tempdir() -> TempDir {
        TempDir::new().unwrap()
    }

    /// The two-key config of before: the new keys at their defaults.
    fn schema(root: &Path, fallback: Option<&str>) -> StaticFiles {
        StaticFiles {
            root: root.to_path_buf(),
            fallback: fallback.map(str::to_owned),
            index: vec!["index.html".to_owned()],
            try_files: Vec::new(),
            precompressed: Vec::new(),
            error_pages: std::collections::BTreeMap::new(),
            deny: Vec::new(),
        }
    }

    fn config(root: &Path, fallback: Option<&str>) -> StaticFilesConfig {
        StaticFilesConfig::from_schema("t", &schema(root, fallback)).unwrap()
    }

    fn request(method: Method, path: &str) -> HandlerRequest {
        HandlerRequest::new(
            method,
            path.to_owned(),
            HeaderMap::new(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        )
    }

    async fn body(r: Response) -> Vec<u8> {
        r.into_body().to_vec()
    }

    #[tokio::test]
    async fn serves_a_file_with_its_content_type() {
        let dir = tempdir();
        std::fs::write(dir.path().join("a.js"), b"console.log(1)").unwrap();
        let h = StaticFilesHandler::new(config(dir.path(), None));
        let r = h.run(&request(Method::GET, "/a.js")).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(
            r.headers().get(CONTENT_TYPE).unwrap(),
            "text/javascript; charset=utf-8"
        );
        assert_eq!(body(r).await, b"console.log(1)");
    }

    #[tokio::test]
    async fn head_has_no_body() {
        let dir = tempdir();
        std::fs::write(dir.path().join("a.txt"), b"hello").unwrap();
        let h = StaticFilesHandler::new(config(dir.path(), None));
        let r = h.run(&request(Method::HEAD, "/a.txt")).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert!(body(r).await.is_empty());
    }

    #[tokio::test]
    async fn missing_file_without_fallback_is_404() {
        let dir = tempdir();
        let h = StaticFilesHandler::new(config(dir.path(), None));
        let r = h.run(&request(Method::GET, "/nope")).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn missing_file_falls_back_to_index() {
        let dir = tempdir();
        std::fs::write(dir.path().join("index.html"), b"<h1>hi</h1>").unwrap();
        let h = StaticFilesHandler::new(config(dir.path(), Some("index.html")));
        let r = h.run(&request(Method::GET, "/some/spa/route")).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(body(r).await, b"<h1>hi</h1>");
    }

    #[tokio::test]
    async fn root_path_falls_back_to_index() {
        let dir = tempdir();
        std::fs::write(dir.path().join("index.html"), b"root").unwrap();
        let h = StaticFilesHandler::new(config(dir.path(), Some("index.html")));
        let r = h.run(&request(Method::GET, "/")).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(body(r).await, b"root");
    }

    #[tokio::test]
    async fn a_directory_without_a_trailing_slash_redirects_to_add_one() {
        let dir = tempdir();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub/index.html"), b"nested").unwrap();
        let h = StaticFilesHandler::new(config(dir.path(), None));
        let r = h.run(&request(Method::GET, "/sub")).await;
        assert_eq!(r.status(), StatusCode::MOVED_PERMANENTLY);
        assert_eq!(r.headers().get(LOCATION).unwrap(), "/sub/");
    }

    #[tokio::test]
    async fn a_directory_with_a_trailing_slash_serves_its_own_index() {
        let dir = tempdir();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub/index.html"), b"nested").unwrap();
        let h = StaticFilesHandler::new(config(dir.path(), None));
        let r = h.run(&request(Method::GET, "/sub/")).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(body(r).await, b"nested");
    }

    #[tokio::test]
    async fn the_root_serves_its_own_index_with_no_fallback_configured() {
        let dir = tempdir();
        std::fs::write(dir.path().join("index.html"), b"home").unwrap();
        let h = StaticFilesHandler::new(config(dir.path(), None));
        let r = h.run(&request(Method::GET, "/")).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(body(r).await, b"home");
    }

    #[tokio::test]
    async fn a_directory_with_no_index_and_no_fallback_is_404() {
        let dir = tempdir();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        let h = StaticFilesHandler::new(config(dir.path(), None));
        let r = h.run(&request(Method::GET, "/sub/")).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }

    /// Regression: a symlink placed inside the root that points outside it must not be
    /// readable through this handler, even though the link itself is "inside" `root`.
    #[tokio::test]
    #[cfg(unix)]
    async fn a_symlink_escaping_the_root_is_refused() {
        let outside = tempdir();
        std::fs::write(outside.path().join("secret"), b"top secret").unwrap();
        let dir = tempdir();
        std::os::unix::fs::symlink(outside.path().join("secret"), dir.path().join("link")).unwrap();
        let h = StaticFilesHandler::new(config(dir.path(), None));
        let r = h.run(&request(Method::GET, "/link")).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }

    /// Regression: a symlinked subdirectory that leads outside the root must not let
    /// anything beneath it be read either.
    #[tokio::test]
    #[cfg(unix)]
    async fn a_symlinked_directory_escaping_the_root_is_refused() {
        let outside = tempdir();
        std::fs::write(outside.path().join("secret.txt"), b"top secret").unwrap();
        let dir = tempdir();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("out")).unwrap();
        let h = StaticFilesHandler::new(config(dir.path(), None));
        let r = h.run(&request(Method::GET, "/out/secret.txt")).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn a_file_over_the_size_cap_is_a_server_error_not_a_leak() {
        let dir = tempdir();
        // Sparse file: its length is the cap plus one, without writing that many bytes.
        let path = dir.path().join("big.bin");
        let f = std::fs::File::create(&path).unwrap();
        f.set_len(MAX_FILE_LEN + 1).unwrap();
        let h = StaticFilesHandler::new(config(dir.path(), None));
        let r = h.run(&request(Method::GET, "/big.bin")).await;
        assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    async fn post_is_method_not_allowed() {
        let dir = tempdir();
        std::fs::write(dir.path().join("a.txt"), b"hi").unwrap();
        let h = StaticFilesHandler::new(config(dir.path(), None));
        let r = h.run(&request(Method::POST, "/a.txt")).await;
        assert_eq!(r.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    #[test]
    fn a_fallback_that_is_not_a_plain_name_is_refused() {
        let dir = tempdir();
        let schema = schema(dir.path(), Some("/etc/passwd"));
        assert!(StaticFilesConfig::from_schema("t", &schema).is_err());
    }

    #[test]
    fn a_missing_root_is_refused() {
        let schema = schema(Path::new("/does/not/exist/anvil-test"), None);
        assert!(StaticFilesConfig::from_schema("t", &schema).is_err());
    }

    /// A root holding the files a deploy leaves behind beside the site: dotfiles, a VCS
    /// directory, editor and backup copies, plus an SPA shell and one ordinary file.
    fn leaky_root() -> TempDir {
        let dir = tempdir();
        let p = dir.path();
        for (name, body) in [
            (".env", "SECRET=1"),
            (".htpasswd", "u:x"),
            ("config.php~", "old"),
            ("config.php.bak", "old"),
            ("config.php.BAK", "old"),
            ("config.php.orig", "old"),
            ("config.php.swp", "old"),
            ("index.html", "shell"),
            ("ok.txt", "fine"),
        ] {
            std::fs::write(p.join(name), body).unwrap();
        }
        std::fs::create_dir_all(p.join(".git")).unwrap();
        std::fs::write(p.join(".git/config"), "[remote]").unwrap();
        std::fs::create_dir_all(p.join("old.bak")).unwrap();
        std::fs::write(p.join("old.bak/page.html"), "old").unwrap();
        std::fs::create_dir_all(p.join(".well-known/acme")).unwrap();
        std::fs::write(p.join(".well-known/security.txt"), "Contact: x").unwrap();
        std::fs::write(p.join(".well-known/.hidden"), "no").unwrap();
        dir
    }

    /// Regression (B3): dotfiles (`.env`, `.git/config`), editor swap and backup copies
    /// were served, and with a `fallback` a refused path must not turn into the SPA shell
    /// either. The request path reaches the handler decoded, so `/%2eenv` arrives as
    /// `/.env` and is covered here (end to end in `tests/handler_e2e.rs`).
    #[tokio::test]
    async fn hidden_and_backup_files_are_404_with_no_fallback() {
        let dir = leaky_root();
        for fallback in [None, Some("index.html")] {
            let h = StaticFilesHandler::new(config(dir.path(), fallback));
            for path in [
                "/.env",
                "/.htpasswd",
                "/.git/config",
                "/.git/",
                "/.git",
                "/config.php~",
                "/config.php.bak",
                "/config.php.BAK",
                "/config.php.orig",
                "/config.php.swp",
                "/old.bak/page.html",
                "/.well-known/.hidden",
                "/.WELL-KNOWN/security.txt",
            ] {
                let r = h.run(&request(Method::GET, path)).await;
                assert_eq!(r.status(), StatusCode::NOT_FOUND, "{path} {fallback:?}");
            }
            for (path, want) in [
                ("/ok.txt", &b"fine"[..]),
                ("/.well-known/security.txt", &b"Contact: x"[..]),
            ] {
                let r = h.run(&request(Method::GET, path)).await;
                assert_eq!(r.status(), StatusCode::OK, "{path}");
                assert_eq!(body(r).await, want);
            }
        }
    }

    /// Regression (B3): a symlink with an ordinary name inside the root that leads to a
    /// dotfile inside it served the dotfile under the ordinary name.
    #[tokio::test]
    #[cfg(unix)]
    async fn a_symlink_to_a_hidden_file_is_404() {
        let dir = leaky_root();
        std::os::unix::fs::symlink(dir.path().join(".env"), dir.path().join("env.txt")).unwrap();
        let h = StaticFilesHandler::new(config(dir.path(), None));
        let r = h.run(&request(Method::GET, "/env.txt")).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn a_hidden_or_backup_fallback_is_refused() {
        let dir = tempdir();
        for fb in [".env", "index.html~", "index.html.bak"] {
            let schema = schema(dir.path(), Some(fb));
            assert!(
                StaticFilesConfig::from_schema("t", &schema).is_err(),
                "{fb}"
            );
        }
    }

    /// Regression (fix round 1): a hidden file reached through an ordinary name (a link
    /// `g -> .git`) was taken by the resolver for "nothing here", so with a `fallback` the
    /// SPA shell answered; and on a case-insensitive filesystem (APFS) `config.php.\u{17f}wp`
    /// (U+017F, which folds to `s`) opened `config.php.swp` and served it. Both are a
    /// plain 404, never the fallback.
    #[tokio::test]
    #[cfg(unix)]
    async fn a_hidden_file_reached_by_a_link_or_case_folding_is_404_with_no_fallback() {
        let dir = leaky_root();
        std::os::unix::fs::symlink(dir.path().join(".git"), dir.path().join("g")).unwrap();
        for fallback in [None, Some("index.html")] {
            let h = StaticFilesHandler::new(config(dir.path(), fallback));
            for path in [
                "/g/config",
                "/g/",
                "/g",
                "/config.php.\u{17f}wp",
                "/config.php.\u{17f}WP",
            ] {
                let r = h.run(&request(Method::GET, path)).await;
                assert_eq!(r.status(), StatusCode::NOT_FOUND, "{path} {fallback:?}");
                assert!(body(r).await.is_empty(), "{path} {fallback:?}");
            }
        }
    }

    /// Regression (fix round 2, R10): the resolver checked a canonical path, then opened it
    /// again by path, following links again. A writer inside the root swapping `x` between
    /// a regular file and a link to a secret outside the root got the secret back within
    /// a few dozen requests. Links below the root are never followed now, so the secret
    /// never appears, however the swap interleaves.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[cfg(unix)]
    async fn a_file_swapped_with_a_link_to_a_secret_never_serves_the_secret() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        let top = tempdir();
        let www = top.path().join("www");
        std::fs::create_dir(&www).unwrap();
        let secret = top.path().join("secret.txt");
        std::fs::write(&secret, b"TOPSECRET").unwrap();
        std::fs::write(www.join("x"), b"public").unwrap();
        let h = StaticFilesHandler::new(config(&www, Some("index.html")));
        let stop = Arc::new(AtomicBool::new(false));
        let swapper = {
            let (stop, www, secret) = (stop.clone(), www.clone(), secret.clone());
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let _ = std::fs::write(www.join("tmpf"), b"public");
                    let _ = std::fs::rename(www.join("tmpf"), www.join("x"));
                    let _ = std::os::unix::fs::symlink(&secret, www.join("tmpl"));
                    let _ = std::fs::rename(www.join("tmpl"), www.join("x"));
                }
            })
        };
        let mut served = 0;
        for _ in 0..3000 {
            let r = h.run(&request(Method::GET, "/x")).await;
            let ok = r.status() == StatusCode::OK;
            let b = body(r).await;
            if b.windows(9).any(|w| w == b"TOPSECRET") {
                stop.store(true, Ordering::Relaxed);
                swapper.join().unwrap();
                panic!("the secret outside the root was served");
            }
            served += usize::from(ok);
        }
        stop.store(true, Ordering::Relaxed);
        swapper.join().unwrap();
        assert!(served > 0, "the regular file was never served");
    }

    /// R10: a link inside the root is a 404 with no fallback, even when it leads to a file
    /// or directory inside the root.
    #[tokio::test]
    #[cfg(unix)]
    async fn a_link_inside_the_root_is_404_even_to_a_file_inside_it() {
        let dir = tempdir();
        let p = dir.path();
        std::fs::write(p.join("ok.txt"), b"fine").unwrap();
        std::fs::write(p.join("index.html"), b"shell").unwrap();
        std::fs::create_dir(p.join("sub")).unwrap();
        std::fs::write(p.join("sub/a.txt"), b"a").unwrap();
        std::os::unix::fs::symlink(p.join("ok.txt"), p.join("alias.txt")).unwrap();
        std::os::unix::fs::symlink("sub", p.join("d")).unwrap();
        for fallback in [None, Some("index.html")] {
            let h = StaticFilesHandler::new(config(p, fallback));
            for path in ["/alias.txt", "/d/a.txt", "/d/", "/d"] {
                let r = h.run(&request(Method::GET, path)).await;
                assert_eq!(r.status(), StatusCode::NOT_FOUND, "{path} {fallback:?}");
            }
            let r = h.run(&request(Method::GET, "/sub/a.txt")).await;
            assert_eq!(r.status(), StatusCode::OK);
        }
    }

    /// R10: a FIFO (or anything not a regular file or directory) in the root is a 404 with
    /// no fallback, and opening it does not block a worker waiting for a writer.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[cfg(unix)]
    async fn a_fifo_in_the_root_is_404_and_does_not_block() {
        let dir = tempdir();
        std::fs::write(dir.path().join("index.html"), b"shell").unwrap();
        let made = std::process::Command::new("mkfifo")
            .arg(dir.path().join("pipe.txt"))
            .status()
            .unwrap();
        assert!(made.success());
        for fallback in [None, Some("index.html")] {
            let h = StaticFilesHandler::new(config(dir.path(), fallback));
            let r = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                h.run(&request(Method::GET, "/pipe.txt")),
            )
            .await
            .expect("a FIFO in the root blocked the request");
            assert_eq!(r.status(), StatusCode::NOT_FOUND, "{fallback:?}");
        }
    }

    /// R10: the size cap holds on the bytes read, not only on the size `fstat` gave, so a
    /// file that grows while it is read is refused rather than read past the cap.
    #[test]
    fn a_read_past_the_cap_is_refused() {
        use std::io::Read;
        // Whatever length the caller expects: right, too small or too large.
        for expected in [0, 3, 16, 17, u64::MAX] {
            assert_eq!(
                read_capped(&b"abc"[..], expected, 16).unwrap(),
                Some(b"abc".to_vec())
            );
            assert_eq!(
                read_capped(&[7u8; 16][..], expected, 16).unwrap(),
                Some(vec![7; 16])
            );
            assert_eq!(
                read_capped(std::io::repeat(7).take(17), expected, 16).unwrap(),
                None
            );
            assert_eq!(
                read_capped(std::io::repeat(7).take(1000), expected, 16).unwrap(),
                None
            );
            assert_eq!(read_capped(std::io::repeat(7), expected, 16).unwrap(), None);
        }
    }

    // Regression caught (attacker): the buffer grows by doubling, so a file of exactly
    // the cap is left in an allocation of twice the cap, held for as long as the body is
    // queued: twice the 1 MiB `largest_body` states to the admission accounting.
    #[test]
    fn a_read_holds_no_more_than_the_length_it_was_told() {
        use std::io::Read;
        let cap = MAX_FILE_LEN;
        let body = read_capped(std::io::repeat(7).take(cap), cap, cap)
            .unwrap()
            .unwrap();
        assert_eq!(body.len() as u64, cap);
        assert_eq!(body.capacity() as u64, cap, "a file at the cap");
        for len in [0u64, 1, 31, 32, 33, 4096, 100_000] {
            let body = read_capped(std::io::repeat(7).take(len), len, cap)
                .unwrap()
                .unwrap();
            assert_eq!((body.len() as u64, body.capacity() as u64), (len, len));
        }
        // A length over the cap (never passed today) is not trusted for the allocation.
        let body = read_capped(&b"abc"[..], u64::MAX, 16).unwrap().unwrap();
        assert!(body.capacity() <= 16, "{}", body.capacity());
        // A file that is not the length told is still read whole, within the cap, for
        // the caller to refuse; the allocation stays within the cap plus the one byte
        // that shows it went over.
        let body = read_capped(std::io::repeat(7).take(cap), 5, cap)
            .unwrap()
            .unwrap();
        assert_eq!(body.len() as u64, cap);
        assert!(body.capacity() as u64 <= 2 * cap);
        // Through the handler: the body of a file at the cap is one allocation of the cap.
        let dir = tempdir();
        let f = std::fs::File::create(dir.path().join("cap.bin")).unwrap();
        f.set_len(cap).unwrap();
        let (file, meta) = match open_beneath(
            &rustix::fs::open(
                dir.path(),
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .unwrap(),
            "cap.bin",
        ) {
            Opened::File(file, meta) => (file, meta),
            _ => panic!("not opened"),
        };
        let body = read_stable(&file, &meta).ok().flatten().unwrap();
        assert_eq!((body.len() as u64, body.capacity() as u64), (cap, cap));
    }

    /// Fix round 2: a request segment holding a Unicode default-ignorable code point (a
    /// zero-width non-joiner, say) is a 404 with no fallback: a casefolding filesystem on an
    /// older Linux kernel ignores them, so `a.ba\u{200c}k` could open `a.bak`.
    #[tokio::test]
    async fn a_default_ignorable_code_point_in_the_path_is_404_with_no_fallback() {
        let dir = leaky_root();
        for fallback in [None, Some("index.html")] {
            let h = StaticFilesHandler::new(config(dir.path(), fallback));
            for path in [
                "/config.php.ba\u{200c}k",
                "/ok\u{200b}.txt",
                "/ok.txt\u{feff}",
                "/\u{ad}ok.txt",
                "/ok.txt\u{e0001}",
                "/ok.txt\u{1d173}",
            ] {
                let r = h.run(&request(Method::GET, path)).await;
                assert_eq!(r.status(), StatusCode::NOT_FOUND, "{path:?} {fallback:?}");
            }
        }
        let schema = schema(dir.path(), Some("index\u{200b}.html"));
        assert!(StaticFilesConfig::from_schema("t", &schema).is_err());
        for c in [
            'a',
            '\u{e9}',
            '\u{200a}',
            '\u{2010}',
            '\u{fe10}',
            '\u{e1000}',
        ] {
            assert!(!is_default_ignorable(c), "{c:?}");
        }
    }

    /// R10: a root that is itself a link (a release `current` link) is followed once, when
    /// the handler is built; switching the link later changes nothing until a reload
    /// builds the handler again.
    #[tokio::test]
    #[cfg(unix)]
    async fn a_linked_root_is_resolved_once_when_built() {
        let top = tempdir();
        for (release, text) in [("r1", "one"), ("r2", "two")] {
            std::fs::create_dir(top.path().join(release)).unwrap();
            std::fs::write(top.path().join(release).join("v.txt"), text).unwrap();
        }
        let current = top.path().join("current");
        std::os::unix::fs::symlink("r1", &current).unwrap();
        let h = StaticFilesHandler::new(config(&current, None));
        std::os::unix::fs::symlink("r2", top.path().join("next")).unwrap();
        std::fs::rename(top.path().join("next"), &current).unwrap();
        let r = h.run(&request(Method::GET, "/v.txt")).await;
        assert_eq!(body(r).await, b"one");
        let rebuilt = StaticFilesHandler::new(config(&current, None));
        let r = rebuilt.run(&request(Method::GET, "/v.txt")).await;
        assert_eq!(body(r).await, b"two");
    }

    /// R10: a path that goes on beneath a regular file (`ENOTDIR`) is a 404 with no
    /// fallback.
    #[tokio::test]
    async fn a_path_beneath_a_file_is_404_with_no_fallback() {
        let dir = tempdir();
        std::fs::write(dir.path().join("index.html"), b"shell").unwrap();
        std::fs::write(dir.path().join("f.txt"), b"f").unwrap();
        let h = StaticFilesHandler::new(config(dir.path(), Some("index.html")));
        let r = h.run(&request(Method::GET, "/f.txt/more")).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }

    /// Audit F3: a directory whose name holds a byte a header may not (a space, a
    /// non-ASCII letter) was answered 301 with no `Location` at all, since the decoded
    /// path went into the header as it was. The redirect percent-encodes it, `%` itself
    /// included.
    #[tokio::test]
    async fn a_directory_redirect_percent_encodes_the_path() {
        let dir = tempdir();
        for d in ["sub dir", "caf\u{e9}", "100%", "a;b"] {
            std::fs::create_dir(dir.path().join(d)).unwrap();
        }
        let h = StaticFilesHandler::new(config(dir.path(), None));
        for (path, location) in [
            ("/sub dir", "/sub%20dir/"),
            ("/caf\u{e9}", "/caf%C3%A9/"),
            ("/100%", "/100%25/"),
            // A literal `;` stays literal: `%3B` is refused (R6).
            ("/a;b", "/a;b/"),
        ] {
            let r = h.run(&request(Method::GET, path)).await;
            assert_eq!(r.status(), StatusCode::MOVED_PERMANENTLY, "{path}");
            assert_eq!(
                r.headers().get(LOCATION).map(|v| v.as_bytes()),
                Some(location.as_bytes()),
                "{path}"
            );
        }
    }

    /// Audit F3: the directory redirect dropped the query string, so `/docs?page=2` landed
    /// on `/docs/` without it.
    #[tokio::test]
    async fn a_directory_redirect_keeps_the_query() {
        let dir = tempdir();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        let h = StaticFilesHandler::new(config(dir.path(), None));
        let r = h
            .run(&request(Method::GET, "/sub").with_query(Some("a=1&b=%20".to_owned())))
            .await;
        assert_eq!(r.status(), StatusCode::MOVED_PERMANENTLY);
        assert_eq!(r.headers().get(LOCATION).unwrap(), "/sub/?a=1&b=%20");
    }

    /// Audit F3: the redirect is a same-origin path starting with exactly one `/`, never
    /// `//host` or `/\host` (which browsers take for another host), whatever the path.
    #[test]
    fn a_directory_location_is_always_a_same_origin_path() {
        for (path, query, location) in [
            ("/sub", None, "/sub/"),
            ("//evil.example", None, "/evil.example/"),
            ("///evil.example/x", None, "/evil.example/x/"),
            ("/\\evil.example", None, "/%5Cevil.example/"),
            ("/a", Some("q=\u{e9} x"), "/a/?q=%C3%A9%20x"),
            ("/a", Some(""), "/a/"),
        ] {
            let got = directory_location(path, query);
            assert_eq!(got, location, "{path:?} {query:?}");
            assert!(got.starts_with('/') && !got.starts_with("//"), "{got}");
            assert!(HeaderValue::from_str(&got).is_ok(), "{got}");
        }
    }

    /// Audit F3: `/file/` where `file` is a regular file served the file, so one file
    /// answered at two URLs (and relative links in it resolved against the wrong base).
    /// A trailing `/` on a file is a 404 that never falls back.
    #[tokio::test]
    async fn a_file_with_a_trailing_slash_is_404_with_no_fallback() {
        let dir = tempdir();
        std::fs::write(dir.path().join("index.html"), b"shell").unwrap();
        std::fs::write(dir.path().join("f.txt"), b"f").unwrap();
        let h = StaticFilesHandler::new(config(dir.path(), Some("index.html")));
        let r = h.run(&request(Method::GET, "/f.txt/")).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        let r = h.run(&request(Method::GET, "/f.txt")).await;
        assert_eq!(body(r).await, b"f");
    }

    /// Fix round 3: the blocking open and read is not cancelled when the runner's time
    /// limit fires, so on a hung filesystem abandoned reads freed their slot and could
    /// pile up past the in-flight cap. The slot now stays taken until the blocking work
    /// ends: with one slot, a call after a timed-out one is refused as busy, without
    /// starting more blocking work, until the held read finishes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_timed_out_read_keeps_its_slot_until_it_ends() {
        use crate::{Failure, Runner};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex, mpsc};
        use std::time::Duration;
        let dir = tempdir();
        std::fs::write(dir.path().join("a.txt"), b"a").unwrap();
        // Held until `release` is dropped: `recv` then returns at once, now and after.
        let (release, gate) = mpsc::channel::<()>();
        let gate = Arc::new(Mutex::new(gate));
        let started = Arc::new(AtomicUsize::new(0));
        let mut handler = StaticFilesHandler::new(config(dir.path(), None));
        handler.before_open = Some({
            let (gate, started) = (gate.clone(), started.clone());
            Arc::new(move || {
                started.fetch_add(1, Ordering::SeqCst);
                let _ = gate.lock().map(|g| g.recv());
            })
        });
        let handler: Arc<dyn Handler> = Arc::new(handler);
        let runner = Runner::new(1, Duration::from_millis(100));
        let got = runner
            .run(handler.clone(), request(Method::GET, "/a.txt"))
            .await;
        assert_eq!(got.map(drop), Err(Failure::Timeout));
        // Time for the runtime to drop the aborted call's future, which used to free the
        // slot while the blocking read went on.
        tokio::time::sleep(Duration::from_millis(300)).await;
        for _ in 0..5 {
            let got = runner
                .run(handler.clone(), request(Method::GET, "/a.txt"))
                .await;
            assert_eq!(got.map(drop), Err(Failure::Busy));
        }
        assert_eq!(
            started.load(Ordering::SeqCst),
            1,
            "more blocking work started"
        );
        drop(release);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            match runner
                .run(handler.clone(), request(Method::GET, "/a.txt"))
                .await
            {
                Ok(r) => {
                    assert_eq!(r.status(), StatusCode::OK);
                    break;
                }
                Err(Failure::Busy) if std::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(e) => panic!("{e:?}"),
            }
        }
    }

    /// Fix round 3: the root was resolved, then opened again by that path, so a swap in
    /// between could open a directory other than the one the config check judged. The
    /// handle is now compared with the resolved path, device and inode, and a mismatch is
    /// refused.
    #[test]
    fn the_root_handle_must_be_the_resolved_root() {
        let (a, b) = (tempdir(), tempdir());
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let held = rustix::fs::open(a.path(), flags, Mode::empty()).unwrap();
        let real = |p: &Path| std::fs::canonicalize(p).unwrap();
        assert!(same_directory(&held, &real(a.path())).unwrap());
        assert!(!same_directory(&held, &real(b.path())).unwrap());
        assert!(same_directory(&held, &a.path().join("missing")).is_err());
    }

    /// The error text for a config that must be refused, or a panic if it built.
    fn refused(s: &StaticFiles) -> String {
        StaticFilesConfig::from_schema("t", s).expect_err("must be refused")
    }

    // Regression caught: an `index` entry naming a dotfile or a path (`.env`, `a/b`) is
    // accepted, so a directory request could serve a hidden or nested file.
    #[test]
    fn index_entry_that_is_hidden_or_has_a_slash_is_refused() {
        let dir = tempdir();
        for bad in [".env", "a/b", "/x", "x.bak", "", "a\u{200b}b", "a\0b"] {
            let mut s = schema(dir.path(), None);
            s.index = vec![bad.to_owned()];
            assert!(refused(&s).contains("index"), "{bad:?}");
        }
        for bad in [Vec::new(), vec!["a.html".to_owned(); 9]] {
            let mut s = schema(dir.path(), None);
            s.index = bad;
            assert!(refused(&s).contains("index"));
        }
        let mut s = schema(dir.path(), None);
        s.index = vec!["home.html".to_owned(), "index.htm".to_owned()];
        assert!(StaticFilesConfig::from_schema("t", &s).is_ok());
    }

    // Regression caught: a `try_files` entry with a placeholder other than `{path}` (or a
    // second one) is accepted, so a later task would expand request data into a template.
    #[test]
    fn try_files_entry_with_unknown_placeholder_is_refused() {
        let dir = tempdir();
        for bad in [
            "{host}.html",
            "{path}{path}",
            "x{path}",
            "{path}{",
            "{path}}",
            "html",
            "",
        ] {
            let mut s = schema(dir.path(), None);
            s.try_files = vec![bad.to_owned()];
            assert!(refused(&s).contains("try_files"), "{bad:?}");
        }
        let mut s = schema(dir.path(), None);
        s.try_files = vec!["{path}".to_owned(); 9];
        assert!(refused(&s).contains("try_files"));
        let mut s = schema(dir.path(), None);
        s.try_files = vec![
            "{path}".to_owned(),
            "{path}.html".to_owned(),
            "{path}/index.html".to_owned(),
        ];
        assert!(StaticFilesConfig::from_schema("t", &s).is_ok());
    }

    // Regression caught: `..`, a leading `//`, a long suffix or a character outside
    // `[A-Za-z0-9._/-]` in a `try_files` suffix is accepted.
    #[test]
    fn try_files_entry_with_dotdot_is_refused() {
        let dir = tempdir();
        let long = format!("{{path}}{}", "a".repeat(33));
        for bad in [
            "{path}/../x",
            "{path}..",
            "{path}//x",
            "{path}.html?x",
            "{path} x",
            "{path}\\x",
            long.as_str(),
        ] {
            let mut s = schema(dir.path(), None);
            s.try_files = vec![bad.to_owned()];
            assert!(refused(&s).contains("try_files"), "{bad:?}");
        }
        let ok = format!("{{path}}{}", "a".repeat(32));
        let mut s = schema(dir.path(), None);
        s.try_files = vec![ok];
        assert!(StaticFilesConfig::from_schema("t", &s).is_ok());
    }

    // Regression caught: an `error_pages` key other than 404, 405 or 500 is accepted.
    #[test]
    fn error_page_key_outside_404_405_500_is_refused() {
        let dir = tempdir();
        std::fs::write(dir.path().join("e.html"), "e").unwrap();
        for key in [200u16, 403, 502, 0] {
            let mut s = schema(dir.path(), None);
            s.error_pages.insert(key, "e.html".to_owned());
            assert!(refused(&s).contains("error_pages"), "{key}");
        }
        let mut s = schema(dir.path(), None);
        for key in [404u16, 405, 500] {
            s.error_pages.insert(key, "e.html".to_owned());
        }
        assert!(StaticFilesConfig::from_schema("t", &s).is_ok());
    }

    // Regression caught: an error page value that is not a plain relative path (empty,
    // absolute, NUL, `.` or `..` segment, hidden or backup name, invisible character) is
    // accepted. `e.html` and a real `d` exist, so `d/../e.html` would open if the `..`
    // check were dropped; each case is asserted on the syntactic message, which the
    // build-time open check never produces.
    #[test]
    fn error_page_value_that_is_not_a_plain_relative_path_is_refused() {
        let dir = tempdir();
        let p = dir.path();
        std::fs::create_dir(p.join("d")).unwrap();
        std::fs::create_dir(p.join("d/.git")).unwrap();
        for f in ["e.html", ".env", "e.html~", "d/.git/x", "a\u{200b}b.html"] {
            std::fs::write(p.join(f), "x").unwrap();
        }
        for bad in [
            "",
            "/e.html",
            "d/../e.html",
            "../e.html",
            "./e.html",
            "e.html\0",
            "a\u{200b}b.html",
            ".env",
            "d/.git/x",
            "e.html~",
        ] {
            let mut s = schema(p, None);
            s.error_pages.insert(404, bad.to_owned());
            let e = refused(&s);
            assert!(e.contains("plain relative path"), "{bad:?}: {e}");
        }
    }

    // Regression caught: an error page that is missing, a directory, a link or a FIFO is
    // accepted at build and fails only at request time (a FIFO must not block the build);
    // one over MAX_FILE_LEN is accepted.
    #[test]
    fn error_page_that_is_missing_or_not_a_regular_file_is_refused_at_build() {
        let dir = tempdir();
        let p = dir.path();
        std::fs::create_dir(p.join("d")).unwrap();
        std::os::unix::fs::symlink("/etc/hosts", p.join("link.html")).unwrap();
        let made = std::process::Command::new("mkfifo")
            .arg(p.join("fifo.html"))
            .status()
            .unwrap();
        assert!(made.success());
        for bad in ["missing.html", "d", "link.html", "fifo.html"] {
            let mut s = schema(p, None);
            s.error_pages.insert(404, bad.to_owned());
            let e = refused(&s);
            assert!(e.contains("missing or not a regular file"), "{bad:?}: {e}");
        }
        let big = std::fs::File::create(p.join("big.html")).unwrap();
        big.set_len(MAX_FILE_LEN + 1).unwrap();
        let mut s = schema(p, None);
        s.error_pages.insert(404, "big.html".to_owned());
        assert!(refused(&s).contains("larger than"));
    }

    // Regression caught: a limit is off by one, so a config exactly at the maximum is
    // refused.
    #[test]
    fn configs_at_the_documented_maximum_are_accepted() {
        let dir = tempdir();
        let mut s = schema(dir.path(), None);
        s.index = (0..8).map(|i| format!("i{i}.html")).collect();
        s.try_files = vec!["{path}".to_owned(); 8];
        s.deny = (0..16).map(|i| format!("d{i}")).collect();
        s.deny[0] = "a".repeat(32);
        assert!(StaticFilesConfig::from_schema("t", &s).is_ok());
    }

    // Regression caught: a repeated `precompressed` entry is accepted.
    #[test]
    fn precompressed_duplicate_is_refused() {
        use anvil_config::schema::Precompressed::{Br, Gz};
        let dir = tempdir();
        let mut s = schema(dir.path(), None);
        s.precompressed = vec![Br, Gz, Br];
        let e = refused(&s);
        assert!(e.contains("precompressed") && e.contains("\"br\""), "{e}");
        s.precompressed = vec![Br, Gz];
        assert!(StaticFilesConfig::from_schema("t", &s).is_ok());
    }

    // Regression caught: a `deny` entry holding a slash (or other character outside
    // `[A-Za-z0-9._~-]`, or too long, or too many) is accepted.
    #[test]
    fn deny_entry_with_a_slash_is_refused() {
        let dir = tempdir();
        for bad in ["a/b", "/x", "", "a b", "a*", &"a".repeat(33)] {
            let mut s = schema(dir.path(), None);
            s.deny = vec![bad.to_owned()];
            assert!(refused(&s).contains("deny"), "{bad:?}");
        }
        let mut s = schema(dir.path(), None);
        s.deny = vec!["x".to_owned(); 17];
        assert!(refused(&s).contains("deny"));
        s.deny = vec![".map".to_owned(), "~".to_owned()];
        assert!(StaticFilesConfig::from_schema("t", &s).is_ok());
    }

    // Regression caught: the default `index` changed, so an old two-key config stops
    // serving `index.html` for `/`.
    #[tokio::test]
    async fn defaults_keep_todays_behaviour() {
        let dir = tempdir();
        std::fs::write(dir.path().join("index.html"), "home").unwrap();
        // The parsed two-key default is pinned in anvil-config's tests/data.rs.
        let h = StaticFilesHandler::new(config(dir.path(), None));
        let r = h.run(&request(Method::GET, "/")).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(body(r).await, b"home");
    }

    fn conditional(
        method: Method,
        path: &str,
        headers: &[(http::HeaderName, &str)],
    ) -> HandlerRequest {
        let mut map = HeaderMap::new();
        for (k, v) in headers {
            map.append(k.clone(), HeaderValue::from_str(v).unwrap());
        }
        HandlerRequest::new(
            method,
            path.to_owned(),
            map,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        )
    }

    /// A root holding `a.txt` with a fixed mtime, and the handler over it.
    fn validated() -> (TempDir, StaticFilesHandler) {
        let dir = tempdir();
        let path = dir.path().join("a.txt");
        std::fs::write(&path, b"hello").unwrap();
        set_mtime(&path, 1_000_000_000);
        let h = StaticFilesHandler::new(config(dir.path(), None));
        (dir, h)
    }

    fn set_mtime(path: &Path, secs: u64) {
        std::fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(UNIX_EPOCH + std::time::Duration::from_secs(secs))
            .unwrap();
    }

    fn header(r: &Response, name: http::HeaderName) -> String {
        r.headers().get(name).unwrap().to_str().unwrap().to_owned()
    }

    #[tokio::test]
    async fn a_200_carries_a_weak_etag_and_last_modified() {
        let (_dir, h) = validated();
        let r = h.run(&request(Method::GET, "/a.txt")).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(header(&r, ETAG), "W/\"5-de0b6b3a7640000\"");
        assert_eq!(header(&r, LAST_MODIFIED), "Sun, 09 Sep 2001 01:46:40 GMT");
    }

    // Regression caught: the handler ignores `If-None-Match`, so a client holding the
    // current copy is sent the whole body again.
    #[tokio::test]
    async fn a_matching_etag_answers_304_with_validators_and_no_body() {
        let (_dir, h) = validated();
        let etag = header(&h.run(&request(Method::GET, "/a.txt")).await, ETAG);
        for method in [Method::GET, Method::HEAD] {
            let r = h
                .run(&conditional(method, "/a.txt", &[(IF_NONE_MATCH, &etag)]))
                .await;
            assert_eq!(r.status(), StatusCode::NOT_MODIFIED);
            assert_eq!(header(&r, ETAG), etag);
            assert!(body(r).await.is_empty());
        }
    }

    // Regression caught: a 304 built without the validators (a cache then cannot refresh
    // its stored copy), or with a body. Covers the conditional shapes: `*`, a list of weak
    // and strong tags, a date, a future date, both validators, a garbage date.
    #[tokio::test]
    async fn not_modified_carries_etag_and_last_modified() {
        let (_dir, h) = validated();
        let r = h.run(&request(Method::GET, "/a.txt")).await;
        let (etag, date) = (header(&r, ETAG), header(&r, LAST_MODIFIED));
        let list = format!("\"zzz\", {etag}");
        let strong = etag.trim_start_matches("W/").to_owned();
        let future = "Fri, 01 Jan 2100 00:00:00 GMT";
        for (inm, ims, want) in [
            (Some("*"), None, StatusCode::NOT_MODIFIED),
            (Some(list.as_str()), None, StatusCode::NOT_MODIFIED),
            (Some(strong.as_str()), None, StatusCode::NOT_MODIFIED),
            (Some("\"other\""), None, StatusCode::OK),
            (None, Some(date.as_str()), StatusCode::NOT_MODIFIED),
            (None, Some(future), StatusCode::NOT_MODIFIED),
            (None, Some("Sat, 01 Jan 2000 00:00:00 GMT"), StatusCode::OK),
            (None, Some("not a date"), StatusCode::OK),
            // Both present: `If-None-Match` decides, the date is not consulted.
            (Some("\"other\""), Some(date.as_str()), StatusCode::OK),
            (
                Some(etag.as_str()),
                Some("not a date"),
                StatusCode::NOT_MODIFIED,
            ),
        ] {
            let mut hs = Vec::new();
            if let Some(v) = inm {
                hs.push((IF_NONE_MATCH, v));
            }
            if let Some(v) = ims {
                hs.push((IF_MODIFIED_SINCE, v));
            }
            let r = h.run(&conditional(Method::GET, "/a.txt", &hs)).await;
            assert_eq!(r.status(), want, "{inm:?} {ims:?}");
            if want == StatusCode::NOT_MODIFIED {
                assert!(r.headers().get(CONTENT_TYPE).is_none(), "{inm:?} {ims:?}");
            }
            assert_eq!(header(&r, ETAG), etag, "{inm:?} {ims:?}");
            assert_eq!(header(&r, LAST_MODIFIED), date, "{inm:?} {ims:?}");
            let b = body(r).await;
            assert_eq!(b.is_empty(), want == StatusCode::NOT_MODIFIED);
        }
    }

    // Regression caught: a changed file is answered 304 because the validators are not
    // taken from the file as it is now (a cached etag, or only the length compared).
    #[tokio::test]
    async fn a_changed_file_never_answers_304() {
        let (dir, h) = validated();
        let r = h.run(&request(Method::GET, "/a.txt")).await;
        let (etag, date) = (header(&r, ETAG), header(&r, LAST_MODIFIED));
        // Same length, newer mtime.
        let path = dir.path().join("a.txt");
        std::fs::write(&path, b"HELLO").unwrap();
        set_mtime(&path, 1_000_000_100);
        for hs in [
            vec![(IF_NONE_MATCH, etag.as_str())],
            vec![(IF_MODIFIED_SINCE, date.as_str())],
            vec![
                (IF_NONE_MATCH, etag.as_str()),
                (IF_MODIFIED_SINCE, date.as_str()),
            ],
        ] {
            let r = h.run(&conditional(Method::GET, "/a.txt", &hs)).await;
            assert_eq!(r.status(), StatusCode::OK, "{hs:?}");
            assert_ne!(header(&r, ETAG), etag);
            assert_eq!(body(r).await, b"HELLO");
        }
        // Longer, same mtime: only the etag tells.
        std::fs::write(&path, b"HELLO!").unwrap();
        set_mtime(&path, 1_000_000_000);
        let r = h
            .run(&conditional(
                Method::GET,
                "/a.txt",
                &[(IF_NONE_MATCH, &etag)],
            ))
            .await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(body(r).await, b"HELLO!");
    }

    #[tokio::test]
    async fn head_and_get_carry_the_same_validators() {
        let (_dir, h) = validated();
        let g = h.run(&request(Method::GET, "/a.txt")).await;
        let hd = h.run(&request(Method::HEAD, "/a.txt")).await;
        assert_eq!(hd.status(), StatusCode::OK);
        for name in [ETAG, LAST_MODIFIED, CONTENT_TYPE] {
            assert_eq!(header(&g, name.clone()), header(&hd, name));
        }
        assert!(body(hd).await.is_empty());
    }

    #[tokio::test]
    async fn conditionals_do_not_turn_a_method_error_into_304() {
        let (_dir, h) = validated();
        let r = h
            .run(&conditional(
                Method::POST,
                "/a.txt",
                &[(IF_NONE_MATCH, "*")],
            ))
            .await;
        assert_eq!(r.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    // Regression caught: the cap check moves after the conditional, so a too-big file
    // answers 304 (or HEAD answers 200) where GET answers 500.
    #[tokio::test]
    async fn a_file_over_the_cap_is_still_a_server_error_for_conditional_and_head_requests() {
        let dir = tempdir();
        let f = std::fs::File::create(dir.path().join("big.bin")).unwrap();
        f.set_len(MAX_FILE_LEN + 1).unwrap();
        let h = StaticFilesHandler::new(config(dir.path(), None));
        for (method, hs) in [
            (Method::HEAD, vec![]),
            (Method::GET, vec![(IF_NONE_MATCH, "*")]),
            (Method::HEAD, vec![(IF_NONE_MATCH, "*")]),
            (
                Method::GET,
                vec![(IF_MODIFIED_SINCE, "Fri, 01 Jan 2100 00:00:00 GMT")],
            ),
        ] {
            let r = h.run(&conditional(method.clone(), "/big.bin", &hs)).await;
            assert_eq!(
                r.status(),
                StatusCode::INTERNAL_SERVER_ERROR,
                "{method} {hs:?}"
            );
            assert!(body(r).await.is_empty());
        }
    }

    // Regression caught: `http_date` panics for a time before 1970 or after year 9999
    // (httpdate 1.0.3), so such a file answered 500 on every GET and HEAD, and an SPA
    // fallback with such an mtime made every missing path a panic.
    #[tokio::test]
    async fn an_mtime_outside_the_http_date_range_still_serves_without_last_modified() {
        let dir = tempdir();
        std::fs::write(dir.path().join("index.html"), b"shell").unwrap();
        let h = StaticFilesHandler::new(config(dir.path(), Some("index.html")));
        let before_1970 = UNIX_EPOCH - std::time::Duration::from_secs(1_000_000_000);
        let after_9999 = UNIX_EPOCH + std::time::Duration::from_secs(253_402_300_800 + 86_400);
        for (name, mtime) in [("old.txt", before_1970), ("far.txt", after_9999)] {
            let path = dir.path().join(name);
            std::fs::write(&path, b"x").unwrap();
            let f = std::fs::File::options().write(true).open(&path).unwrap();
            if f.set_modified(mtime).is_err()
                || std::fs::metadata(&path).unwrap().modified().unwrap() != mtime
            {
                // The filesystem cannot hold this time: nothing to test here.
                continue;
            }
            let url = format!("/{name}");
            for method in [Method::GET, Method::HEAD] {
                let r = h.run(&request(method, &url)).await;
                assert_eq!(r.status(), StatusCode::OK, "{name}");
                assert!(r.headers().get(LAST_MODIFIED).is_none(), "{name}");
                let etag = header(&r, ETAG);
                let r = h
                    .run(&conditional(Method::GET, &url, &[(IF_NONE_MATCH, &etag)]))
                    .await;
                assert_eq!(r.status(), StatusCode::NOT_MODIFIED, "{name}");
                assert_eq!(header(&r, ETAG), etag);
                assert!(r.headers().get(LAST_MODIFIED).is_none(), "{name}");
            }
        }
        // As a fallback: every missing path is the shell, not a panic.
        let index = dir.path().join("index.html");
        let f = std::fs::File::options().write(true).open(&index).unwrap();
        if f.set_modified(before_1970).is_ok() {
            let r = h.run(&request(Method::GET, "/missing/route")).await;
            assert_eq!(r.status(), StatusCode::OK);
        }
    }

    // Regression caught: validators taken from a second `stat` of the path instead of the
    // open handle, so a file replaced between the open and the read is answered with the
    // new file's ETag and Last-Modified over the old file's bytes. Replacing by rename
    // unlinks the open file, which moves its change time where the clock is fine enough:
    // the answer is then the new file read again, else the old one. Never a mix.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_file_replaced_after_open_is_answered_from_one_handle_alone() {
        let dir = tempdir();
        let path = dir.path().join("a.txt");
        std::fs::write(&path, b"old bytes").unwrap();
        set_mtime(&path, 1_000_000_000);
        let mut h = StaticFilesHandler::new(config(dir.path(), None));
        let (_calls, seam) = steps(vec![Box::new({
            let (dir, path) = (dir.path().to_owned(), path.clone());
            move || {
                let new = dir.join("new.tmp");
                std::fs::write(&new, b"a different, longer replacement").unwrap();
                set_mtime(&new, 1_500_000_000);
                std::fs::rename(&new, &path).unwrap();
            }
        })]);
        h.after_open = Some(seam);
        let r = h.run(&request(Method::GET, "/a.txt")).await;
        assert_eq!(r.status(), StatusCode::OK);
        let (etag, date) = (header(&r, ETAG), header(&r, LAST_MODIFIED));
        let got = (etag.as_str(), date.as_str(), body(r).await);
        let old = (
            "W/\"9-de0b6b3a7640000\"",
            "Sun, 09 Sep 2001 01:46:40 GMT",
            b"old bytes".to_vec(),
        );
        let new = (
            "W/\"1f-14d1120d7b160000\"",
            "Fri, 14 Jul 2017 02:40:00 GMT",
            b"a different, longer replacement".to_vec(),
        );
        assert!(got == old || got == new, "{got:?}");
        // The replacement is what the next request sees.
        let r = h.run(&request(Method::GET, "/a.txt")).await;
        assert_eq!(body(r).await, b"a different, longer replacement");
    }

    fn ranged(method: Method, range: &str, more: &[(http::HeaderName, &str)]) -> HandlerRequest {
        let mut hs = vec![(RANGE, range)];
        hs.extend_from_slice(more);
        conditional(method, "/a.txt", &hs)
    }

    // Regression caught: the handler ignores `Range` and sends all of the file, so a
    // resuming download or a media seek re-fetches everything.
    #[tokio::test]
    async fn partial_answer_is_206_with_content_range_and_the_slice() {
        let (_dir, h) = validated();
        let full = h.run(&request(Method::GET, "/a.txt")).await;
        let (etag, date) = (header(&full, ETAG), header(&full, LAST_MODIFIED));
        for (range, want, cr) in [
            ("bytes=1-3", &b"ell"[..], "bytes 1-3/5"),
            ("bytes=3-", b"lo", "bytes 3-4/5"),
            ("bytes=-2", b"lo", "bytes 3-4/5"),
            ("bytes=0-0", b"h", "bytes 0-0/5"),
            ("bytes=2-99", b"llo", "bytes 2-4/5"),
            ("bytes=-99", b"hello", "bytes 0-4/5"),
        ] {
            let r = h.run(&ranged(Method::GET, range, &[])).await;
            assert_eq!(r.status(), StatusCode::PARTIAL_CONTENT, "{range}");
            assert_eq!(header(&r, CONTENT_RANGE), cr, "{range}");
            assert_eq!(header(&r, ETAG), etag);
            assert_eq!(header(&r, LAST_MODIFIED), date);
            assert_eq!(header(&r, CONTENT_TYPE), "text/plain; charset=utf-8");
            assert_eq!(header(&r, ACCEPT_RANGES), "bytes");
            assert_eq!(body(r).await, want, "{range}");
        }
    }

    #[tokio::test]
    async fn unsatisfiable_is_416_with_content_range_star_over_len() {
        let (_dir, h) = validated();
        for range in ["bytes=5-", "bytes=9-12", "bytes=-0"] {
            let r = h.run(&ranged(Method::GET, range, &[])).await;
            assert_eq!(r.status(), StatusCode::RANGE_NOT_SATISFIABLE, "{range}");
            assert_eq!(header(&r, CONTENT_RANGE), "bytes */5", "{range}");
            assert!(
                r.headers().get(ACCEPT_RANGES).is_none(),
                "{range}: the plan puts Accept-Ranges on 200 and 206 only"
            );
            assert!(body(r).await.is_empty());
        }
    }

    #[tokio::test]
    async fn an_empty_file_answers_416_to_any_range_and_200_to_none() {
        let dir = tempdir();
        std::fs::write(dir.path().join("a.txt"), b"").unwrap();
        let h = StaticFilesHandler::new(config(dir.path(), None));
        let r = h.run(&ranged(Method::GET, "bytes=0-", &[])).await;
        assert_eq!(r.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(header(&r, CONTENT_RANGE), "bytes */0");
        let r = h.run(&request(Method::GET, "/a.txt")).await;
        assert_eq!(r.status(), StatusCode::OK);
    }

    // Regression caught: a HEAD answer does not say how long the body it left out is, so
    // anvil can send no `Content-Length` (or sends 0); or a 304 or a GET states one.
    #[tokio::test]
    async fn a_head_answer_states_the_length_of_the_body_a_get_is_sent() {
        let stated = |r: &Response| r.extensions().get::<HeadLength>().copied();
        let (dir, h) = validated();
        let r = h.run(&request(Method::HEAD, "/a.txt")).await;
        assert_eq!(stated(&r), Some(HeadLength(5)));
        assert!(body(r).await.is_empty());
        let r = h.run(&request(Method::GET, "/a.txt")).await;
        assert_eq!(stated(&r), None, "a GET hands over the body itself");
        for method in [Method::GET, Method::HEAD] {
            let r = h
                .run(&conditional(method, "/a.txt", &[(IF_NONE_MATCH, "*")]))
                .await;
            assert_eq!(r.status(), StatusCode::NOT_MODIFIED);
            assert_eq!(stated(&r), None, "a 304 has no length");
        }
        // No page for this 404: nothing is known, nothing is stated.
        let r = h.run(&request(Method::HEAD, "/missing")).await;
        assert_eq!(stated(&r), None);
        std::fs::write(dir.path().join("a.txt"), b"").unwrap();
        let r = h.run(&request(Method::HEAD, "/a.txt")).await;
        assert_eq!(stated(&r), Some(HeadLength(0)), "an empty file");

        // A sidecar: its own length, not the original's.
        let dir = css_root();
        let h = sidecar_handler(dir.path(), &[Br, Zst, Gz]);
        let r = h.run(&accepting(Method::HEAD, "/a.css", "br")).await;
        assert_eq!(stated(&r), Some(HeadLength(CSS_BR.len() as u64)));
        let r = h.run(&request(Method::HEAD, "/a.css")).await;
        assert_ne!(stated(&r), Some(HeadLength(CSS_BR.len() as u64)));
        assert!(stated(&r).is_some());

        // An error page: the length its handle gave, though the page is not read.
        let dir = pages_root();
        let h = pages_handler(dir.path(), &[(404, "errors/404.html")], &[]);
        let r = h.run(&request(Method::HEAD, "/missing")).await;
        assert_eq!(stated(&r), Some(HeadLength(b"<h1>gone</h1>".len() as u64)));
        let r = h.run(&request(Method::GET, "/missing")).await;
        assert_eq!(stated(&r), None);
    }

    // Regression caught: a HEAD with `Range` is answered 206 or 416. RFC 9110 section
    // 14.2: `Range` is defined for GET only and must be ignored on any other method, so a
    // HEAD describes the whole file whatever range it names.
    #[tokio::test]
    async fn head_ignores_range() {
        let (_dir, h) = validated();
        for range in ["bytes=1-3", "bytes=7-", "bytes=-0", "bytes=0-0"] {
            let r = h.run(&ranged(Method::HEAD, range, &[])).await;
            assert_eq!(r.status(), StatusCode::OK, "{range}");
            assert!(r.headers().get(CONTENT_RANGE).is_none(), "{range}");
            assert_eq!(header(&r, ACCEPT_RANGES), "bytes", "{range}");
            assert_eq!(
                r.extensions().get::<HeadLength>(),
                Some(&HeadLength(5)),
                "{range}"
            );
            assert!(body(r).await.is_empty(), "{range}");
        }
        // The conditional still applies to a HEAD.
        let r = h
            .run(&ranged(Method::HEAD, "bytes=1-3", &[(IF_NONE_MATCH, "*")]))
            .await;
        assert_eq!(r.status(), StatusCode::NOT_MODIFIED);
        // GET is unchanged.
        let r = h.run(&ranged(Method::GET, "bytes=1-3", &[])).await;
        assert_eq!(r.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(header(&r, CONTENT_RANGE), "bytes 1-3/5");
        let r = h.run(&ranged(Method::GET, "bytes=7-", &[])).await;
        assert_eq!(r.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    }

    #[tokio::test]
    async fn accept_ranges_bytes_is_sent_on_200() {
        let (_dir, h) = validated();
        for method in [Method::GET, Method::HEAD] {
            let r = h.run(&request(method, "/a.txt")).await;
            assert_eq!(r.status(), StatusCode::OK);
            assert_eq!(header(&r, ACCEPT_RANGES), "bytes");
            assert!(r.headers().get(CONTENT_RANGE).is_none());
        }
    }

    // Regression caught: the cap check moves after the range logic, so a too-big file
    // answers 206 or 416 where GET answers 500: a half-state where a big file works for
    // some request shapes only.
    #[tokio::test]
    async fn range_on_a_file_over_the_cap_is_still_a_server_error() {
        let dir = tempdir();
        let f = std::fs::File::create(dir.path().join("a.txt")).unwrap();
        f.set_len(MAX_FILE_LEN + 1).unwrap();
        let h = StaticFilesHandler::new(config(dir.path(), None));
        for method in [Method::GET, Method::HEAD] {
            for range in ["bytes=0-9", "bytes=-5", "bytes=0-", "bytes=99999999-"] {
                let r = h.run(&ranged(method.clone(), range, &[])).await;
                assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR, "{range}");
                assert!(body(r).await.is_empty());
            }
        }
    }

    // Regression caught: a range the server cannot honor (two ranges, a bad unit, a
    // malformed spec) answered with an error or a multipart body instead of the plain 200.
    #[tokio::test]
    async fn a_range_it_will_not_honor_is_a_plain_200() {
        let (_dir, h) = validated();
        for range in [
            "bytes=0-1,3-4",
            "items=0-1",
            "bytes=4-1",
            "bytes=",
            "bytes=a-b",
        ] {
            let r = h.run(&ranged(Method::GET, range, &[])).await;
            assert_eq!(r.status(), StatusCode::OK, "{range}");
            assert!(r.headers().get(CONTENT_RANGE).is_none());
            assert_eq!(body(r).await, b"hello", "{range}");
        }
        let r = h
            .run(&conditional(
                Method::GET,
                "/a.txt",
                &[(RANGE, "bytes=0-1"), (RANGE, "bytes=2-3")],
            ))
            .await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(body(r).await, b"hello");
    }

    // Regression caught: a stale `If-Range` validator still gets a slice, which a client
    // then splices onto bytes of the older file.
    #[tokio::test]
    async fn if_range_decides_between_206_and_the_whole_file() {
        let (_dir, h) = validated();
        let r = h.run(&request(Method::GET, "/a.txt")).await;
        let (etag, date) = (header(&r, ETAG), header(&r, LAST_MODIFIED));
        for (v, status, want) in [
            // Strong comparison (RFC 9110 13.1.5): our tag is weak, so even it, returned
            // verbatim, gets the whole file.
            (etag.as_str(), StatusCode::OK, &b"hello"[..]),
            // A date is one second wide and cannot be compared strongly (RFC 9110
            // 13.1.5): even the file's own Last-Modified gets the whole file.
            (date.as_str(), StatusCode::OK, b"hello"),
            ("W/\"1-1\"", StatusCode::OK, b"hello"),
            ("Sun, 09 Sep 2001 01:46:41 GMT", StatusCode::OK, b"hello"),
            ("not a validator", StatusCode::OK, b"hello"),
        ] {
            let r = h
                .run(&ranged(Method::GET, "bytes=1-2", &[(IF_RANGE, v)]))
                .await;
            assert_eq!(r.status(), status, "{v}");
            assert_eq!(body(r).await, want, "{v}");
        }
    }

    // Regression caught: the range is evaluated before the conditional, so a client with
    // the current copy is sent bytes instead of 304 (RFC 9110 13.2.2: Range comes last).
    #[tokio::test]
    async fn a_current_copy_answers_304_even_with_a_range_and_a_stale_one_a_slice() {
        let (_dir, h) = validated();
        let r = h.run(&request(Method::GET, "/a.txt")).await;
        let (etag, date) = (header(&r, ETAG), header(&r, LAST_MODIFIED));
        for method in [Method::GET, Method::HEAD] {
            let r = h
                .run(&ranged(
                    method.clone(),
                    "bytes=1-2",
                    &[(IF_NONE_MATCH, &etag)],
                ))
                .await;
            assert_eq!(r.status(), StatusCode::NOT_MODIFIED, "{method}");
            assert!(r.headers().get(CONTENT_RANGE).is_none());
            assert_eq!(header(&r, ETAG), etag);
            assert!(body(r).await.is_empty());
            let r = h
                .run(&ranged(method, "bytes=1-2", &[(IF_MODIFIED_SINCE, &date)]))
                .await;
            assert_eq!(r.status(), StatusCode::NOT_MODIFIED);
        }
        // A conditional that does not match leaves the range to apply.
        let r = h
            .run(&ranged(
                Method::GET,
                "bytes=1-2",
                &[(IF_NONE_MATCH, "W/\"1-1\"")],
            ))
            .await;
        assert_eq!(r.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(body(r).await, b"el");
        // A range that cannot be satisfied does not hide a 304 either.
        let r = h
            .run(&ranged(Method::GET, "bytes=50-", &[(IF_NONE_MATCH, &etag)]))
            .await;
        assert_eq!(r.status(), StatusCode::NOT_MODIFIED);
    }

    /// A handler over `dir` with these `index` and `try_files` and the other keys at their
    /// defaults.
    fn lookup_handler(
        dir: &Path,
        fallback: Option<&str>,
        index: &[&str],
        try_files: &[&str],
    ) -> StaticFilesHandler {
        let mut s = schema(dir, fallback);
        s.index = index.iter().map(|s| (*s).to_owned()).collect();
        s.try_files = try_files.iter().map(|s| (*s).to_owned()).collect();
        StaticFilesHandler::new(StaticFilesConfig::from_schema("t", &s).unwrap())
    }

    async fn get(h: &StaticFilesHandler, path: &str) -> (StatusCode, Vec<u8>) {
        let r = h.run(&request(Method::GET, path)).await;
        (r.status(), body(r).await)
    }

    #[tokio::test]
    async fn index_list_tries_entries_in_order_for_a_directory() {
        let dir = tempdir();
        let p = dir.path();
        std::fs::create_dir_all(p.join("both")).unwrap();
        std::fs::create_dir_all(p.join("second")).unwrap();
        std::fs::create_dir_all(p.join("dirfirst/index.htm")).unwrap();
        std::fs::create_dir_all(p.join("none")).unwrap();
        std::fs::write(p.join("both/index.htm"), b"htm").unwrap();
        std::fs::write(p.join("both/index.html"), b"html").unwrap();
        std::fs::write(p.join("second/index.html"), b"html").unwrap();
        std::fs::write(p.join("dirfirst/index.html"), b"html").unwrap();
        let h = lookup_handler(p, None, &["index.htm", "index.html"], &[]);
        // The first entry that is a regular file wins; a later one is the next try.
        assert_eq!(get(&h, "/both/").await, (StatusCode::OK, b"htm".to_vec()));
        assert_eq!(
            get(&h, "/second/").await,
            (StatusCode::OK, b"html".to_vec())
        );
        // An entry that is a directory is passed over, not served and not an error.
        assert_eq!(
            get(&h, "/dirfirst/").await,
            (StatusCode::OK, b"html".to_vec())
        );
        assert_eq!(get(&h, "/none/").await.0, StatusCode::NOT_FOUND);
        // The default list is still `index.html` alone.
        let h = lookup_handler(p, None, &["index.html"], &[]);
        assert_eq!(get(&h, "/both/").await, (StatusCode::OK, b"html".to_vec()));
    }

    #[tokio::test]
    async fn an_index_entry_that_is_a_link_is_a_404_and_does_not_pass_to_the_next() {
        let dir = tempdir();
        let p = dir.path();
        std::fs::create_dir(p.join("d")).unwrap();
        std::fs::write(p.join("d/real.html"), b"real").unwrap();
        std::fs::write(p.join("d/index.html"), b"html").unwrap();
        std::os::unix::fs::symlink("real.html", p.join("d/index.htm")).unwrap();
        let h = lookup_handler(p, Some("index.html"), &["index.htm", "index.html"], &[]);
        assert_eq!(get(&h, "/d/").await.0, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn try_files_tries_candidates_in_order_and_stops_at_the_first_regular_file() {
        let dir = tempdir();
        let p = dir.path();
        std::fs::write(p.join("a"), b"plain").unwrap();
        std::fs::write(p.join("a.html"), b"html").unwrap();
        std::fs::write(p.join("b.html"), b"b-html").unwrap();
        std::fs::create_dir(p.join("c")).unwrap();
        std::fs::write(p.join("c/index.html"), b"c-index").unwrap();
        let h = lookup_handler(p, None, &["index.html"], &["{path}", "{path}.html"]);
        assert_eq!(get(&h, "/a").await, (StatusCode::OK, b"plain".to_vec()));
        assert_eq!(get(&h, "/b").await, (StatusCode::OK, b"b-html".to_vec()));
        let h = lookup_handler(p, None, &["index.html"], &["{path}.html", "{path}"]);
        assert_eq!(get(&h, "/a").await, (StatusCode::OK, b"html".to_vec()));
        // A directory is passed over to the next entry, which may name its index.
        let h = lookup_handler(p, None, &["index.html"], &["{path}", "{path}/index.html"]);
        assert_eq!(get(&h, "/c").await, (StatusCode::OK, b"c-index".to_vec()));
        assert_eq!(get(&h, "/c/").await, (StatusCode::OK, b"c-index".to_vec()));
    }

    #[tokio::test]
    async fn try_files_path_html_serves_about_for_slash_about() {
        let dir = tempdir();
        let p = dir.path();
        std::fs::write(p.join("about.html"), b"about").unwrap();
        std::fs::write(p.join("index.html"), b"home").unwrap();
        let h = lookup_handler(
            p,
            None,
            &["index.html"],
            &["{path}.html", "{path}/index.html"],
        );
        let r = h.run(&request(Method::GET, "/about")).await;
        assert_eq!(r.status(), StatusCode::OK);
        // The type comes from the file served, not from the typed path.
        assert_eq!(
            r.headers().get(CONTENT_TYPE).unwrap(),
            "text/html; charset=utf-8"
        );
        assert_eq!(body(r).await, b"about");
        // The trailing slash is trimmed before expansion.
        assert_eq!(
            get(&h, "/about/").await,
            (StatusCode::OK, b"about".to_vec())
        );
        // The root expands to `/index.html` through the second entry.
        assert_eq!(get(&h, "/").await, (StatusCode::OK, b"home".to_vec()));
    }

    #[tokio::test]
    async fn try_files_never_serves_a_directory_or_a_link() {
        let dir = tempdir();
        let p = dir.path();
        std::fs::create_dir(p.join("dir")).unwrap();
        std::fs::write(p.join("secret.txt"), b"secret").unwrap();
        std::os::unix::fs::symlink("secret.txt", p.join("link")).unwrap();
        std::os::unix::fs::symlink("secret.txt", p.join("l2.html")).unwrap();
        std::fs::write(p.join("l2"), b"plain l2").unwrap();
        let h = lookup_handler(p, None, &["index.html"], &["{path}", "{path}.html"]);
        // A directory with nothing after it is a 404, not a listing and not a redirect.
        assert_eq!(get(&h, "/dir").await.0, StatusCode::NOT_FOUND);
        // A link is refused where it is met, and the next entry is not tried.
        assert_eq!(get(&h, "/link").await.0, StatusCode::NOT_FOUND);
        let h = lookup_handler(p, None, &["index.html"], &["{path}.html", "{path}"]);
        assert_eq!(get(&h, "/l2").await.0, StatusCode::NOT_FOUND);
        // A file where a directory was expected is refused too.
        assert_eq!(get(&h, "/secret.txt/x").await.0, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn try_files_candidates_are_checked_for_hidden_names_after_expansion() {
        let dir = tempdir();
        let p = dir.path();
        // Files a candidate would reach if only the typed path were checked.
        std::fs::write(p.join(".env.html"), b"secret").unwrap();
        std::fs::write(p.join(".html"), b"secret").unwrap();
        std::fs::write(p.join("x.bak"), b"secret").unwrap();
        std::fs::write(p.join("x.swp"), b"secret").unwrap();
        std::fs::create_dir(p.join("d")).unwrap();
        std::fs::write(p.join("d/.hid"), b"secret").unwrap();
        for (path, entry) in [
            ("/.env", "{path}.html"),
            // `/` trims to nothing, so `{path}.html` would be the file `.html`.
            ("/", "{path}.html"),
            // A suffix that is a backup name only with this path. (One that is hidden or
            // a backup name with every path, `{path}.bak` or `{path}/.hid`, is refused
            // when the config is built.)
            ("/x.b", "{path}ak"),
            ("/x.s", "{path}wp"),
        ] {
            let h = lookup_handler(dir.path(), None, &["index.html"], &[entry]);
            let (status, b) = get(&h, path).await;
            assert_eq!(
                (status, b.as_slice()),
                (StatusCode::NOT_FOUND, &b""[..]),
                "{path} {entry}"
            );
        }
        // A hidden candidate is skipped, never opened: the fallback answers, not `x.bak`.
        std::fs::write(p.join("shell.html"), b"shell").unwrap();
        let h = lookup_handler(p, Some("shell.html"), &["index.html"], &["{path}ak"]);
        assert_eq!(get(&h, "/x.b").await, (StatusCode::OK, b"shell".to_vec()));
    }

    #[tokio::test]
    async fn try_files_unset_keeps_the_directory_redirect() {
        let dir = tempdir();
        let p = dir.path();
        std::fs::create_dir(p.join("sub")).unwrap();
        std::fs::write(p.join("sub/index.html"), b"nested").unwrap();
        let h = lookup_handler(p, None, &["index.html"], &[]);
        let r = h.run(&request(Method::GET, "/sub")).await;
        assert_eq!(r.status(), StatusCode::MOVED_PERMANENTLY);
        assert_eq!(r.headers().get(LOCATION).unwrap(), "/sub/");
        // And a regular file named with a trailing slash is still a 404.
        std::fs::write(p.join("f"), b"f").unwrap();
        assert_eq!(get(&h, "/f/").await.0, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn try_files_set_disables_the_redirect() {
        let dir = tempdir();
        let p = dir.path();
        std::fs::create_dir(p.join("sub")).unwrap();
        std::fs::write(p.join("sub/index.html"), b"nested").unwrap();
        let h = lookup_handler(p, None, &["index.html"], &["{path}.html"]);
        let r = h.run(&request(Method::GET, "/sub")).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        assert!(r.headers().get(LOCATION).is_none());
        // The operator opts into the index by naming it.
        let h = lookup_handler(p, None, &["index.html"], &["{path}/index.html"]);
        assert_eq!(get(&h, "/sub").await, (StatusCode::OK, b"nested".to_vec()));
    }

    #[tokio::test]
    async fn try_files_ends_in_fallback_then_404() {
        let dir = tempdir();
        let p = dir.path();
        std::fs::write(p.join("app.html"), b"shell").unwrap();
        std::fs::write(p.join("hit.html"), b"hit").unwrap();
        std::fs::create_dir(p.join("fbdir")).unwrap();
        let h = lookup_handler(p, Some("app.html"), &["index.html"], &["{path}.html"]);
        assert_eq!(get(&h, "/hit").await, (StatusCode::OK, b"hit".to_vec()));
        assert_eq!(get(&h, "/nope").await, (StatusCode::OK, b"shell".to_vec()));
        // No fallback, or one that is not a regular file: a plain 404.
        let h = lookup_handler(p, None, &["index.html"], &["{path}.html"]);
        assert_eq!(get(&h, "/nope").await.0, StatusCode::NOT_FOUND);
        let h = lookup_handler(p, Some("fbdir"), &["index.html"], &["{path}.html"]);
        assert_eq!(get(&h, "/nope").await.0, StatusCode::NOT_FOUND);
    }

    // Regression caught: copies an editor, a deploy script or a person leaves behind
    // (`.old`, `.tmp`, `.save`, `.swo`) were served, source and credentials included.
    #[tokio::test]
    async fn more_backup_suffixes_are_404_in_any_case_with_and_without_a_fallback() {
        let dir = tempdir();
        let p = dir.path();
        std::fs::write(p.join("index.html"), b"shell").unwrap();
        for name in [
            "a.old",
            "a.OLD",
            "a.tmp",
            "a.Tmp",
            "a.save",
            "a.SAVE",
            "a.\u{17f}ave",
            "a.swo",
            "a.SWO",
        ] {
            std::fs::write(p.join(name), b"secret").unwrap();
        }
        for fallback in [None, Some("index.html")] {
            let h = StaticFilesHandler::new(config(p, fallback));
            for path in [
                "/a.old",
                "/a.OLD",
                "/a.tmp",
                "/a.Tmp",
                "/a.save",
                "/a.SAVE",
                "/a.\u{17f}ave",
                "/a.swo",
                "/a.SWO",
            ] {
                let (status, b) = get(&h, path).await;
                assert_eq!(status, StatusCode::NOT_FOUND, "{path} {fallback:?}");
                assert!(b.is_empty(), "{path} {fallback:?}");
            }
        }
        // A name that merely contains one is still served.
        std::fs::write(p.join("told.txt"), b"fine").unwrap();
        std::fs::write(p.join("tmp.html"), b"fine").unwrap();
        let h = StaticFilesHandler::new(config(p, None));
        assert_eq!(get(&h, "/told.txt").await.0, StatusCode::OK);
        assert_eq!(get(&h, "/tmp.html").await.0, StatusCode::OK);
    }

    #[tokio::test]
    async fn a_range_on_a_post_is_still_405() {
        let (_dir, h) = validated();
        let r = h.run(&ranged(Method::POST, "bytes=0-1", &[])).await;
        assert_eq!(r.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    // Regression caught: the slice and `Content-Range` computed from a second look at the
    // path, so a file replaced between open and read is sliced by the new file's length.
    // As above, the answer is the old file's or the new file's, whole.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_range_on_a_file_replaced_after_open_describes_one_handle_alone() {
        let dir = tempdir();
        let path = dir.path().join("a.txt");
        std::fs::write(&path, b"old bytes").unwrap();
        set_mtime(&path, 1_000_000_000);
        let mut h = StaticFilesHandler::new(config(dir.path(), None));
        let (_calls, seam) = steps(vec![Box::new({
            let (dir, path) = (dir.path().to_owned(), path.clone());
            move || {
                let new = dir.join("new.tmp");
                std::fs::write(&new, b"a different, longer replacement").unwrap();
                set_mtime(&new, 1_500_000_000);
                std::fs::rename(&new, &path).unwrap();
            }
        })]);
        h.after_open = Some(seam);
        let r = h.run(&ranged(Method::GET, "bytes=-5", &[])).await;
        assert_eq!(r.status(), StatusCode::PARTIAL_CONTENT);
        let got = (header(&r, CONTENT_RANGE), header(&r, ETAG), body(r).await);
        let old = ("bytes 4-8/9", "W/\"9-de0b6b3a7640000\"", &b"bytes"[..]);
        let new = ("bytes 26-30/31", "W/\"1f-14d1120d7b160000\"", &b"ement"[..]);
        let is = |want: (&str, &str, &[u8])| (got.0.as_str(), got.1.as_str(), &got.2[..]) == want;
        assert!(is(old) || is(new), "{got:?}");
    }

    use Precompressed::{Br, Gz, Zst};

    /// A handler over `dir` with these `precompressed` codings and the other keys at their
    /// defaults.
    fn sidecar_handler(dir: &Path, precompressed: &[Precompressed]) -> StaticFilesHandler {
        let mut s = schema(dir, None);
        s.precompressed = precompressed.to_vec();
        StaticFilesHandler::new(StaticFilesConfig::from_schema("t", &s).unwrap())
    }

    fn accepting(method: Method, path: &str, accept_encoding: &str) -> HandlerRequest {
        conditional(method, path, &[(ACCEPT_ENCODING, accept_encoding)])
    }

    const CSS: &[u8] = b"body { margin: 0 }";
    /// Stand-ins for compressed bytes: a sidecar is chosen by name, never by content.
    const CSS_BR: &[u8] = b"BR:a.css";
    const CSS_ZST: &[u8] = b"ZSTD:a.css!";
    const CSS_GZ: &[u8] = b"GZIP:a.css!!";

    /// `name` in `dir` with these bytes and this mtime in seconds.
    fn put(dir: &Path, name: &str, bytes: &[u8], secs: u64) {
        std::fs::write(dir.join(name), bytes).unwrap();
        set_mtime(&dir.join(name), secs);
    }

    /// A root holding `a.css` and a newer `.br`, `.zst` and `.gz` sidecar of it.
    fn css_root() -> TempDir {
        let dir = tempdir();
        put(dir.path(), "a.css", CSS, 1_000_000_000);
        put(dir.path(), "a.css.br", CSS_BR, 1_000_000_060);
        put(dir.path(), "a.css.zst", CSS_ZST, 1_000_000_061);
        put(dir.path(), "a.css.gz", CSS_GZ, 1_000_000_062);
        dir
    }

    /// Asserts `r` is the original `a.css`, whole, with no `Content-Encoding`.
    async fn assert_original(r: Response, why: &str) {
        assert_eq!(r.status(), StatusCode::OK, "{why}");
        assert!(r.headers().get(CONTENT_ENCODING).is_none(), "{why}");
        assert_eq!(header(&r, CONTENT_TYPE), "text/css; charset=utf-8", "{why}");
        assert_eq!(header(&r, VARY), "Accept-Encoding", "{why}");
        assert_eq!(body(r).await, CSS, "{why}");
    }

    // Regression caught: the handler never looks for a sidecar, so a client that accepts
    // `br` is sent the uncompressed file.
    #[tokio::test]
    async fn serves_the_br_sidecar_with_content_encoding_and_the_original_content_type() {
        let dir = css_root();
        let h = sidecar_handler(dir.path(), &[Br, Zst, Gz]);
        for (accept, coding, want) in [
            ("br", "br", CSS_BR),
            ("zstd", "zstd", CSS_ZST),
            ("gzip", "gzip", CSS_GZ),
            ("gzip, deflate, br, zstd", "br", CSS_BR),
            ("br;q=0, gzip", "gzip", CSS_GZ),
            ("br;q=0.1, gzip;q=0.2, zstd;q=0.3", "zstd", CSS_ZST),
            ("*", "br", CSS_BR),
        ] {
            let r = h.run(&accepting(Method::GET, "/a.css", accept)).await;
            assert_eq!(r.status(), StatusCode::OK, "{accept}");
            assert_eq!(header(&r, CONTENT_ENCODING), coding, "{accept}");
            assert_eq!(header(&r, CONTENT_TYPE), "text/css; charset=utf-8");
            assert_eq!(header(&r, VARY), "Accept-Encoding");
            assert_eq!(header(&r, ACCEPT_RANGES), "bytes");
            assert_eq!(body(r).await, want, "{accept}");
        }
        // HEAD: the same headers, no body.
        let r = h.run(&accepting(Method::HEAD, "/a.css", "br")).await;
        assert_eq!(header(&r, CONTENT_ENCODING), "br");
        assert_eq!(header(&r, CONTENT_TYPE), "text/css; charset=utf-8");
        assert!(body(r).await.is_empty());
        // Validators are the sidecar's own: it is the handle that was read.
        let r = h.run(&accepting(Method::GET, "/a.css", "br")).await;
        assert_eq!(header(&r, LAST_MODIFIED), "Sun, 09 Sep 2001 01:47:40 GMT");
        // Nothing the client accepts, or nothing it sent: the original.
        for accept in [
            "identity",
            "deflate",
            "br;q=0, gzip;q=0, zstd;q=0",
            "gzip;q=x",
        ] {
            let r = h.run(&accepting(Method::GET, "/a.css", accept)).await;
            assert_original(r, accept).await;
        }
        assert_original(h.run(&request(Method::GET, "/a.css")).await, "none").await;
        // A coding the client accepts but the handler does not list is never looked for.
        let h = sidecar_handler(dir.path(), &[Gz]);
        let r = h.run(&accepting(Method::GET, "/a.css", "br, zstd")).await;
        assert_original(r, "not configured").await;
        // With none configured the sidecars are just files beside it.
        let h = sidecar_handler(dir.path(), &[]);
        let r = h.run(&accepting(Method::GET, "/a.css", "br")).await;
        assert!(r.headers().get(CONTENT_ENCODING).is_none());
        assert_eq!(body(r).await, CSS);
    }

    // Regression caught: only the first acceptable coding is tried, so a missing `.br`
    // sends the original although an accepted `.gz` is there.
    #[tokio::test]
    async fn a_missing_sidecar_passes_to_the_next_accepted_coding() {
        let dir = css_root();
        std::fs::remove_file(dir.path().join("a.css.br")).unwrap();
        let h = sidecar_handler(dir.path(), &[Br, Zst, Gz]);
        let r = h.run(&accepting(Method::GET, "/a.css", "br, gzip")).await;
        assert_eq!(header(&r, CONTENT_ENCODING), "gzip");
        assert_eq!(body(r).await, CSS_GZ);
        let r = h.run(&accepting(Method::GET, "/a.css", "br")).await;
        assert_original(r, "no br").await;
    }

    // Regression caught: sidecars are looked up for a directly named file only, so an
    // index page, a `try_files` hit and the fallback are always sent uncompressed.
    #[tokio::test]
    async fn a_sidecar_is_served_for_a_file_reached_by_index_try_files_or_fallback() {
        let dir = tempdir();
        let p = dir.path();
        std::fs::create_dir(p.join("d")).unwrap();
        put(p, "d/index.html", b"<p>index</p>", 1_000_000_000);
        put(p, "d/index.html.br", b"BR:index", 1_000_000_001);
        put(p, "about.html", b"<p>about</p>", 1_000_000_000);
        put(p, "about.html.br", b"BR:about", 1_000_000_001);
        put(p, "shell.html", b"<p>shell</p>", 1_000_000_000);
        put(p, "shell.html.br", b"BR:shell", 1_000_000_001);
        let build = |try_files: &[&str]| {
            let mut s = schema(p, Some("shell.html"));
            s.try_files = try_files.iter().map(|t| (*t).to_owned()).collect();
            s.precompressed = vec![Br];
            StaticFilesHandler::new(StaticFilesConfig::from_schema("t", &s).unwrap())
        };
        let plain = build(&[]);
        let templated = build(&["{path}", "{path}.html", "{path}/index.html"]);
        for (h, path, want) in [
            (&plain, "/d/", &b"BR:index"[..]),
            (&plain, "/nothing/here", b"BR:shell"),
            (&templated, "/about", b"BR:about"),
            (&templated, "/about.html", b"BR:about"),
            (&templated, "/d", b"BR:index"),
            (&templated, "/nothing", b"BR:shell"),
        ] {
            let r = h.run(&accepting(Method::GET, path, "br")).await;
            assert_eq!(r.status(), StatusCode::OK, "{path}");
            assert_eq!(header(&r, CONTENT_ENCODING), "br", "{path}");
            assert_eq!(header(&r, CONTENT_TYPE), "text/html; charset=utf-8");
            assert_eq!(header(&r, VARY), "Accept-Encoding");
            assert_eq!(body(r).await, want, "{path}");
        }
    }

    // Regression caught: `Vary` is sent only with a sidecar, so a shared cache stores the
    // uncompressed answer and gives it to everyone, or the `br` one to a client without it.
    #[tokio::test]
    async fn vary_accept_encoding_is_set_even_when_the_original_is_sent() {
        let dir = css_root();
        put(dir.path(), "plain.txt", b"no sidecar", 1_000_000_000);
        let h = sidecar_handler(dir.path(), &[Br]);
        // 200 for the original, with and without a sidecar beside it.
        assert_original(h.run(&request(Method::GET, "/a.css")).await, "200").await;
        let r = h.run(&request(Method::GET, "/plain.txt")).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(header(&r, VARY), "Accept-Encoding");
        let etag = header(&r, ETAG);
        // 206, 304 and 416.
        let r = h
            .run(&conditional(
                Method::GET,
                "/plain.txt",
                &[(RANGE, "bytes=0-1")],
            ))
            .await;
        assert_eq!(r.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(header(&r, VARY), "Accept-Encoding");
        let r = h
            .run(&conditional(
                Method::GET,
                "/plain.txt",
                &[(IF_NONE_MATCH, &etag)],
            ))
            .await;
        assert_eq!(r.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(header(&r, VARY), "Accept-Encoding");
        let r = h
            .run(&conditional(
                Method::GET,
                "/plain.txt",
                &[(RANGE, "bytes=99-")],
            ))
            .await;
        assert_eq!(r.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(header(&r, VARY), "Accept-Encoding");
        // And for each status when the sidecar is what answers.
        let br = accepting(Method::GET, "/a.css", "br");
        let r = h.run(&br).await;
        let br_etag = header(&r, ETAG);
        let r = h
            .run(&conditional(
                Method::HEAD,
                "/a.css",
                &[(ACCEPT_ENCODING, "br"), (IF_NONE_MATCH, &br_etag)],
            ))
            .await;
        assert_eq!(r.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(header(&r, VARY), "Accept-Encoding");
        assert!(r.headers().get(CONTENT_ENCODING).is_none());
        // With no `precompressed` the answer does not depend on the header: no `Vary`.
        let h = sidecar_handler(dir.path(), &[]);
        let r = h.run(&br).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert!(r.headers().get(VARY).is_none());
    }

    // Regression caught: the sidecar is opened by following links, so a link named
    // `a.css.br` serves whatever it points at, outside the root included.
    #[tokio::test]
    #[cfg(unix)]
    async fn a_symlinked_sidecar_is_ignored_and_the_original_is_sent() {
        let outside = tempdir();
        put(outside.path(), "secret", b"top secret", 1_500_000_000);
        let dir = tempdir();
        let p = dir.path();
        put(p, "a.css", CSS, 1_000_000_000);
        put(p, "real.br", CSS_BR, 1_500_000_000);
        for target in [outside.path().join("secret"), "real.br".into()] {
            let link = p.join("a.css.br");
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let h = sidecar_handler(p, &[Br, Gz]);
            let r = h.run(&accepting(Method::GET, "/a.css", "br, gzip")).await;
            assert_original(r, &format!("{target:?}")).await;
        }
        // A real sidecar for the next coding still answers.
        put(p, "a.css.gz", CSS_GZ, 1_000_000_001);
        let h = sidecar_handler(p, &[Br, Gz]);
        let r = h.run(&accepting(Method::GET, "/a.css", "br, gzip")).await;
        assert_eq!(header(&r, CONTENT_ENCODING), "gzip");
        assert_eq!(body(r).await, CSS_GZ);
        // A sidecar reached through a linked directory is never reached at all.
        std::fs::create_dir(p.join("real")).unwrap();
        put(p, "real/b.css", CSS, 1_000_000_000);
        put(p, "real/b.css.br", CSS_BR, 1_000_000_001);
        std::os::unix::fs::symlink("real", p.join("alias")).unwrap();
        let r = h.run(&accepting(Method::GET, "/alias/b.css", "br")).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }

    // Regression caught: a sidecar name that is a FIFO blocks the worker waiting for a
    // writer, or one that is a directory turns a good file into an error. `open_beneath`
    // refuses both; were a FIFO ever to get past it, the empty-sidecar check would catch
    // it too (a FIFO's length is 0), before any read.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[cfg(unix)]
    async fn a_sidecar_that_is_a_directory_or_fifo_is_ignored() {
        let dir = tempdir();
        let p = dir.path();
        put(p, "a.css", CSS, 1_000_000_000);
        std::fs::create_dir(p.join("a.css.br")).unwrap();
        let made = std::process::Command::new("mkfifo")
            .arg(p.join("a.css.gz"))
            .status()
            .unwrap();
        assert!(made.success());
        let h = sidecar_handler(p, &[Br, Gz]);
        for accept in ["br", "gzip", "br, gzip"] {
            let r = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                h.run(&accepting(Method::GET, "/a.css", accept)),
            )
            .await
            .expect("a FIFO sidecar blocked the request");
            assert_original(r, accept).await;
        }
    }

    // Regression caught: a sidecar left over from an earlier version of the file is sent
    // in place of the file as it is now.
    #[tokio::test]
    async fn a_sidecar_older_than_its_original_is_ignored() {
        let dir = tempdir();
        let p = dir.path();
        put(p, "a.css", CSS, 1_000_000_000);
        put(p, "a.css.br", CSS_BR, 999_999_999);
        put(p, "a.css.gz", CSS_GZ, 1_000_000_000);
        let h = sidecar_handler(p, &[Br, Gz]);
        let r = h.run(&accepting(Method::GET, "/a.css", "br")).await;
        assert_original(r, "older").await;
        // The stale one is skipped, not final: a current sidecar of the next coding answers.
        // One with the very same mtime is current.
        let r = h.run(&accepting(Method::GET, "/a.css", "br, gzip")).await;
        assert_eq!(header(&r, CONTENT_ENCODING), "gzip");
        assert_eq!(body(r).await, CSS_GZ);
        // Touching the original makes every sidecar stale at once.
        set_mtime(&p.join("a.css"), 1_000_000_001);
        let r = h.run(&accepting(Method::GET, "/a.css", "br, gzip")).await;
        assert_original(r, "touched").await;
    }

    // Regression caught: the sidecar's ETag is built like the original's, so when both have
    // the same length and mtime a cache revalidates one representation with the other's tag
    // and keeps serving the wrong bytes.
    #[tokio::test]
    async fn etag_differs_per_encoding() {
        let dir = tempdir();
        let p = dir.path();
        // Same length and same mtime everywhere: only the tag can tell them apart.
        for name in ["a.css", "a.css.br", "a.css.zst", "a.css.gz"] {
            put(p, name, b"12345", 1_000_000_000);
        }
        let h = sidecar_handler(p, &[Br, Zst, Gz]);
        let mut seen = Vec::new();
        for (accept, want) in [
            ("identity", "W/\"5-de0b6b3a7640000\""),
            ("br", "W/\"5-de0b6b3a7640000-br\""),
            ("zstd", "W/\"5-de0b6b3a7640000-zst\""),
            ("gzip", "W/\"5-de0b6b3a7640000-gz\""),
        ] {
            let r = h.run(&accepting(Method::GET, "/a.css", accept)).await;
            assert_eq!(header(&r, ETAG), want, "{accept}");
            seen.push((accept, header(&r, ETAG)));
        }
        // Each representation revalidates with its own tag only.
        for (accept, etag) in &seen {
            for (other, _) in &seen {
                let r = h
                    .run(&conditional(
                        Method::GET,
                        "/a.css",
                        &[(ACCEPT_ENCODING, other), (IF_NONE_MATCH, etag)],
                    ))
                    .await;
                let want = if accept == other {
                    StatusCode::NOT_MODIFIED
                } else {
                    StatusCode::OK
                };
                assert_eq!(r.status(), want, "{etag} sent with {other}");
                if accept == other {
                    assert_eq!(&header(&r, ETAG), etag);
                }
            }
        }
    }

    // Regression caught: the range is cut from the original while the headers describe the
    // sidecar (or the reverse), so a resumed download splices two representations.
    #[tokio::test]
    async fn range_applies_to_the_chosen_representation() {
        let dir = css_root();
        let h = sidecar_handler(dir.path(), &[Br]);
        let with = |more: &[(http::HeaderName, &str)]| {
            let mut hs = vec![(ACCEPT_ENCODING, "br")];
            hs.extend_from_slice(more);
            conditional(Method::GET, "/a.css", &hs)
        };
        let full = h.run(&with(&[])).await;
        let etag = header(&full, ETAG);
        let r = h.run(&with(&[(RANGE, "bytes=3-")])).await;
        assert_eq!(r.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(header(&r, CONTENT_RANGE), "bytes 3-7/8");
        assert_eq!(header(&r, CONTENT_ENCODING), "br");
        assert_eq!(header(&r, CONTENT_TYPE), "text/css; charset=utf-8");
        assert_eq!(header(&r, VARY), "Accept-Encoding");
        assert_eq!(header(&r, ETAG), etag);
        assert_eq!(body(r).await, &CSS_BR[3..]);
        // Past the sidecar's end, though inside the original: 416 over the sidecar's length.
        let r = h.run(&with(&[(RANGE, "bytes=10-12")])).await;
        assert_eq!(r.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(header(&r, CONTENT_RANGE), "bytes */8");
        assert!(r.headers().get(CONTENT_ENCODING).is_none());
        // The same range without the coding is cut from the original.
        let r = h
            .run(&conditional(
                Method::GET,
                "/a.css",
                &[(RANGE, "bytes=10-12")],
            ))
            .await;
        assert_eq!(header(&r, CONTENT_RANGE), "bytes 10-12/18");
        assert!(r.headers().get(CONTENT_ENCODING).is_none());
        assert_eq!(body(r).await, &CSS[10..=12]);
        // `If-Range` never matches a weak tag: the whole sidecar, as a 200.
        let r = h
            .run(&with(&[(RANGE, "bytes=3-"), (IF_RANGE, &etag)]))
            .await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(header(&r, CONTENT_ENCODING), "br");
        assert_eq!(body(r).await, CSS_BR);
    }

    // The cap, at its limit: a sidecar of exactly `MAX_FILE_LEN` bytes is served, one byte
    // more and it is ignored (never a 500 for a file that is itself servable).
    #[tokio::test]
    async fn a_sidecar_over_the_cap_is_ignored_and_the_original_sent() {
        let dir = tempdir();
        let p = dir.path();
        put(p, "a.css", CSS, 1_000_000_000);
        let sized = |len: u64| {
            // Sparse: the length without writing that many bytes.
            let f = std::fs::File::create(p.join("a.css.br")).unwrap();
            f.set_len(len).unwrap();
            drop(f);
            set_mtime(&p.join("a.css.br"), 1_000_000_001);
        };
        let h = sidecar_handler(p, &[Br]);
        sized(MAX_FILE_LEN + 1);
        let r = h.run(&accepting(Method::GET, "/a.css", "br")).await;
        assert_original(r, "over the cap").await;
        sized(MAX_FILE_LEN);
        let r = h.run(&accepting(Method::GET, "/a.css", "br")).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(header(&r, CONTENT_ENCODING), "br");
        assert_eq!(body(r).await.len() as u64, MAX_FILE_LEN);
    }

    // Regression caught: a file over the cap is a 500 without `Accept-Encoding` and a 200
    // with it, because its small sidecar is under the cap: a big file that works for some
    // request shapes only.
    #[tokio::test]
    async fn an_original_over_the_cap_is_a_server_error_even_with_a_small_sidecar() {
        let dir = tempdir();
        let p = dir.path();
        let f = std::fs::File::create(p.join("big.css")).unwrap();
        f.set_len(MAX_FILE_LEN + 1).unwrap();
        drop(f);
        set_mtime(&p.join("big.css"), 1_000_000_000);
        put(p, "big.css.br", CSS_BR, 1_000_000_001);
        let h = sidecar_handler(p, &[Br]);
        for accept in ["br", "identity"] {
            for method in [Method::GET, Method::HEAD] {
                let r = h.run(&accepting(method, "/big.css", accept)).await;
                assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR, "{accept}");
                assert!(body(r).await.is_empty());
            }
        }
    }

    // Regression caught: a sidecar truncated by a build that is still writing it (`> x.br`)
    // is sent as the whole answer: zero bytes no decoder accepts.
    #[tokio::test]
    async fn an_empty_sidecar_is_ignored() {
        let dir = tempdir();
        let p = dir.path();
        put(p, "a.css", CSS, 1_000_000_000);
        put(p, "a.css.br", b"", 1_000_000_001);
        let h = sidecar_handler(p, &[Br]);
        let r = h.run(&accepting(Method::GET, "/a.css", "br")).await;
        assert_original(r, "empty").await;
    }

    // Regression caught: a sidecar being written while it is read is sent with the length
    // and ETag of the moment it was opened over a different number of bytes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_sidecar_whose_length_changes_while_it_is_read_is_ignored() {
        let dir = css_root();
        let mut h = sidecar_handler(dir.path(), &[Br]);
        h.after_open = Some({
            let side = dir.path().join("a.css.br");
            Arc::new(move || {
                use std::io::Write;
                let mut f = std::fs::File::options().append(true).open(&side).unwrap();
                f.write_all(b"+more").unwrap();
            })
        });
        let r = h.run(&accepting(Method::GET, "/a.css", "br")).await;
        assert_original(r, "grew").await;
    }

    // Regression caught: the sidecar's validators come from a second look at its path, so
    // one replaced between open and read is sent with the new file's ETag over the old bytes.
    // The replaced sidecar's change time moves where the clock is fine enough, and the
    // original then answers; else the old sidecar does, whole. Never a mix.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_sidecar_replaced_after_open_is_answered_from_one_handle_alone() {
        let dir = css_root();
        let side = dir.path().join("a.css.br");
        let (old_len, old_mtime) = {
            let m = std::fs::metadata(&side).unwrap();
            (m.len(), m.modified().unwrap())
        };
        let mut h = sidecar_handler(dir.path(), &[Br]);
        let (_calls, seam) = steps(vec![Box::new({
            let (dir, side) = (dir.path().to_owned(), side.clone());
            move || {
                let new = dir.join("new.part");
                std::fs::write(&new, b"BR:a replacement of another length").unwrap();
                set_mtime(&new, 1_600_000_000);
                std::fs::rename(&new, &side).unwrap();
            }
        })]);
        h.after_open = Some(seam);
        let r = h.run(&accepting(Method::GET, "/a.css", "br")).await;
        assert_eq!(r.status(), StatusCode::OK);
        if r.headers().get(CONTENT_ENCODING).is_none() {
            return assert_original(r, "replaced").await;
        }
        assert_eq!(header(&r, CONTENT_ENCODING), "br");
        assert_eq!(
            header(&r, ETAG),
            http_cache::weak_etag(old_len, mtime_nanos(old_mtime), Some("br"))
        );
        assert_eq!(
            header(&r, LAST_MODIFIED),
            http_cache::http_date(old_mtime).unwrap()
        );
        assert_eq!(body(r).await, CSS_BR);
    }

    // Regression caught: the sidecar lookup runs before the hidden-name refusal, so `/.env`
    // with a `.env.br` beside it answers with the secret, compressed.
    #[tokio::test]
    async fn a_refused_path_is_still_404_with_a_sidecar_beside_it() {
        let dir = tempdir();
        let p = dir.path();
        for name in [".env", "site.bak", "notes.txt~"] {
            put(p, name, b"SECRET=1", 1_000_000_000);
            put(p, &format!("{name}.br"), b"BR:secret", 1_000_000_001);
        }
        let h = sidecar_handler(p, &[Br]);
        for path in ["/.env", "/site.bak", "/notes.txt~", "/.env.br"] {
            let r = h.run(&accepting(Method::GET, path, "br")).await;
            assert_eq!(r.status(), StatusCode::NOT_FOUND, "{path}");
            assert!(body(r).await.is_empty(), "{path}");
        }
    }

    /// A handler over `dir` with these `error_pages` and `deny` entries and the other keys
    /// at their defaults.
    fn pages_handler(dir: &Path, pages: &[(u16, &str)], deny: &[&str]) -> StaticFilesHandler {
        let mut s = schema(dir, None);
        s.error_pages = pages.iter().map(|(k, v)| (*k, (*v).to_owned())).collect();
        s.deny = deny.iter().map(|d| (*d).to_owned()).collect();
        StaticFilesHandler::new(StaticFilesConfig::from_schema("t", &s).unwrap())
    }

    /// A root holding `a.txt`, a directory `d` and one page per status under `errors/`.
    fn pages_root() -> TempDir {
        let dir = tempdir();
        let p = dir.path();
        std::fs::write(p.join("a.txt"), b"hello").unwrap();
        std::fs::create_dir(p.join("d")).unwrap();
        std::fs::create_dir(p.join("errors")).unwrap();
        std::fs::write(p.join("errors/404.html"), b"<h1>gone</h1>").unwrap();
        std::fs::write(p.join("errors/405.txt"), b"no such method").unwrap();
        std::fs::write(p.join("errors/500.html"), b"<h1>broken</h1>").unwrap();
        dir
    }

    const ALL_PAGES: [(u16, &str); 3] = [
        (404, "errors/404.html"),
        (405, "errors/405.txt"),
        (500, "errors/500.html"),
    ];

    /// Asserts `r` has this status, no body and none of the headers a page would add.
    async fn assert_bare(r: Response, code: StatusCode, why: &str) {
        assert_eq!(r.status(), code, "{why}");
        assert!(r.headers().get(CONTENT_TYPE).is_none(), "{why}");
        assert!(body(r).await.is_empty(), "{why}");
    }

    // Regression caught: `error_pages` is parsed and checked but never used, so a 404 has
    // an empty body; or the page is sent with status 200.
    #[tokio::test]
    async fn a_404_sends_the_configured_page_with_status_404() {
        let dir = pages_root();
        let p = dir.path();
        std::fs::write(p.join(".env"), b"SECRET=1").unwrap();
        let h = pages_handler(p, &[(404, "errors/404.html")], &[]);
        // A missing file, a refused name and a file with a trailing slash: one answer.
        for path in ["/missing", "/.env", "/a.txt/", "/d/"] {
            let r = h.run(&request(Method::GET, path)).await;
            assert_eq!(r.status(), StatusCode::NOT_FOUND, "{path}");
            assert_eq!(header(&r, CONTENT_TYPE), "text/html; charset=utf-8");
            assert_eq!(body(r).await, b"<h1>gone</h1>", "{path}");
        }
        // HEAD: the page's headers, no body.
        let r = h.run(&request(Method::HEAD, "/missing")).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        assert_eq!(header(&r, CONTENT_TYPE), "text/html; charset=utf-8");
        assert!(body(r).await.is_empty());
        // The page is itself a file under the root, served as any other at its own URL.
        let r = h.run(&request(Method::GET, "/errors/404.html")).await;
        assert_eq!(r.status(), StatusCode::OK);
    }

    // Regression caught: only 404 has a page; or the 405 page drops the `Allow` header a
    // 405 must carry; or a status with no page configured borrows another's.
    #[tokio::test]
    async fn a_405_and_a_500_use_their_pages() {
        let dir = pages_root();
        let p = dir.path();
        let big = std::fs::File::create(p.join("big.bin")).unwrap();
        big.set_len(MAX_FILE_LEN + 1).unwrap();
        let h = pages_handler(p, &ALL_PAGES, &[]);
        let r = h.run(&request(Method::POST, "/a.txt")).await;
        assert_eq!(r.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(header(&r, ALLOW), "GET, HEAD");
        assert_eq!(header(&r, CONTENT_TYPE), "text/plain; charset=utf-8");
        assert_eq!(body(r).await, b"no such method");
        let r = h.run(&request(Method::GET, "/big.bin")).await;
        assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(header(&r, CONTENT_TYPE), "text/html; charset=utf-8");
        assert_eq!(body(r).await, b"<h1>broken</h1>");
        let r = h.run(&request(Method::HEAD, "/big.bin")).await;
        assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(header(&r, CONTENT_TYPE), "text/html; charset=utf-8");
        assert!(body(r).await.is_empty());
        // Only 404 configured: a 405 and a 500 keep the empty body, and `Allow`.
        let h = pages_handler(p, &[(404, "errors/404.html")], &[]);
        let r = h.run(&request(Method::POST, "/a.txt")).await;
        assert_eq!(header(&r, ALLOW), "GET, HEAD");
        assert_bare(r, StatusCode::METHOD_NOT_ALLOWED, "405").await;
        let r = h.run(&request(Method::GET, "/big.bin")).await;
        assert_bare(r, StatusCode::INTERNAL_SERVER_ERROR, "500").await;
    }

    // Regression caught: the error page goes through the file path, so `If-None-Match: *`
    // turns a 404 into a 304, a `Range` into a 206 slice of the page, or a `.br` beside
    // the page is sent with `Content-Encoding`.
    #[tokio::test]
    async fn an_error_page_is_never_conditional_or_ranged() {
        let dir = pages_root();
        let p = dir.path();
        set_mtime(&p.join("errors/404.html"), 1_000_000_000);
        put(p, "errors/404.html.br", b"BR:page", 1_000_000_060);
        let mut s = schema(p, None);
        s.error_pages.insert(404, "errors/404.html".to_owned());
        s.precompressed = vec![Br];
        let h = StaticFilesHandler::new(StaticFilesConfig::from_schema("t", &s).unwrap());
        let etag = http_cache::weak_etag(13, 1_000_000_000_000_000_000, None);
        let shapes: [&[(http::HeaderName, &str)]; 5] = [
            &[],
            &[(IF_NONE_MATCH, "*")],
            &[(IF_NONE_MATCH, etag.as_str())],
            &[(IF_MODIFIED_SINCE, "Fri, 01 Jan 2100 00:00:00 GMT")],
            &[
                (RANGE, "bytes=0-1"),
                (ACCEPT_ENCODING, "br"),
                (IF_RANGE, etag.as_str()),
            ],
        ];
        for headers in shapes {
            let r = h.run(&conditional(Method::GET, "/missing", headers)).await;
            assert_eq!(r.status(), StatusCode::NOT_FOUND, "{headers:?}");
            for name in [
                ETAG,
                LAST_MODIFIED,
                ACCEPT_RANGES,
                CONTENT_RANGE,
                CONTENT_ENCODING,
            ] {
                assert!(r.headers().get(&name).is_none(), "{name} {headers:?}");
            }
            assert_eq!(body(r).await, b"<h1>gone</h1>", "{headers:?}");
        }
    }

    // Regression caught: a page that is gone, swapped for a link, a directory or a FIFO,
    // unreadable or grown past the cap after the handler was built turns the 404 into a
    // 500, serves another status's page in its place, follows the link, or blocks.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[cfg(unix)]
    async fn an_error_page_that_disappears_after_build_falls_back_to_an_empty_body() {
        use std::os::unix::fs::PermissionsExt;
        let dir = pages_root();
        let p = dir.path();
        std::fs::write(p.join("secret.html"), b"SECRET").unwrap();
        let h = pages_handler(p, &ALL_PAGES, &[]);
        let page = p.join("errors/404.html");
        let run = |why: &'static str| {
            let h = &h;
            async move {
                let r = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    h.run(&request(Method::GET, "/missing")),
                )
                .await
                .expect("the error page blocked the request");
                assert_bare(r, StatusCode::NOT_FOUND, why).await;
            }
        };
        std::fs::remove_file(&page).unwrap();
        run("gone").await;
        std::os::unix::fs::symlink("../secret.html", &page).unwrap();
        run("a link").await;
        std::fs::remove_file(&page).unwrap();
        std::fs::create_dir(&page).unwrap();
        run("a directory").await;
        std::fs::remove_dir(&page).unwrap();
        let made = std::process::Command::new("mkfifo")
            .arg(&page)
            .status()
            .unwrap();
        assert!(made.success());
        run("a FIFO").await;
        std::fs::remove_file(&page).unwrap();
        // At the cap the page is still sent; one byte over, it is not.
        let f = std::fs::File::create(&page).unwrap();
        f.set_len(MAX_FILE_LEN).unwrap();
        let r = h.run(&request(Method::GET, "/missing")).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        assert_eq!(body(r).await.len() as u64, MAX_FILE_LEN);
        f.set_len(MAX_FILE_LEN + 1).unwrap();
        run("over the cap").await;
        drop(f);
        std::fs::write(&page, b"<h1>gone</h1>").unwrap();
        std::fs::set_permissions(&page, std::fs::Permissions::from_mode(0o000)).unwrap();
        // Root reads a mode 000 file, so this case proves nothing there.
        if std::fs::read(&page).is_err() {
            run("unreadable").await;
        }
        // The other statuses are untouched by a broken 404 page.
        let r = h.run(&request(Method::POST, "/a.txt")).await;
        assert_eq!(body(r).await, b"no such method");
    }

    // Regression caught: an error page replaces the body of an answer that is not an
    // error it is configured for (a 200, 206, 301, 304 or 416), or a 416 loses its
    // `Content-Range`.
    #[tokio::test]
    async fn error_page_is_not_used_for_a_redirect_or_a_200() {
        let dir = pages_root();
        let p = dir.path();
        set_mtime(&p.join("a.txt"), 1_000_000_000);
        let h = pages_handler(p, &ALL_PAGES, &[]);
        let r = h.run(&request(Method::GET, "/a.txt")).await;
        assert_eq!(r.status(), StatusCode::OK);
        let etag = header(&r, ETAG);
        assert_eq!(body(r).await, b"hello");
        let r = h.run(&request(Method::GET, "/d")).await;
        assert_eq!(r.status(), StatusCode::MOVED_PERMANENTLY);
        assert_eq!(header(&r, LOCATION), "/d/");
        assert_bare(r, StatusCode::MOVED_PERMANENTLY, "301").await;
        let r = h
            .run(&conditional(
                Method::GET,
                "/a.txt",
                &[(IF_NONE_MATCH, etag.as_str())],
            ))
            .await;
        assert_bare(r, StatusCode::NOT_MODIFIED, "304").await;
        let r = h.run(&ranged(Method::GET, "bytes=1-2", &[])).await;
        assert_eq!(r.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(body(r).await, b"el");
        let r = h.run(&ranged(Method::GET, "bytes=99-", &[])).await;
        assert_eq!(header(&r, CONTENT_RANGE), "bytes */5");
        assert_bare(r, StatusCode::RANGE_NOT_SATISFIABLE, "416").await;
    }

    /// A root holding a database dump, a directory named like one, and a plain file.
    fn dump_root() -> TempDir {
        let dir = tempdir();
        let p = dir.path();
        put(p, "dump.sql", b"SECRET=1", 1_000_000_000);
        put(p, "a.txt", b"hello", 1_000_000_000);
        put(p, "shell.html", b"shell", 1_000_000_000);
        std::fs::create_dir(p.join("old.sql")).unwrap();
        put(p, "old.sql/x.txt", b"SECRET=2", 1_000_000_000);
        dir
    }

    /// A handler over `dir` with these `deny` entries; the rest as given.
    fn deny_handler(
        dir: &Path,
        deny: &[&str],
        fallback: Option<&str>,
        edit: impl FnOnce(&mut StaticFiles),
    ) -> StaticFilesHandler {
        let mut s = schema(dir, fallback);
        s.deny = deny.iter().map(|d| (*d).to_owned()).collect();
        edit(&mut s);
        StaticFilesHandler::new(StaticFilesConfig::from_schema("t", &s).unwrap())
    }

    // Regression caught: `deny` is parsed and checked but never applied, so a denied file
    // is served; or it is compared without folding, so `/dump.SQL` (which a
    // case-insensitive filesystem opens as `dump.sql`) is served; or a denied path falls
    // back to the shell, so the answer tells a denied name from a missing one.
    #[tokio::test]
    async fn deny_suffix_makes_matching_files_404_with_no_fallback() {
        let dir = dump_root();
        let p = dir.path();
        // The same names as a case-sensitive filesystem holds them.
        for name in ["dump.SQL", "Dump.Sql", "dump.\u{17f}ql"] {
            put(p, name, b"SECRET=1", 1_000_000_000);
        }
        // An entry is folded too: `.SQL` in the config denies `dump.sql`.
        for entry in [".sql", ".SQL", "sql", "dump.sql"] {
            let h = deny_handler(p, &[entry], Some("shell.html"), |_| {});
            for path in [
                "/dump.sql",
                "/dump.SQL",
                "/Dump.Sql",
                "/dump.\u{17f}ql",
                "/old.sql/x.txt",
                "/old.SQL/x.txt",
            ] {
                if entry == "dump.sql" && path.starts_with("/old") {
                    continue;
                }
                for method in [Method::GET, Method::HEAD] {
                    let r = h.run(&request(method, path)).await;
                    assert_bare(r, StatusCode::NOT_FOUND, &format!("{entry} {path}")).await;
                }
            }
            // A miss still falls back: only a denied name does not.
            assert_eq!(get(&h, "/nothing").await.1, b"shell", "{entry}");
        }
    }

    // Regression caught: `deny` is applied to the typed path only, so a denied file is
    // reached as a directory's `index`, as a `try_files` candidate the template built, or
    // a denied name stops the lookup where a missing one would have passed on.
    #[tokio::test]
    async fn deny_holds_on_index_and_try_files_candidates() {
        let dir = dump_root();
        let p = dir.path();
        std::fs::create_dir(p.join("d")).unwrap();
        put(p, "d/index.sql", b"SECRET=3", 1_000_000_000);
        put(p, "d/index.txt", b"listing", 1_000_000_000);
        // `index`: the denied name is skipped, never opened; the next name answers.
        let h = deny_handler(p, &[".sql"], None, |s| {
            s.index = vec!["index.sql".to_owned(), "index.txt".to_owned()];
        });
        assert_eq!(get(&h, "/d/").await, (StatusCode::OK, b"listing".to_vec()));
        let h = deny_handler(p, &[".sql"], None, |s| {
            s.index = vec!["index.sql".to_owned()];
        });
        assert_eq!(get(&h, "/d/").await, (StatusCode::NOT_FOUND, Vec::new()));
        // With the default `index`, a deny entry that covers it turns the listing off.
        put(p, "d/index.html", b"home", 1_000_000_000);
        let h = deny_handler(p, &[".html"], None, |_| {});
        assert_eq!(get(&h, "/d/").await, (StatusCode::NOT_FOUND, Vec::new()));
        // `try_files`: `/dump.s` expands to `dump.sql`, in any case the template spells.
        // (A suffix that is denied with every path, `{path}.sql`, is refused at build.)
        for template in ["{path}ql", "{path}QL", "{path}ql.gz"] {
            let h = deny_handler(p, &[".sql"], None, |s| {
                s.try_files = vec![template.to_owned()];
            });
            put(p, "dump.sql.gz", b"GZ:secret", 1_000_000_001);
            assert_eq!(
                get(&h, "/dump.s").await,
                (StatusCode::NOT_FOUND, Vec::new()),
                "{template}"
            );
            // The typed path is checked before any template is.
            assert_eq!(get(&h, "/dump.sql").await.0, StatusCode::NOT_FOUND);
        }
        // A denied candidate is skipped: the next entry, then the fallback, answer.
        let h = deny_handler(p, &[".sql"], Some("shell.html"), |s| {
            s.try_files = vec!["{path}ql".to_owned(), "{path}.txt".to_owned()];
        });
        put(p, "dump.s.txt", b"notes", 1_000_000_000);
        assert_eq!(
            get(&h, "/dump.s").await,
            (StatusCode::OK, b"notes".to_vec())
        );
        assert_eq!(
            get(&h, "/old.s").await,
            (StatusCode::OK, b"shell".to_vec()),
            "/old.s expands to the directory old.sql, then old.s.txt: a miss"
        );
    }

    // Regression caught: a `fallback` or error page that `deny` covers is accepted, so
    // the config names a file that can never be sent and says nothing.
    #[test]
    fn a_denied_fallback_or_error_page_is_refused_at_build() {
        let dir = pages_root();
        let p = dir.path();
        std::fs::write(p.join("shell.html"), b"shell").unwrap();
        for entry in [".html", ".HTML", "l"] {
            let mut s = schema(p, Some("shell.html"));
            s.deny = vec![entry.to_owned()];
            let e = refused(&s);
            assert!(e.contains("fallback") && e.contains("deny"), "{entry}: {e}");
            let mut s = schema(p, None);
            s.deny = vec![entry.to_owned()];
            s.error_pages.insert(404, "errors/404.html".to_owned());
            let e = refused(&s);
            assert!(e.contains("error_pages 404") && e.contains("deny"), "{e}");
        }
        // A deny entry on the directory the page is in covers the page too.
        let mut s = schema(p, None);
        s.deny = vec!["rrors".to_owned()];
        s.error_pages.insert(500, "errors/500.html".to_owned());
        assert!(refused(&s).contains("error_pages 500"));
        // Entries that cover neither are fine.
        let mut s = schema(p, Some("shell.html"));
        s.deny = vec![".sql".to_owned(), ".txt".to_owned()];
        s.error_pages.insert(404, "errors/404.html".to_owned());
        assert!(StaticFilesConfig::from_schema("t", &s).is_ok());
    }

    // Regression caught: the per-request code trusts the build-time refusal, so a
    // fallback or error page whose name is denied, hidden or a backup is opened and sent
    // whenever a config reaches it by another way (a later key, a reload path, a caller
    // that builds its own lookup).
    #[test]
    fn a_denied_fallback_or_error_page_is_not_sent_at_request_time() {
        let dir = pages_root();
        let p = dir.path();
        for name in ["shell.html", ".env", "page.bak", "a\u{200b}b.html"] {
            std::fs::write(p.join(name), b"shell").unwrap();
        }
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let root = rustix::fs::open(p, flags, Mode::empty()).unwrap();
        let lookup = |deny| Lookup {
            fallback: Some("shell.html"),
            index: &[],
            try_files: &[],
            encodings: &[],
            deny,
        };
        let deny = [".html".to_owned()];
        assert!(matches!(
            fall_back(&root, &lookup(&deny)),
            Resolved::NotFound
        ));
        assert!(error_page(&root, "errors/404.html", &deny, true).is_none());
        assert!(error_page(&root, "errors/404.HTML", &deny, true).is_none());
        for name in [".env", "page.bak", "a\u{200b}b.html"] {
            assert!(error_page(&root, name, &[], true).is_none(), "{name:?}");
        }
        // Without the entry both are read, so the refusals above are the checks' doing.
        assert!(matches!(
            fall_back(&root, &lookup(&[])),
            Resolved::File { .. }
        ));
        let (media, bytes, _) = error_page(&root, "errors/404.html", &[], true).unwrap();
        assert_eq!(
            (media, &bytes[..]),
            ("text/html; charset=utf-8", &b"<h1>gone</h1>"[..])
        );
    }

    // Regression caught: a denied file is sent through its pre-compressed sibling, either
    // by negotiation or by asking for the sibling's own name; or a sibling whose name is
    // denied is opened and sent.
    #[tokio::test]
    async fn deny_holds_on_sidecars_in_both_directions() {
        let dir = dump_root();
        let p = dir.path();
        put(p, "dump.sql.br", b"BR:secret", 1_000_000_001);
        put(p, "dump.sql.gz", b"GZ:secret", 1_000_000_001);
        put(p, "dump.SQL.GZ", b"GZ:secret", 1_000_000_001);
        put(p, "dump.sql.zst", b"ZSTD:secret", 1_000_000_001);
        put(p, "a.css", CSS, 1_000_000_000);
        put(p, "a.css.br", CSS_BR, 1_000_000_060);
        put(p, "a.css.gz", CSS_GZ, 1_000_000_062);
        // A denied original: not by negotiation, and not at its compressed copies' own
        // names, whether or not this handler looks for sidecars.
        for precompressed in [vec![Br, Zst, Gz], Vec::new()] {
            let h = deny_handler(p, &[".sql"], None, |s| s.precompressed = precompressed);
            for path in [
                "/dump.sql",
                "/dump.sql.br",
                "/dump.sql.gz",
                "/dump.SQL.GZ",
                "/dump.sql.zst",
            ] {
                let r = h.run(&accepting(Method::GET, path, "br, zstd, gzip")).await;
                assert_bare(r, StatusCode::NOT_FOUND, path).await;
            }
            // Other files keep their sidecars.
            if !h.config.precompressed.is_empty() {
                let r = h.run(&accepting(Method::GET, "/a.css", "br")).await;
                assert_eq!(header(&r, CONTENT_ENCODING), "br");
                assert_eq!(body(r).await, CSS_BR);
            }
        }
        // A denied sidecar name is never opened: the next coding, or the file, answers.
        for entry in [".br", ".css.br", ".CSS.BR", "r"] {
            let h = deny_handler(p, &[entry], None, |s| s.precompressed = vec![Br, Gz]);
            let r = h.run(&accepting(Method::GET, "/a.css", "br")).await;
            assert_original(r, entry).await;
            let r = h.run(&accepting(Method::GET, "/a.css", "br, gzip")).await;
            assert_eq!(header(&r, CONTENT_ENCODING), "gzip", "{entry}");
            assert_eq!(body(r).await, CSS_GZ, "{entry}");
            let r = h.run(&accepting(Method::GET, "/a.css.br", "br")).await;
            assert_bare(r, StatusCode::NOT_FOUND, entry).await;
        }
    }

    // Regression caught: `deny` matches anywhere in a name instead of at its end, is
    // shared between handlers, or replaces the built-in refusals instead of adding to them.
    #[tokio::test]
    async fn deny_does_not_affect_other_files() {
        let dir = dump_root();
        let p = dir.path();
        for name in ["sql", "dump.sql.txt", "sqlx", "a.br", ".env", "x.bak"] {
            put(p, name, b"plain", 1_000_000_000);
        }
        let h = deny_handler(p, &[".sql"], None, |_| {});
        for path in ["/a.txt", "/sql", "/dump.sql.txt", "/sqlx", "/a.br"] {
            assert_eq!(get(&h, path).await.0, StatusCode::OK, "{path}");
        }
        // The built-in refusals hold whatever `deny` lists.
        for path in ["/.env", "/x.bak"] {
            assert_eq!(get(&h, path).await.0, StatusCode::NOT_FOUND, "{path}");
        }
        // Another handler over the same root, without the entry, serves the file.
        let h = deny_handler(p, &[], None, |_| {});
        assert_eq!(
            get(&h, "/dump.sql").await,
            (StatusCode::OK, b"SECRET=1".to_vec())
        );
        // At the documented maximum (16 entries of 32 characters) every entry is applied.
        let mut entries: Vec<String> = (0..15).map(|i| format!("{i:x>32}")).collect();
        entries.push(format!("{:y>28}.sql", ""));
        put(p, &format!("{:y>28}.sql", ""), b"SECRET", 1_000_000_000);
        let refs: Vec<&str> = entries.iter().map(String::as_str).collect();
        let h = deny_handler(p, &refs, None, |_| {});
        let last = format!("/{:y>28}.sql", "");
        assert_eq!(get(&h, &last).await.0, StatusCode::NOT_FOUND);
        assert_eq!(get(&h, "/dump.sql").await.0, StatusCode::OK);
    }

    /// Every non-ASCII spelling a case-folding filesystem may accept for an ASCII name:
    /// the deny entry, the name on disk, and the same name as a request may spell it.
    /// From a probe of every code point on APFS plus the Unicode full case folding and
    /// canonical decomposition tables (see `fold`).
    const FOLDED_SPELLINGS: [(&str, &str, &str); 14] = [
        (".tfstate", "t.tfstate", "t.tf\u{fb06}ate"),
        (".tfstate", "t.tfstate", "t.tf\u{fb05}ate"),
        (".class", "a.class", "a.cla\u{df}"),
        (".class", "a.class", "a.CLA\u{1e9e}"),
        (".diff", "a.diff", "a.di\u{fb00}"),
        (".config", "a.config", "a.con\u{fb01}g"),
        (".flac", "a.flac", "a.\u{fb02}ac"),
        (".office", "a.office", "a.o\u{fb03}ce"),
        (".raffle", "a.raffle", "a.ra\u{fb04}e"),
        (".sql", "a.sql", "a.\u{17f}ql"),
        (".pkcs", "a.pkcs", "a.p\u{212a}cs"),
        (".ini", "a.ini", "a.\u{131}n\u{131}"),
        (".ini", "a.ini", "a.\u{130}N\u{130}"),
        // A whole-name entry.
        ("staff", "staff", "sta\u{fb00}"),
    ];

    // Regression caught: `deny` folds letter case, the long s and the Kelvin sign only,
    // so on a case-folding filesystem `/t.tf%EF%AC%86ate` (U+FB06, the st ligature) opens
    // `t.tfstate` past `deny = [".tfstate"]`; the same for a sharp s (`ss`), the ff, fi,
    // fl, ffi and ffl ligatures and a dotless or dotted i.
    #[tokio::test]
    async fn deny_holds_for_every_spelling_a_case_folding_filesystem_accepts() {
        for (entry, on_disk, spelled) in FOLDED_SPELLINGS {
            let dir = tempdir();
            let p = dir.path();
            // On a case-sensitive filesystem these are two files; on a folding one, one.
            put(p, on_disk, b"SECRET=1", 1_000_000_000);
            put(p, spelled, b"SECRET=1", 1_000_000_000);
            std::fs::create_dir(p.join("d")).unwrap();
            put(p, "shell.html", b"shell", 1_000_000_000);
            // Without the entry the spelling reaches the file: the 404s below are `deny`'s.
            let h = deny_handler(p, &[], None, |_| {});
            assert_eq!(
                get(&h, &format!("/{spelled}")).await,
                (StatusCode::OK, b"SECRET=1".to_vec()),
                "{spelled:?}"
            );
            let h = deny_handler(p, &[entry], Some("shell.html"), |s| {
                s.precompressed = vec![Gz];
            });
            for path in [
                format!("/{spelled}"),
                format!("/{on_disk}"),
                format!("/{spelled}.gz"),
            ] {
                let r = h.run(&request(Method::GET, &path)).await;
                assert_bare(r, StatusCode::NOT_FOUND, &format!("{entry} {path:?}")).await;
            }
            // The same through a template and as a directory's index name.
            let h = deny_handler(p, &[entry], None, |s| {
                s.try_files = vec!["{path}".to_owned()];
            });
            let (status, _) = get(&h, &format!("/{spelled}")).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "try_files {spelled:?}");
            put(p, &format!("d/{on_disk}"), b"SECRET=2", 1_000_000_000);
            put(p, &format!("d/{spelled}"), b"SECRET=2", 1_000_000_000);
            let h = deny_handler(p, &[entry], None, |s| s.index = vec![spelled.to_owned()]);
            let (status, _) = get(&h, "/d/").await;
            assert_eq!(status, StatusCode::NOT_FOUND, "index {spelled:?}");
            // And a fallback or error page spelled that way is refused at build.
            let mut s = schema(p, Some(spelled));
            s.deny = vec![entry.to_owned()];
            assert!(refused(&s).contains("fallback"), "{spelled:?}");
            let mut s = schema(p, None);
            s.deny = vec![entry.to_owned()];
            s.error_pages.insert(404, spelled.to_owned());
            assert!(refused(&s).contains("error_pages 404"), "{spelled:?}");
        }
    }

    // Regression caught: the built-in backup suffixes miss a spelling the filesystem
    // folds to one (`a.or\u{131}g` for `a.orig` where case is compared in upper case,
    // `a.ba\u{212a}` for `a.bak`); or the folding is done by refusing the code points, so
    // an ordinary name with a sharp s or a ligature is no longer served.
    #[tokio::test]
    async fn folding_refuses_backup_spellings_and_still_serves_ordinary_names() {
        let dir = tempdir();
        let p = dir.path();
        put(p, "shell.html", b"shell", 1_000_000_000);
        for name in ["a.orig", "a.bak", "a.save"] {
            put(p, name, b"SECRET", 1_000_000_000);
        }
        let spelled = [
            "a.or\u{131}g",
            "a.OR\u{130}G",
            "a.ba\u{212a}",
            "a.\u{17f}ave",
        ];
        for name in spelled {
            put(p, name, b"SECRET", 1_000_000_000);
        }
        let ordinary = [
            "stra\u{df}e.html",
            "GRO\u{1e9e}.txt",
            "Fu\u{df}",
            "\u{fb01}sh.css",
            "o\u{fb03}ce.txt",
            "\u{131}\u{15f}\u{131}k.txt",
            "\u{130}stanbul.txt",
            "1\u{212a}.txt",
        ];
        for name in ordinary {
            put(p, name, b"fine", 1_000_000_000);
        }
        for deny in [&[][..], &[".sql", ".tfstate"][..]] {
            let h = deny_handler(p, deny, Some("shell.html"), |_| {});
            for name in spelled {
                let r = h.run(&request(Method::GET, &format!("/{name}"))).await;
                assert_bare(r, StatusCode::NOT_FOUND, name).await;
            }
            for name in ordinary {
                assert_eq!(
                    get(&h, &format!("/{name}")).await,
                    (StatusCode::OK, b"fine".to_vec()),
                    "{name:?}"
                );
            }
        }
    }

    // Regression caught: `fold` maps a code point to the wrong ASCII text, or leaves one
    // of the probed code points alone.
    #[test]
    fn fold_maps_every_probed_code_point_to_its_ascii_form() {
        for (from, to) in [
            ("\u{df}", "ss"),
            ("\u{1e9e}", "ss"),
            ("\u{17f}", "s"),
            ("\u{212a}", "k"),
            ("\u{130}", "i"),
            ("\u{131}", "i"),
            ("\u{fb00}", "ff"),
            ("\u{fb01}", "fi"),
            ("\u{fb02}", "fl"),
            ("\u{fb03}", "ffi"),
            ("\u{fb04}", "ffl"),
            ("\u{fb05}", "st"),
            ("\u{fb06}", "st"),
            ("\u{37e}", ";"),
            ("\u{1fef}", "`"),
            // APFS reads U+0149 as U+02BC and `n` (probed in the fix wave).
            ("\u{149}", "\u{2bc}n"),
            ("A.Bak", "a.bak"),
            ("\u{c4}\u{d6}", "\u{e4}\u{f6}"),
        ] {
            assert_eq!(fold(from), to, "{from:?}");
        }
    }

    // Regression caught: a backup's compressed copy is served at its own name
    // (`/site.bak.gz`), because only the last ending was looked at; or only one compressed
    // ending is taken off, so `/dump.sql.gz.br` passes `deny = [".sql"]`.
    #[tokio::test]
    async fn a_compressed_copy_of_a_backup_file_is_never_served() {
        let dir = tempdir();
        let p = dir.path();
        let refused_names = [
            "site.bak",
            "site.bak.gz",
            "site.bak.br",
            "site.bak.zst",
            "site.BAK.GZ",
            "Site.Bak.Br",
            "notes.txt~.gz",
            "notes.txt~.GZ",
            "a.swp.zst",
            "a.\u{17f}wp.zst",
            "dump.old.gz.br",
            "dump.old.zst.gz.br",
            "x.orig.gz",
            "x.tmp.br",
            "x.save.gz",
            "x.swo.gz",
        ];
        for name in refused_names {
            put(p, name, b"SECRET=1", 1_000_000_000);
        }
        for name in ["app.js", "app.js.gz", "shell.html", "bak.gz", "data.gz.txt"] {
            put(p, name, b"fine", 1_000_000_000);
        }
        std::fs::create_dir(p.join("old.bak.gz")).unwrap();
        put(p, "old.bak.gz/x.txt", b"SECRET=2", 1_000_000_000);
        for precompressed in [Vec::new(), vec![Br, Zst, Gz]] {
            let h = deny_handler(p, &[], Some("shell.html"), |s| {
                s.precompressed = precompressed;
            });
            for name in refused_names.iter().chain(&["old.bak.gz/x.txt"]) {
                for method in [Method::GET, Method::HEAD] {
                    let r = h
                        .run(&accepting(method, &format!("/{name}"), "br, zstd, gzip"))
                        .await;
                    assert_bare(r, StatusCode::NOT_FOUND, name).await;
                }
            }
            // An ordinary compressed file, and names that only hold the words.
            for name in ["app.js.gz", "bak.gz", "data.gz.txt"] {
                let (status, b) = get(&h, &format!("/{name}")).await;
                assert_eq!(
                    (status, b.as_slice()),
                    (StatusCode::OK, &b"fine"[..]),
                    "{name}"
                );
            }
        }
        // A template that builds the name: skipped, so a miss, then the fallback. (One
        // that builds such a name from every path, `{path}.bak.gz`, is refused at build.)
        for template in ["{path}ak.gz", "{path}AK.GZ", "{path}ld.gz.br"] {
            let stem = if template.contains("ld") {
                "/dump.o"
            } else {
                "/site.b"
            };
            let h = lookup_handler(p, None, &["index.html"], &[template]);
            assert_eq!(
                get(&h, stem).await,
                (StatusCode::NOT_FOUND, Vec::new()),
                "{template}"
            );
            let h = lookup_handler(p, Some("shell.html"), &["index.html"], &[template]);
            assert_eq!(
                get(&h, stem).await,
                (StatusCode::OK, b"fine".to_vec()),
                "{template}"
            );
        }
        // `deny` takes off every compressed ending too, and sees each form on the way.
        put(p, "dump.sql.gz.br", b"SECRET=3", 1_000_000_000);
        put(p, "dump.SQL.Zst.GZ", b"SECRET=3", 1_000_000_000);
        for entry in [".sql", ".sql.gz", "sql.gz.br"] {
            let h = deny_handler(p, &[entry], Some("shell.html"), |_| {});
            let r = h.run(&request(Method::GET, "/dump.sql.gz.br")).await;
            assert_bare(r, StatusCode::NOT_FOUND, entry).await;
        }
        let h = deny_handler(p, &[".sql"], Some("shell.html"), |_| {});
        let r = h.run(&request(Method::GET, "/dump.SQL.Zst.GZ")).await;
        assert_bare(r, StatusCode::NOT_FOUND, "upper case, two endings").await;
    }

    // Regression caught: `index`, `fallback` and `error_pages` are checked by a rule that
    // misses a backup's compressed copy, so a config may name one and serve it.
    #[test]
    fn an_index_fallback_or_error_page_named_like_a_compressed_backup_is_refused_at_build() {
        let dir = tempdir();
        let p = dir.path();
        for name in ["x.bak.gz", "x.BAK.GZ", "x.html~.br", "x.old.gz.zst"] {
            std::fs::write(p.join(name), b"x").unwrap();
            let mut s = schema(p, None);
            s.index = vec![name.to_owned()];
            let e = refused(&s);
            assert!(
                e.contains("index") && e.contains("non-hidden"),
                "{name}: {e}"
            );
            let e = refused(&schema(p, Some(name)));
            assert!(
                e.contains("fallback") && e.contains("backup"),
                "{name}: {e}"
            );
            let mut s = schema(p, None);
            s.error_pages.insert(404, name.to_owned());
            let e = refused(&s);
            assert!(
                e.contains("error_pages 404") && e.contains("backup"),
                "{name}: {e}"
            );
        }
        // An ordinary compressed file may be any of the three.
        std::fs::write(p.join("x.html.gz"), b"x").unwrap();
        let mut s = schema(p, Some("x.html.gz"));
        s.index = vec!["x.html.gz".to_owned()];
        s.error_pages.insert(404, "x.html.gz".to_owned());
        assert!(StaticFilesConfig::from_schema("t", &s).is_ok());
    }

    // Regression caught: the built-in lookups that do not go through `never_served`
    // (`index_of`, `fall_back`) open a backup's compressed copy when handed one.
    #[test]
    fn is_hidden_covers_compressed_copies_whoever_asks() {
        for name in [
            "x.bak.gz",
            "x.bak.br",
            "x.bak.zst",
            "x.BAK.GZ",
            "x~.gz",
            "x.swp.gz.br",
            "x.ba\u{212a}.gz",
            "~.gz",
        ] {
            assert!(is_hidden(name), "{name}");
            assert!(has_hidden_segment(&format!("d/{name}/y.txt")), "{name}");
        }
        for name in [
            "x.gz",
            "app.js.gz",
            "bak.gz",
            "x.bak.gzip",
            "x.bakgz",
            "x.gz.txt",
        ] {
            assert!(!is_hidden(name), "{name}");
        }
    }

    // Regression caught: HEAD on an error reads the whole page to throw it away; or its
    // status or headers differ from GET's.
    #[tokio::test]
    async fn head_on_an_error_matches_get_and_does_not_read_the_page() {
        let dir = pages_root();
        let p = dir.path();
        let big = std::fs::File::create(p.join("big.bin")).unwrap();
        big.set_len(MAX_FILE_LEN + 1).unwrap();
        let h = pages_handler(p, &ALL_PAGES, &[]);
        for path in ["/missing", "/big.bin", "/.env"] {
            let get = h.run(&request(Method::GET, path)).await;
            let head = h.run(&request(Method::HEAD, path)).await;
            assert_eq!(head.status(), get.status(), "{path}");
            assert_eq!(head.headers(), get.headers(), "{path}");
            assert!(!get.body().is_empty() && head.body().is_empty(), "{path}");
        }
        // A page that cannot be sent: both say so the same way.
        let f = std::fs::File::create(p.join("errors/404.html")).unwrap();
        f.set_len(MAX_FILE_LEN + 1).unwrap();
        for method in [Method::GET, Method::HEAD] {
            let r = h.run(&request(method, "/missing")).await;
            assert_bare(r, StatusCode::NOT_FOUND, "over the cap").await;
        }
        f.set_len(5).unwrap();
        // The read itself, counted on this thread.
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let root = rustix::fs::open(p, flags, Mode::empty()).unwrap();
        let reads = || ERROR_PAGE_READS.with(std::cell::Cell::get);
        let before = reads();
        let (media, bytes, _) = error_page(&root, "errors/404.html", &[], false).unwrap();
        assert_eq!((media, bytes.len()), ("text/html; charset=utf-8", 0));
        assert_eq!(reads(), before, "HEAD read the page");
        let (media, bytes, _) = error_page(&root, "errors/404.html", &[], true).unwrap();
        assert_eq!((media, bytes.len()), ("text/html; charset=utf-8", 5));
        assert_eq!(reads(), before + 1);
    }

    // Regression caught: only a file over the cap reaches the 500 page; when the blocking
    // lookup itself fails (`Resolved::Failed`) the 500 has no page, or the page is skipped
    // because the failed task is asked for it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_lookup_is_a_500_with_its_page() {
        let dir = pages_root();
        let mut h = pages_handler(dir.path(), &ALL_PAGES, &[]);
        h.before_open = Some(Arc::new(|| {
            panic!("the lookup failed (expected in this test)")
        }));
        let r = h.run(&request(Method::GET, "/a.txt")).await;
        assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(header(&r, CONTENT_TYPE), "text/html; charset=utf-8");
        assert_eq!(body(r).await, b"<h1>broken</h1>");
        let r = h.run(&request(Method::HEAD, "/a.txt")).await;
        assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(body(r).await.is_empty());
        // Without a 500 page: the bare status.
        let mut h = pages_handler(dir.path(), &[(404, "errors/404.html")], &[]);
        h.before_open = Some(Arc::new(|| {
            panic!("the lookup failed (expected in this test)")
        }));
        let r = h.run(&request(Method::GET, "/a.txt")).await;
        assert_bare(r, StatusCode::INTERNAL_SERVER_ERROR, "no page").await;
    }

    // Regression caught (branch review I1): `If-Match` and `If-Unmodified-Since` are
    // ignored, so a range request guarded by one is sent a slice of a file that is not the
    // one the client holds the rest of. Or the 412 carries a body, an error page, a media
    // type or a range.
    #[tokio::test]
    async fn a_failed_precondition_is_a_412_with_validators_and_no_body() {
        use http::header::{IF_MATCH, IF_UNMODIFIED_SINCE};
        let (dir, h) = validated();
        std::fs::create_dir(dir.path().join("errors")).unwrap();
        std::fs::write(dir.path().join("errors/e.html"), b"<h1>page</h1>").unwrap();
        let mut s = schema(dir.path(), None);
        s.error_pages = [404, 405, 500]
            .into_iter()
            .map(|code| (code, "errors/e.html".to_owned()))
            .collect();
        let paged = StaticFilesHandler::new(StaticFilesConfig::from_schema("t", &s).unwrap());
        let full = h.run(&request(Method::GET, "/a.txt")).await;
        let (etag, date) = (header(&full, ETAG), header(&full, LAST_MODIFIED));
        const EPOCH: &str = "Thu, 01 Jan 1970 00:00:00 GMT";
        let failing: [&[(http::HeaderName, &str)]; 6] = [
            &[(IF_MATCH, &etag)],
            &[(IF_MATCH, "\"5-de0b6b3a7640000\"")],
            &[(IF_MATCH, &etag), (RANGE, "bytes=0-1")],
            &[(IF_MATCH, "\"x\""), (IF_NONE_MATCH, "*")],
            &[(IF_UNMODIFIED_SINCE, EPOCH)],
            &[(IF_UNMODIFIED_SINCE, EPOCH), (RANGE, "bytes=0-1")],
        ];
        for h in [&h, &paged] {
            for method in [Method::GET, Method::HEAD] {
                for headers in failing {
                    let what = format!("{method} {headers:?}");
                    let r = h.run(&conditional(method.clone(), "/a.txt", headers)).await;
                    assert_eq!(r.status(), StatusCode::PRECONDITION_FAILED, "{what}");
                    assert_eq!(header(&r, ETAG), etag, "{what}");
                    assert_eq!(header(&r, LAST_MODIFIED), date, "{what}");
                    for name in [CONTENT_TYPE, ACCEPT_RANGES, CONTENT_RANGE, VARY] {
                        assert!(r.headers().get(&name).is_none(), "{what} {name}");
                    }
                    let head = r.extensions().get::<HeadLength>().copied();
                    assert_eq!(
                        head,
                        (method == Method::HEAD).then_some(HeadLength(0)),
                        "{what}"
                    );
                    assert!(body(r).await.is_empty(), "{what}");
                }
            }
        }
        // A precondition that holds changes nothing: the range is cut, the 304 is a 304.
        let passing: [(&[(http::HeaderName, &str)], StatusCode); 6] = [
            (&[(IF_MATCH, "*")], StatusCode::OK),
            (
                &[(IF_MATCH, "*"), (RANGE, "bytes=0-1")],
                StatusCode::PARTIAL_CONTENT,
            ),
            (
                &[(IF_MATCH, "*"), (IF_NONE_MATCH, &etag)],
                StatusCode::NOT_MODIFIED,
            ),
            (&[(IF_UNMODIFIED_SINCE, &date)], StatusCode::OK),
            (
                &[(IF_UNMODIFIED_SINCE, &date), (RANGE, "bytes=0-1")],
                StatusCode::PARTIAL_CONTENT,
            ),
            (&[(IF_UNMODIFIED_SINCE, "yesterday")], StatusCode::OK),
        ];
        for (headers, want) in passing {
            let r = h.run(&conditional(Method::GET, "/a.txt", headers)).await;
            assert_eq!(r.status(), want, "{headers:?}");
        }
        // The file the client's date named has been replaced by a later one: no slice.
        set_mtime(&dir.path().join("a.txt"), 1_000_000_001);
        let guarded = [(IF_UNMODIFIED_SINCE, date.as_str()), (RANGE, "bytes=0-1")];
        let r = h.run(&conditional(Method::GET, "/a.txt", &guarded)).await;
        assert_eq!(r.status(), StatusCode::PRECONDITION_FAILED);
        assert!(body(r).await.is_empty());
        // A missing file is a 404 whatever the precondition says.
        let r = h
            .run(&conditional(Method::GET, "/nope", &[(IF_MATCH, "*")]))
            .await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }

    // Regression caught: a 412 from a handler with `precompressed` set carries no `Vary`,
    // so a cache reuses it for a request with another `Accept-Encoding`; or the
    // precondition is judged against the original when a sidecar answers.
    #[tokio::test]
    async fn a_412_carries_vary_when_precompressed_is_set_and_judges_the_sidecar() {
        use http::header::IF_UNMODIFIED_SINCE;
        let dir = css_root();
        let h = sidecar_handler(dir.path(), &[Br]);
        // The original's own date: the sidecar that answers `br` is a minute later.
        let date = "Sun, 09 Sep 2001 01:46:40 GMT";
        let r = h
            .run(&conditional(
                Method::GET,
                "/a.css",
                &[(IF_UNMODIFIED_SINCE, date), (ACCEPT_ENCODING, "br")],
            ))
            .await;
        assert_eq!(r.status(), StatusCode::PRECONDITION_FAILED);
        assert_eq!(header(&r, VARY), "Accept-Encoding");
        assert_eq!(header(&r, LAST_MODIFIED), "Sun, 09 Sep 2001 01:47:40 GMT");
        assert!(r.headers().get(CONTENT_ENCODING).is_none());
        assert!(body(r).await.is_empty());
        let r = h
            .run(&conditional(
                Method::GET,
                "/a.css",
                &[(IF_UNMODIFIED_SINCE, date)],
            ))
            .await;
        assert_original(r, "the original is not later than its own date").await;
    }

    thread_local! {
        /// What `tracing` wrote on this thread since [`capture_logs`] was called on it.
        static LOG_LINES: std::cell::RefCell<Option<Vec<u8>>> =
            const { std::cell::RefCell::new(None) };
    }

    /// Starts keeping what `tracing` writes on this thread; [`logged`] reads it.
    ///
    /// The subscriber is the process's one global default, set once, and writes to the
    /// thread it is called on. A default scoped to one thread would not do: `tracing`
    /// caches whether a call site is enabled when a thread first reaches it, and another
    /// test's thread, with no subscriber, can be the first.
    fn capture_logs() {
        struct Sink;
        impl std::io::Write for Sink {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                LOG_LINES.with(|l| {
                    if let Some(lines) = l.borrow_mut().as_mut() {
                        lines.extend_from_slice(b);
                    }
                });
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        static GLOBAL: std::sync::Once = std::sync::Once::new();
        GLOBAL.call_once(|| {
            let subscriber = tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(|| Sink)
                .finish();
            tracing::subscriber::set_global_default(subscriber).unwrap();
            tracing::callsite::rebuild_interest_cache();
        });
        LOG_LINES.with(|l| *l.borrow_mut() = Some(Vec::new()));
    }

    /// The lines captured on this thread that hold `part`.
    fn logged(part: &str) -> Vec<String> {
        let text = LOG_LINES.with(|l| l.borrow().clone()).unwrap_or_default();
        String::from_utf8(text)
            .unwrap()
            .lines()
            .filter(|l| l.contains(part))
            .map(str::to_owned)
            .collect()
    }

    // Regression caught (branch review I3): an error page that can no longer be sent
    // leaves no trace, so the operator learns of it from a blank 404; or every such 404
    // writes a line, and a scan of missing paths floods the log.
    // Current-thread runtime: the line is written on this thread, where the capture is.
    #[tokio::test]
    async fn an_error_page_that_cannot_be_sent_is_logged_once_per_change_of_state() {
        let dir = pages_root();
        let p = dir.path();
        let h = pages_handler(p, &ALL_PAGES, &[]);
        capture_logs();
        let lines = |part: &str| logged(part).len();
        let page = p.join("errors/404.html");
        for _ in 0..3 {
            h.run(&request(Method::GET, "/missing")).await;
        }
        assert_eq!(lines("error page"), 0, "a page that is sent is not logged");
        // The page goes: one line for a flood of 404s, GET and HEAD.
        std::fs::remove_file(&page).unwrap();
        for method in [Method::GET, Method::HEAD, Method::GET, Method::GET] {
            let r = h.run(&request(method, "/missing")).await;
            assert_bare(r, StatusCode::NOT_FOUND, "gone").await;
        }
        assert_eq!(lines("error page"), 1);
        // It names the handler, the status and the configured path, and is a warning.
        let line = logged("error page").remove(0);
        for part in [
            "WARN",
            "handler=\"t\"",
            "status=404",
            "page=\"errors/404.html\"",
        ] {
            assert!(line.contains(part), "{part} not in {line}");
        }
        // Each status has its own state.
        let r = h.run(&request(Method::POST, "/a.txt")).await;
        assert_eq!(body(r).await, b"no such method");
        assert_eq!(lines("error page"), 1);
        std::fs::remove_file(p.join("errors/405.txt")).unwrap();
        for _ in 0..2 {
            h.run(&request(Method::POST, "/a.txt")).await;
        }
        assert_eq!(lines("status=405"), 1);
        assert_eq!(lines("error page"), 2);
        // Back, sent, and gone again: a change of state, so one more line.
        std::fs::write(&page, b"<h1>gone</h1>").unwrap();
        let r = h.run(&request(Method::GET, "/missing")).await;
        assert_eq!(body(r).await, b"<h1>gone</h1>");
        assert_eq!(lines("status=404"), 1);
        std::fs::remove_file(&page).unwrap();
        for _ in 0..3 {
            h.run(&request(Method::GET, "/missing")).await;
        }
        assert_eq!(lines("status=404"), 2);
        assert_eq!(lines("error page"), 3);
    }

    // ---- Names and paths (fix wave E) ----

    // Regression caught (attacker): with `try_files` set the trailing `/` is trimmed, so
    // `/report.pdf/` serves `report.pdf` through the bare `{path}` template, at a URL
    // that an exact or suffix path rule on `/report.pdf` does not match. Or the fix
    // breaks clean URLs: `/about/` from `about.html`, `/blog/` from `blog/index.html`.
    #[tokio::test]
    async fn try_files_never_serves_a_file_at_a_trailing_slash_through_the_bare_path() {
        let dir = tempdir();
        let p = dir.path();
        std::fs::write(p.join("report.pdf"), b"%PDF").unwrap();
        std::fs::write(p.join("about.html"), b"about").unwrap();
        std::fs::write(p.join("index.html"), b"home").unwrap();
        std::fs::create_dir(p.join("blog")).unwrap();
        std::fs::write(p.join("blog/index.html"), b"blog").unwrap();
        std::fs::write(p.join("plain"), b"plain").unwrap();
        std::fs::write(p.join("plain.html"), b"plain-html").unwrap();
        let all = ["{path}", "{path}.html", "{path}/index.html"];
        let h = lookup_handler(p, None, &["index.html"], &all);
        let ok = |b: &[u8]| (StatusCode::OK, b.to_vec());
        assert_eq!(get(&h, "/report.pdf").await, ok(b"%PDF"));
        assert_eq!(get(&h, "/report.pdf/").await.0, StatusCode::NOT_FOUND);
        let r = h.run(&request(Method::HEAD, "/report.pdf/")).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        // The bare template is passed over, not the request: the next ones answer.
        assert_eq!(get(&h, "/plain").await, ok(b"plain"));
        assert_eq!(get(&h, "/plain/").await, ok(b"plain-html"));
        // Clean URLs, with and without the slash.
        for (path, want) in [
            ("/about", &b"about"[..]),
            ("/about/", b"about"),
            ("/blog", b"blog"),
            ("/blog/", b"blog"),
            ("/", b"home"),
        ] {
            assert_eq!(get(&h, path).await, ok(want), "{path}");
        }
        // Alone, the bare template serves no file at a trailing slash, and the fallback
        // answers as for any path that found nothing.
        let h = lookup_handler(p, None, &["index.html"], &["{path}"]);
        assert_eq!(get(&h, "/report.pdf").await, ok(b"%PDF"));
        assert_eq!(get(&h, "/report.pdf/").await.0, StatusCode::NOT_FOUND);
        assert_eq!(get(&h, "/plain/").await.0, StatusCode::NOT_FOUND);
        let h = lookup_handler(p, Some("index.html"), &["index.html"], &["{path}"]);
        assert_eq!(get(&h, "/report.pdf/").await, ok(b"home"));
        // A link under the bare name is still a 404 at once, slash or not.
        std::os::unix::fs::symlink("report.pdf", p.join("link")).unwrap();
        std::fs::write(p.join("link.html"), b"link-html").unwrap();
        let h = lookup_handler(p, Some("index.html"), &["index.html"], &all);
        assert_eq!(get(&h, "/link").await.0, StatusCode::NOT_FOUND);
        assert_eq!(get(&h, "/link/").await.0, StatusCode::NOT_FOUND);
    }

    // Regression caught (re-review N1): the request-time guard names the one template
    // `{path}`, so any other spelling that adds no name (`{path}/`, whose empty segment
    // the open drops) serves `report.pdf` at `/report.pdf/`. Such templates are refused
    // when the config is built; the handlers here are given them past that check, so the
    // guard is judged on its own.
    #[tokio::test]
    async fn the_trailing_slash_guard_covers_every_template_that_adds_no_name() {
        let dir = tempdir();
        let p = dir.path();
        std::fs::write(p.join("report.pdf"), b"%PDF").unwrap();
        std::fs::write(p.join("about.html"), b"about").unwrap();
        std::fs::create_dir(p.join("blog")).unwrap();
        std::fs::write(p.join("blog/index.html"), b"blog").unwrap();
        let ok = |b: &[u8]| (StatusCode::OK, b.to_vec());
        for nameless in ["{path}/", "{path}.", "{path}/.", "{path}//", "{path}./"] {
            let mut h = lookup_handler(p, None, &["index.html"], &["{path}"]);
            h.config.try_files = ["{path}", nameless, "{path}.html", "{path}/index.html"]
                .map(str::to_owned)
                .into();
            for method in [Method::GET, Method::HEAD] {
                let r = h.run(&request(method, "/report.pdf/")).await;
                assert_eq!(r.status(), StatusCode::NOT_FOUND, "{nameless}");
                assert!(body(r).await.is_empty(), "{nameless}");
            }
            // Clean URLs still answer, with and without the slash.
            for (path, want) in [
                ("/about", &b"about"[..]),
                ("/about/", b"about"),
                ("/blog", b"blog"),
                ("/blog/", b"blog"),
                ("/report.pdf", b"%PDF"),
            ] {
                assert_eq!(get(&h, path).await, ok(want), "{nameless} {path}");
            }
        }
    }

    // Regression caught (re-review N2): the 500 for a file that keeps changing leaves no
    // line, so the operator sees 500s and nothing that says a file is written in place;
    // or every such 500 writes one. Current-thread runtime, as for the error page lines.
    #[tokio::test]
    async fn a_file_that_keeps_changing_is_logged_once_per_change_of_state() {
        use std::io::Write;
        let dir = tempdir();
        let path = dir.path().join("a.txt");
        std::fs::write(&path, b"hello").unwrap();
        std::fs::write(dir.path().join("b.txt"), b"steady").unwrap();
        let mut h = StaticFilesHandler::new(config(dir.path(), None));
        let writing = Arc::new(AtomicBool::new(true));
        h.after_open = Some({
            let (path, writing) = (path.clone(), Arc::clone(&writing));
            Arc::new(move || {
                if writing.load(Ordering::SeqCst) {
                    let mut f = std::fs::File::options().append(true).open(&path).unwrap();
                    f.write_all(b"+").unwrap();
                }
            })
        });
        capture_logs();
        let lines = || logged("kept changing");
        for method in [Method::GET, Method::HEAD, Method::GET] {
            let r = h.run(&request(method, "/a.txt")).await;
            assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);
        }
        assert_eq!(lines().len(), 1, "{:?}", lines());
        // The handler and nothing of the request: no path, as for the error page line.
        let line = lines().remove(0);
        assert!(
            line.contains("WARN") && line.contains("handler=\"t\""),
            "{line}"
        );
        assert!(!line.contains("a.txt"), "{line}");
        // The writer is done: a file is served, and the state is left.
        writing.store(false, Ordering::SeqCst);
        let r = h.run(&request(Method::GET, "/a.txt")).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(lines().len(), 1);
        // It starts again: one more line.
        writing.store(true, Ordering::SeqCst);
        for _ in 0..2 {
            let r = h.run(&request(Method::GET, "/a.txt")).await;
            assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);
        }
        assert_eq!(lines().len(), 2);
    }

    // Regression caught (second re-review): a filesystem that ignores trailing dots and
    // spaces (vfat, many SMB shares) opens `dump.sql` for `/dump.sql.`, and the name with
    // the dot is not one `deny` or the backup refusal matches. The files with the dotted
    // names exist here, as they can on APFS and ext4, and stand for what such a
    // filesystem would open: none may be served.
    #[tokio::test]
    async fn a_trailing_dot_or_space_does_not_get_a_name_past_the_refusals() {
        let dir = tempdir();
        let p = dir.path();
        let refused_names = [
            "dump.sql.",
            "dump.sql..",
            "dump.sql ",
            "dump.sql. .",
            "DUMP2.SQL.",
            "site.bak.",
            "site.bak..",
            "site.bak ",
            "site.bak . ",
            "notes.txt~.",
            "site.bak.gz.",
            "dump.sql.gz ",
        ];
        for name in refused_names {
            put(p, name, b"SECRET=1", 1_000_000_000);
        }
        // The same for a directory in the middle of the path.
        for d in ["old.sql.", "old.bak ", "old.sql. /deeper"] {
            std::fs::create_dir_all(p.join(d)).unwrap();
            put(p, &format!("{d}/x.txt"), b"SECRET=2", 1_000_000_000);
        }
        put(p, "shell.html", b"shell", 1_000_000_000);
        // Names whose trimmed form is refused by nothing are served as before.
        put(p, "report.pdf.", b"dotted", 1_000_000_000);
        put(p, "report.pdf", b"%PDF", 1_000_000_000);
        put(p, "notes ", b"spaced", 1_000_000_000);
        let h = deny_handler(p, &[".sql"], Some("shell.html"), |_| {});
        let paths = refused_names.iter().map(|n| format!("/{n}")).chain(
            [
                "/old.sql./x.txt",
                "/old.bak /x.txt",
                "/old.sql. /deeper/x.txt",
            ]
            .map(String::from),
        );
        for path in paths {
            for method in [Method::GET, Method::HEAD] {
                let r = h.run(&request(method, &path)).await;
                assert_bare(r, StatusCode::NOT_FOUND, &path).await;
            }
        }
        let ok = |b: &[u8]| (StatusCode::OK, b.to_vec());
        assert_eq!(get(&h, "/report.pdf.").await, ok(b"dotted"));
        assert_eq!(get(&h, "/report.pdf").await, ok(b"%PDF"));
        assert_eq!(get(&h, "/notes ").await, ok(b"spaced"));
        // A name that is missing and not refused still reaches the fallback.
        assert_eq!(get(&h, "/missing.").await, ok(b"shell"));
        // The functions themselves, and what is built on them.
        for name in [
            "a.bak.",
            "a.bak ",
            "a.swp. . ",
            "a.txt~.",
            "a.bak.gz.",
            ".env.",
        ] {
            assert!(is_hidden(name), "{name:?}");
        }
        for name in ["a.txt.", "a. bak", "a.bak.x", "report.pdf.", ".well-known"] {
            assert!(!is_hidden(name), "{name:?}");
        }
        let deny = [".sql".to_owned()];
        assert!(is_denied("/a/dump.sql./x", &deny) && is_denied("/dump.SQL .", &deny));
        assert!(!is_denied("/dump.sql.txt.", &deny));
        // A template cannot build such a name, at build or per request.
        let mut s = schema(p, None);
        s.try_files = vec!["{path}.bak.".to_owned()];
        assert!(refused(&s).contains("try_files"));
        let mut s = schema(p, Some("site.bak."));
        assert!(refused(&s).contains("fallback"));
        s.fallback = None;
        s.index = vec!["site.bak.".to_owned()];
        assert!(refused(&s).contains("index"));
        let h = lookup_handler(p, None, &["index.html"], &["{path}ak.", "{path}ql."]);
        assert_eq!(get(&h, "/site.b").await.0, StatusCode::NOT_FOUND);
        let h = deny_handler(p, &[".sql"], None, |s| {
            s.try_files = vec!["{path}ql.".to_owned()];
        });
        assert_eq!(get(&h, "/dump.s").await.0, StatusCode::NOT_FOUND);
    }

    // Regression caught (third re-review): the segment loses its trailing dots before
    // `deny` judges it, so an entry that itself ends in a dot (`.sql.`) matches nothing
    // any more and `/dump.sql.` is served; or an entry of dots alone becomes the empty
    // entry, which every name ends in.
    #[tokio::test]
    async fn a_deny_entry_ending_in_a_dot_still_refuses() {
        let dir = tempdir();
        let p = dir.path();
        for name in ["dump.sql.", "dump.sql", "DUMP2.SQL..", "ok.txt"] {
            put(p, name, b"SECRET=1", 1_000_000_000);
        }
        let h = deny_handler(p, &[".sql.", ".Map..."], None, |_| {});
        assert_eq!(&*h.config.deny, [".sql".to_owned(), ".map".to_owned()]);
        for path in ["/dump.sql.", "/dump.sql", "/DUMP2.SQL.."] {
            let r = h.run(&request(Method::GET, path)).await;
            assert_bare(r, StatusCode::NOT_FOUND, path).await;
        }
        assert_eq!(get(&h, "/ok.txt").await.0, StatusCode::OK);
        for bad in [".", "...", ""] {
            let mut s = schema(p, None);
            s.deny = vec![bad.to_owned()];
            let e = refused(&s);
            assert!(e.contains("deny") && e.contains(&format!("{bad:?}")), "{e}");
        }
    }

    // Regression caught: `fold` leaves U+0149 alone, so on APFS a name spelled with it
    // opens the file spelled with U+02BC and `n`, past a `deny` entry that covers it.
    #[test]
    fn a_name_spelled_with_u0149_is_denied_as_the_name_it_opens() {
        let deny = ["n".to_owned()];
        assert!(is_denied("/notes.x\u{2bc}n", &deny));
        assert!(is_denied("/notes.x\u{149}", &deny));
        assert!(!is_denied("/notes.x\u{149}", &[".x".to_owned()]));
    }

    // Regression caught (branch review M1): a `try_files` entry whose suffix can never be
    // served (a hidden segment, a backup ending, a `deny` entry) is accepted and silently
    // skipped on every request, where the same mistake in `fallback` is a config error.
    #[test]
    fn a_try_files_suffix_that_can_never_serve_is_refused() {
        let dir = tempdir();
        for (bad, deny) in [
            ("{path}/.git/config", &[][..]),
            ("{path}/.hidden", &[]),
            ("{path}.bak", &[]),
            ("{path}.BAK", &[]),
            ("{path}.html.bak.gz", &[]),
            ("{path}.swp/index.html", &[]),
            ("{path}/x.orig", &[]),
            ("{path}.sql", &[".sql"]),
            ("{path}.SQL.gz", &[".sql"]),
            ("{path}/dump.sql/index.html", &[".sql"]),
            ("{path}.html", &[".html"]),
        ] {
            let mut s = schema(dir.path(), None);
            s.try_files = vec!["{path}".to_owned(), bad.to_owned()];
            s.deny = deny.iter().map(|d| (*d).to_owned()).collect();
            let e = refused(&s);
            assert!(
                e.contains("[handlers.static_files.t] try_files") && e.contains(bad),
                "{bad:?}: {e}"
            );
            assert!(e.contains("never"), "{e}");
        }
        // Follow-up N1: a suffix that adds no name of its own (`{path}/` opens the very
        // file `{path}` does, since empty segments are dropped) or ends in `/`.
        for bad in [
            "{path}/",
            "{path}.html/",
            "{path}/index.html/",
            "{path}/sub/",
            "{path}.",
            "{path}/.",
            "{path}./",
            "{path}//",
        ] {
            let mut s = schema(dir.path(), None);
            s.try_files = vec!["{path}".to_owned(), bad.to_owned()];
            let e = refused(&s);
            assert!(
                e.contains("[handlers.static_files.t] try_files") && e.contains(bad),
                "{bad:?}: {e}"
            );
        }
        let mut s = schema(dir.path(), None);
        s.try_files = vec!["{path}/".to_owned()];
        assert!(refused(&s).contains("{path}/index.html"), "names the fix");
        // What a suffix can serve for some path is accepted: it is judged per request.
        for (ok, deny) in [
            ("{path}", &[][..]),
            ("{path}.html", &[]),
            ("{path}/index.html", &[]),
            ("{path}/.well-known/x", &[]),
            // Only with the path before it does this one end in `.bak` or `.sql`.
            ("{path}ak", &[]),
            ("{path}ql", &[".sql"]),
            ("{path}foo", &["xfoo"]),
            ("{path}.gz", &[".sql"]),
        ] {
            let mut s = schema(dir.path(), None);
            s.try_files = vec![ok.to_owned()];
            s.deny = deny.iter().map(|d| (*d).to_owned()).collect();
            assert!(StaticFilesConfig::from_schema("t", &s).is_ok(), "{ok:?}");
        }
    }

    // The decision alone, on made-up directories: both answers are reached on any
    // filesystem. Entries are (name, (device, inode)).
    #[test]
    fn case_folding_is_decided_from_one_entry_found_by_its_case_swapped_name() {
        type Entry = (String, (u64, u64));
        let entry = |name: &str, ino: u64| -> Entry { (name.to_owned(), (1, ino)) };
        // The lookup of a filesystem that folds case, and of one that does not.
        fn folding(entries: &[Entry]) -> impl Fn(&str) -> Option<Option<(u64, u64)>> + '_ {
            |name| {
                Some(
                    entries
                        .iter()
                        .find(|(n, _)| n.eq_ignore_ascii_case(name))
                        .map(|(_, id)| *id),
                )
            }
        }
        fn exact(entries: &[Entry]) -> impl Fn(&str) -> Option<Option<(u64, u64)>> + '_ {
            |name| Some(entries.iter().find(|(n, _)| n == name).map(|(_, id)| *id))
        }
        let site = [
            entry("2024", 5),
            entry("Members", 7),
            entry("index.html", 9),
        ];
        assert_eq!(folds_case(&site, folding(&site)), Some(true));
        assert_eq!(folds_case(&site, exact(&site)), Some(false));
        // Nothing to swap, or nothing at all: no answer.
        let digits = [entry("2024", 5), entry("_", 6), entry("\u{e9}\u{e9}", 8)];
        assert_eq!(folds_case(&digits, folding(&digits)), None);
        assert_eq!(folds_case(&[], folding(&[])), None);
        // Both spellings are entries: only a filesystem that keeps case holds both, and
        // hard links to one file do not make it one that folds.
        let both = [entry("a", 7), entry("A", 7)];
        assert_eq!(folds_case(&both, exact(&both)), Some(false));
        // Another file answers to the swapped name (it lies past the entries read).
        let more = [entry("a", 7)];
        assert_eq!(folds_case(&more, |_| Some(Some((1, 8)))), Some(false));
        assert_eq!(folds_case(&more, |_| Some(Some((2, 7)))), Some(false));
        // A lookup that fails says nothing; the next entry may.
        let two = [entry("a", 7), entry("b", 8)];
        assert_eq!(folds_case(&two, |_| None), None);
        let second = |name: &str| (name == "B").then_some(Some((1, 8)));
        assert_eq!(folds_case(&two, second), Some(true));
    }

    // Regression caught (attacker AT2): nothing tells the operator that a root on a
    // filesystem that ignores letter case is not protected by path rules. The truth is
    // taken from the filesystem the test runs on, by writing, which the check never does.
    #[test]
    fn a_root_that_ignores_letter_case_draws_a_warning_and_one_that_keeps_it_none() {
        let dir = tempdir();
        let p = dir.path();
        // Nothing to go by: silent.
        assert_eq!(case_insensitive_root_warning("t", p), None);
        std::fs::create_dir(p.join("2024")).unwrap();
        assert_eq!(case_insensitive_root_warning("t", p), None);
        std::fs::create_dir(p.join("Members")).unwrap();
        let folds = p.join("mEMBERS").exists();
        let before: Vec<_> = std::fs::read_dir(p)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        let w = case_insensitive_root_warning("t", p);
        assert_eq!(w.is_some(), folds, "{w:?}");
        if let Some(w) = w {
            assert!(w.starts_with("[handlers.static_files.t] root "), "{w}");
            assert!(w.contains("letter case") && w.contains("path rule"), "{w}");
            // It promises no more than the refusals keep.
            assert!(
                !w.contains("do hold") && w.contains("8.3 short name"),
                "{w}"
            );
            assert!(w.contains("`/GIT~1/config` opens `.git/config`"), "{w}");
        }
        // Nothing was written.
        let after: Vec<_> = std::fs::read_dir(p)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(before, after);
        // A root that is gone: silent, not an error.
        assert_eq!(case_insensitive_root_warning("t", &p.join("nope")), None);
    }

    // The entries read are bounded: a letter only past the bound is not found.
    #[test]
    fn the_case_check_reads_a_bounded_number_of_entries() {
        let dir = tempdir();
        let p = dir.path();
        for i in 0..CASE_PROBE_ENTRIES {
            std::fs::write(p.join(format!("{i:03}")), b"").unwrap();
        }
        assert_eq!(root_entries(p).len(), CASE_PROBE_ENTRIES);
        std::fs::write(p.join("extra-a"), b"").unwrap();
        std::fs::write(p.join("extra-b"), b"").unwrap();
        assert_eq!(root_entries(p).len(), CASE_PROBE_ENTRIES);
    }

    // ---- A file that changes while it is read ----

    /// Waits, bounded, until the filesystem stamps a change later than `path`'s last one,
    /// so the next change to `path` moves its change time on a filesystem with a coarse
    /// clock too. Not a race: the file is not touched while this runs.
    fn settle_ctime(path: &Path) {
        use std::os::unix::fs::MetadataExt;
        let stamp = |p: &Path| {
            let m = std::fs::metadata(p).unwrap();
            (m.ctime(), m.ctime_nsec())
        };
        let probe = path.with_file_name("ctime-probe");
        let (was, start) = (stamp(path), std::time::Instant::now());
        loop {
            std::fs::write(&probe, b"x").unwrap();
            if stamp(&probe) > was {
                break;
            }
            assert!(start.elapsed() < std::time::Duration::from_secs(5));
            std::thread::yield_now();
        }
        std::fs::remove_file(&probe).unwrap();
    }

    type Step = Box<dyn Fn() + Send + Sync>;

    /// A seam that runs `steps[n]` on its nth call and nothing after the last, and the
    /// count of its calls.
    fn steps(
        steps: Vec<Step>,
    ) -> (
        Arc<std::sync::atomic::AtomicUsize>,
        Arc<dyn Fn() + Send + Sync>,
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = Arc::new(AtomicUsize::new(0));
        let seam = {
            let calls = Arc::clone(&calls);
            Arc::new(move || {
                if let Some(step) = steps.get(calls.fetch_add(1, Ordering::SeqCst)) {
                    step();
                }
            })
        };
        (calls, seam)
    }

    // Regression caught (attacker AT1): a file rewritten in place (`cp -p` over itself)
    // is read short after its `fstat`, and the short body goes out under the ETag of the
    // finished file, so a cache keeps it and every revalidation answers 304. Or the
    // reopen loops for as long as the file keeps changing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_file_rewritten_while_it_is_read_is_retried_once_then_a_500_without_validators() {
        use std::sync::atomic::Ordering;
        const T: u64 = 1_000_000_000;
        let dir = tempdir();
        let path = dir.path().join("a.txt");
        let reset = {
            let path = path.clone();
            move || {
                std::fs::write(&path, b"hello world").unwrap();
                set_mtime(&path, T);
            }
        };
        reset();
        let mut h = StaticFilesHandler::new(config(dir.path(), None));
        // The writer truncates and has written half when the first read runs, and
        // finishes, restoring the mtime, when the second does.
        let (calls, seam) = steps(vec![
            Box::new({
                let path = path.clone();
                move || std::fs::write(&path, b"hello").unwrap()
            }),
            Box::new({
                let path = path.clone();
                move || {
                    std::fs::write(&path, b"hello world").unwrap();
                    set_mtime(&path, T);
                }
            }),
        ]);
        h.after_open = Some(seam);
        for method in [Method::GET, Method::HEAD] {
            reset();
            calls.store(0, Ordering::SeqCst);
            let r = h.run(&request(method.clone(), "/a.txt")).await;
            let etag = r.headers().get(ETAG).cloned();
            assert_eq!(
                r.status(),
                StatusCode::INTERNAL_SERVER_ERROR,
                "{method}: {} bytes sent under {etag:?}",
                r.body().len()
            );
            assert!(etag.is_none(), "{method}");
            assert!(r.headers().get(LAST_MODIFIED).is_none(), "{method}");
            assert!(r.extensions().get::<HeadLength>().is_none(), "{method}");
            assert!(r.body().is_empty(), "{method}");
            // Two reads, no third: the retry is bounded.
            assert_eq!(calls.load(Ordering::SeqCst), 2, "{method}");
        }
        // The writer is done: the finished file, whole, under its own validators.
        let r = h.run(&request(Method::GET, "/a.txt")).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(header(&r, ETAG), "W/\"b-de0b6b3a7640000\"");
        assert_eq!(body(r).await, b"hello world");
    }

    // Regression caught: only the length and mtime are compared after the read, so a
    // rewrite to the same length that puts the mtime back (`cp -p`) goes unseen and bytes
    // read across it are sent as one file. The change time cannot be put back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_same_length_rewrite_with_its_mtime_restored_is_seen_and_read_again() {
        use std::sync::atomic::Ordering;
        const T: u64 = 1_000_000_000;
        let dir = tempdir();
        let path = dir.path().join("a.txt");
        std::fs::write(&path, b"hello world").unwrap();
        set_mtime(&path, T);
        settle_ctime(&path);
        let mut h = StaticFilesHandler::new(config(dir.path(), None));
        let (calls, seam) = steps(vec![Box::new({
            let path = path.clone();
            move || {
                use std::io::Write;
                let mut f = std::fs::File::options().write(true).open(&path).unwrap();
                f.write_all(b"HELLO WORLD").unwrap();
                drop(f);
                set_mtime(&path, T);
            }
        })]);
        h.after_open = Some(seam);
        let r = h.run(&request(Method::GET, "/a.txt")).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "the changed file was sent as read"
        );
        assert_eq!(header(&r, ETAG), "W/\"b-de0b6b3a7640000\"");
        assert_eq!(body(r).await, b"HELLO WORLD");
    }

    // Regression caught: a sidecar rewritten in place to the same length with its mtime
    // put back is sent, part old and part new, under one ETag.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_sidecar_rewritten_in_place_while_it_is_read_falls_back_to_the_original() {
        let dir = css_root();
        let side = dir.path().join("a.css.br");
        settle_ctime(&side);
        let mut h = sidecar_handler(dir.path(), &[Br]);
        let (_calls, seam) = steps(vec![Box::new({
            let side = side.clone();
            move || {
                use std::io::Write;
                let mut f = std::fs::File::options().write(true).open(&side).unwrap();
                f.write_all(b"XX:a.css").unwrap();
                drop(f);
                set_mtime(&side, 1_000_000_060);
            }
        })]);
        h.after_open = Some(seam);
        let r = h.run(&accepting(Method::GET, "/a.css", "br")).await;
        assert_original(r, "rewritten in place").await;
    }

    // Regression caught: an error page rewritten while it is read is sent cut short or
    // mixed, a HEAD states the length of a page that is being written, or the page is
    // opened again and again while it keeps changing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_error_page_that_changes_while_it_is_read_is_retried_once_then_left_out() {
        use std::sync::atomic::Ordering;
        let dir = pages_root();
        let page = dir.path().join("errors/404.html");
        let write = |bytes: &'static [u8]| -> Step {
            let page = page.clone();
            Box::new(move || std::fs::write(&page, bytes).unwrap())
        };
        for method in [Method::GET, Method::HEAD] {
            // Changing at both looks: no page, and for HEAD no length.
            std::fs::write(&page, b"<h1>gone</h1>").unwrap();
            let mut h = pages_handler(dir.path(), &ALL_PAGES, &[]);
            let (calls, seam) = steps(vec![write(b"<h1>"), write(b"<h1>gone for good</h1>")]);
            h.after_page_open = Some(seam);
            let r = h.run(&request(method.clone(), "/missing")).await;
            assert!(r.extensions().get::<HeadLength>().is_none(), "{method}");
            assert_bare(r, StatusCode::NOT_FOUND, "changing").await;
            assert_eq!(calls.load(Ordering::SeqCst), 2, "{method}");
            // Changed once: the second look is stable, and it is the page sent.
            std::fs::write(&page, b"<h1>gone</h1>").unwrap();
            let (calls, seam) = steps(vec![write(b"<h1>moved away</h1>")]);
            h.after_page_open = Some(seam);
            let r = h.run(&request(method.clone(), "/missing")).await;
            assert_eq!(r.status(), StatusCode::NOT_FOUND);
            assert_eq!(calls.load(Ordering::SeqCst), 2, "{method}");
            if method == Method::HEAD {
                assert_eq!(r.extensions().get::<HeadLength>(), Some(&HeadLength(19)));
            } else {
                assert_eq!(body(r).await, b"<h1>moved away</h1>");
            }
        }
    }
}
