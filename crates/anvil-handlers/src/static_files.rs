//! `static_files`: answers a request with a file under a configured directory.
//!
//! The request path (already percent-decoded once, with every `.`/`..` segment, encoded
//! or literal slash and backslash, and control character refused before this handler is
//! reached — see `anvil_policy::path::NormalizedPath`) is joined onto `root` and the
//! result is canonicalized; anything that does not canonicalize to somewhere beneath the
//! canonical `root` is refused, so a symlink inside `root` that leads outside it cannot be
//! read through. A path without a trailing `/` that names a directory redirects to add
//! one (matching every web server's own default); a path with a trailing `/` that names a
//! directory serves that directory's own `index.html`. A path that resolves to nothing
//! falls back to the configured `fallback` name (itself resolved the same way, without a
//! second fallback or redirect) when one is set.
//!
//! A path with a [hidden or backup](is_hidden) segment is a 404 before any of that, with no
//! fallback: a dotfile or dot directory (`.env`, `.git/config`), except a segment that is
//! exactly `.well-known`; an editor or backup copy (a segment ending in `~`, `.swp`, `.bak`
//! or `.orig`). The check runs on the decoded path, so `/%2eenv` is `/.env` here, and again
//! on the path a request resolves to beneath the root, so a symlink with an ordinary name
//! cannot lead to a hidden file. Such a path, and one that resolves outside the root, is
//! refused the same way: a 404 that never falls back.

use crate::{Handler, HandlerFuture, HandlerRequest, Response};
use anvil_config::schema::StaticFiles;
use bytes::Bytes;
use http::header::{ALLOW, CONTENT_TYPE, LOCATION};
use http::{HeaderValue, Method, StatusCode};
use std::fs::Metadata;
use std::path::{Path, PathBuf};

/// The largest file served; matches the handler response cap (`MAX_RESPONSE_BODY`), so a
/// larger file is refused here with a clear reason instead of read in full and then
/// rejected by the runner.
const MAX_FILE_LEN: u64 = crate::MAX_RESPONSE_BODY as u64;

/// A validated `[handlers.static_files.<name>]`.
#[derive(Debug, Clone, PartialEq)]
pub struct StaticFilesConfig {
    /// Resolved once at build time, so every request compares against the real directory.
    root: PathBuf,
    fallback: Option<String>,
}

impl StaticFilesConfig {
    pub fn from_schema(name: &str, s: &StaticFiles) -> Result<StaticFilesConfig, String> {
        let root = std::fs::canonicalize(&s.root)
            .map_err(|e| format!("[handlers.static_files.{name}] root {:?}: {e}", s.root))?;
        if !root.is_dir() {
            return Err(format!(
                "[handlers.static_files.{name}] root {:?} is not a directory",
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
            && has_hidden_segment(fb)
        {
            return Err(format!(
                "[handlers.static_files.{name}] fallback {fb:?} is a hidden or backup file \
                 name, which is never served"
            ));
        }
        Ok(StaticFilesConfig {
            root,
            fallback: s.fallback.clone(),
        })
    }
}

pub struct StaticFilesHandler {
    config: StaticFilesConfig,
}

impl StaticFilesHandler {
    pub fn new(config: StaticFilesConfig) -> Self {
        StaticFilesHandler { config }
    }
}

impl Handler for StaticFilesHandler {
    fn handle<'a>(&'a self, request: &'a HandlerRequest) -> HandlerFuture<'a> {
        Box::pin(self.run(request))
    }
}

/// What resolving a request path found.
enum Resolved {
    File(PathBuf, Bytes),
    /// A directory, reached without a trailing `/`: redirect to this path with one added.
    Redirect(String),
    NotFound,
    TooBig,
}

impl StaticFilesHandler {
    async fn run(&self, request: &HandlerRequest) -> Response {
        if !matches!(*request.method(), Method::GET | Method::HEAD) {
            let mut r = status(StatusCode::METHOD_NOT_ALLOWED);
            r.headers_mut()
                .insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
            return r;
        }
        match self.resolve(request.path()).await {
            Resolved::File(path, body) => {
                let body = if *request.method() == Method::HEAD {
                    Bytes::new()
                } else {
                    body
                };
                let mut r = http::Response::new(body);
                if let Ok(ct) = HeaderValue::from_str(content_type(&path)) {
                    r.headers_mut().insert(CONTENT_TYPE, ct);
                }
                r
            }
            Resolved::Redirect(location) => {
                let mut r = status(StatusCode::MOVED_PERMANENTLY);
                if let Ok(v) = HeaderValue::from_str(&location) {
                    r.headers_mut().insert(LOCATION, v);
                }
                r
            }
            Resolved::NotFound => status(StatusCode::NOT_FOUND),
            Resolved::TooBig => status(StatusCode::INTERNAL_SERVER_ERROR),
        }
    }

    /// `path` (decoded, no `.`/`..` segment, always starting with `/`) resolved under the
    /// root; a miss falls back to `fallback`, when set, resolved the same way and only
    /// once (a fallback that is itself a directory or missing is a plain 404, never a
    /// second fallback or redirect). A path that is [refused](Canon::Refused) is a 404
    /// and never falls back.
    async fn resolve(&self, path: &str) -> Resolved {
        if has_hidden_segment(path) {
            return Resolved::NotFound;
        }
        let rel = path.trim_start_matches('/');
        match self.canonical(rel).await {
            Canon::Refused => return Resolved::NotFound,
            Canon::Found(real)
                if !path.ends_with('/')
                    && tokio::fs::metadata(&real).await.is_ok_and(|m| m.is_dir()) =>
            {
                return Resolved::Redirect(format!("{path}/"));
            }
            Canon::Found(_) | Canon::Missing => {}
        }
        if let Some(found) = self.read(rel).await {
            return found;
        }
        match &self.config.fallback {
            Some(fb) => self.read(fb).await.unwrap_or(Resolved::NotFound),
            None => Resolved::NotFound,
        }
    }

    /// `rel` joined onto the root and read, when it canonicalizes to a file beneath the
    /// root; a directory reads that directory's own `index.html` the same way. `None` for
    /// anything that does not exist (including a directory with no `index.html`), so the
    /// caller can try the fallback; a refused path is a 404 here, so it never does.
    async fn read(&self, rel: &str) -> Option<Resolved> {
        let real = match self.canonical(rel).await {
            Canon::Found(real) => real,
            Canon::Refused => return Some(Resolved::NotFound),
            Canon::Missing => return None,
        };
        let meta = tokio::fs::metadata(&real).await.ok()?;
        if meta.is_dir() {
            let index = format!("{}/index.html", rel.trim_end_matches('/'));
            return self.read_file(index.trim_start_matches('/')).await;
        }
        self.read_file_at(real, meta).await
    }

    /// `rel` joined onto the root and read, when it canonicalizes to a file beneath the
    /// root; `None` for a directory or anything that does not exist, a 404 when refused.
    async fn read_file(&self, rel: &str) -> Option<Resolved> {
        let real = match self.canonical(rel).await {
            Canon::Found(real) => real,
            Canon::Refused => return Some(Resolved::NotFound),
            Canon::Missing => return None,
        };
        let meta = tokio::fs::metadata(&real).await.ok()?;
        self.read_file_at(real, meta).await
    }

    async fn read_file_at(&self, real: PathBuf, meta: Metadata) -> Option<Resolved> {
        if !meta.is_file() {
            return None;
        }
        if meta.len() > MAX_FILE_LEN {
            return Some(Resolved::TooBig);
        }
        let bytes = tokio::fs::read(&real).await.ok()?;
        Some(Resolved::File(real, Bytes::from(bytes)))
    }

    /// `rel` joined onto the root and canonicalized: [`Canon::Found`] when the real path is
    /// beneath the canonical root and none of its segments beneath the root is hidden;
    /// [`Canon::Refused`] when it leads outside the root (a symlink) or to a hidden name
    /// (a link `g -> .git`, or a name a case-insensitive filesystem folds to one);
    /// [`Canon::Missing`] when nothing is there.
    async fn canonical(&self, rel: &str) -> Canon {
        let candidate = self.config.root.join(rel);
        let Ok(real) = tokio::fs::canonicalize(&candidate).await else {
            return Canon::Missing;
        };
        let Ok(beneath) = real.strip_prefix(&self.config.root) else {
            return Canon::Refused;
        };
        let hidden = beneath
            .components()
            .any(|c| is_hidden(&c.as_os_str().to_string_lossy()));
        if hidden {
            Canon::Refused
        } else {
            Canon::Found(real)
        }
    }
}

/// What canonicalizing a request path under the root found.
enum Canon {
    /// A real path beneath the root, with no hidden segment beneath it.
    Found(PathBuf),
    /// Something that must not be served: outside the root, or hidden. A 404 with no
    /// fallback, so the answer does not differ from any other refused path.
    Refused,
    /// Nothing there: the fallback may answer.
    Missing,
}

/// Whether one decoded path segment names a file never served: a dotfile or dot directory
/// (except exactly `.well-known`, RFC 8615), or an editor or backup copy (ending in `~`, or
/// in `.swp`, `.bak` or `.orig` in any letter case or case folding, since a
/// case-insensitive filesystem serves `a.BAK` and `a.\u{17f}wp` as `a.bak` and `a.swp`).
fn is_hidden(segment: &str) -> bool {
    if segment.starts_with('.') {
        return segment != ".well-known";
    }
    if segment.ends_with('~') {
        return true;
    }
    // Folded the way a case-insensitive filesystem may (APFS, NTFS): letter case, and the
    // long s (U+017F) and Kelvin sign (U+212A), the two non-ASCII letters that fold to
    // ASCII ones, so `a.\u{17f}wp` is `a.swp` here as it is on disk.
    let folded = segment.to_lowercase().replace('\u{17f}', "s");
    [".swp", ".bak", ".orig"]
        .iter()
        .any(|s| folded.ends_with(s))
}

/// Whether any segment of `path` (split on `/`) [is hidden](is_hidden).
fn has_hidden_segment(path: &str) -> bool {
    path.split('/').any(is_hidden)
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
    use anvil_config::schema::StaticFiles;
    use http::HeaderMap;
    use std::net::{IpAddr, Ipv4Addr};

    use tempfile::TempDir;

    fn tempdir() -> TempDir {
        TempDir::new().unwrap()
    }

    fn config(root: &Path, fallback: Option<&str>) -> StaticFilesConfig {
        let schema = StaticFiles {
            root: root.to_path_buf(),
            fallback: fallback.map(str::to_owned),
        };
        StaticFilesConfig::from_schema("t", &schema).unwrap()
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
        let schema = StaticFiles {
            root: dir.path().to_path_buf(),
            fallback: Some("/etc/passwd".to_owned()),
        };
        assert!(StaticFilesConfig::from_schema("t", &schema).is_err());
    }

    #[test]
    fn a_missing_root_is_refused() {
        let schema = StaticFiles {
            root: PathBuf::from("/does/not/exist/anvil-test"),
            fallback: None,
        };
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
            let schema = StaticFiles {
                root: dir.path().to_path_buf(),
                fallback: Some(fb.to_owned()),
            };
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
}
