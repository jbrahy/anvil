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
    /// second fallback or redirect).
    async fn resolve(&self, path: &str) -> Resolved {
        let rel = path.trim_start_matches('/');
        if !path.ends_with('/')
            && let Some(real) = self.canonical(rel).await
            && tokio::fs::metadata(&real).await.is_ok_and(|m| m.is_dir())
        {
            return Resolved::Redirect(format!("{path}/"));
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
    /// caller can try the fallback.
    async fn read(&self, rel: &str) -> Option<Resolved> {
        let real = self.canonical(rel).await?;
        let meta = tokio::fs::metadata(&real).await.ok()?;
        if meta.is_dir() {
            let index = format!("{}/index.html", rel.trim_end_matches('/'));
            return self.read_file(index.trim_start_matches('/')).await;
        }
        self.read_file_at(real, meta).await
    }

    /// `rel` joined onto the root and read, when it canonicalizes to a file beneath the
    /// root; `None` for a directory or anything that does not exist.
    async fn read_file(&self, rel: &str) -> Option<Resolved> {
        let real = self.canonical(rel).await?;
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

    /// `rel` joined onto the root, canonicalized; `None` unless the real path is beneath
    /// the canonical root, so a symlink leading outside it is refused.
    async fn canonical(&self, rel: &str) -> Option<PathBuf> {
        let candidate = self.config.root.join(rel);
        let real = tokio::fs::canonicalize(&candidate).await.ok()?;
        real.starts_with(&self.config.root).then_some(real)
    }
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
}
