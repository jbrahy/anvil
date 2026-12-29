//! The map and list files a config names: read from beneath the config's directory only,
//! and rewritten in anvil's format.

use super::report::MARKER;
use anvil_policy::Host;
use ipnet::IpNet;
use std::io::Read;
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};

/// Largest map or list file read.
pub(crate) const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// How anvil reads a copied file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CopiedKind {
    Map,
    /// A map whose keys are host suffixes (`match = "suffix"`).
    SuffixMap,
    HostList,
    CidrList,
}

/// A file to write beside the config.
#[derive(Clone, PartialEq, Eq)]
pub struct CopiedFile {
    /// The file it was made from, canonicalized.
    pub source: PathBuf,
    /// Its file name in the output directory.
    pub target: String,
    pub contents: String,
    pub kind: CopiedKind,
    /// Its name under `[maps]` or `[lists]`.
    pub name: String,
}

/// The contents can be secret: only their length is shown.
impl std::fmt::Debug for CopiedFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CopiedFile")
            .field("target", &self.target)
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("bytes", &self.contents.len())
            .finish_non_exhaustive()
    }
}

/// What `Files::list` gives: the list's name, and whether an entry holds an upper-case
/// letter or is a bracketed IPv6 address.
type Listed = Result<(String, bool, bool), String>;

/// What a `crt-list` file asks for beyond naming certificates.
#[derive(Clone, Default)]
pub(crate) struct CrtList {
    /// Why anvil does not do what the file says; empty when it does.
    pub problems: Vec<String>,
    /// The first line with SNI filters.
    pub filtered: Option<usize>,
}

/// Most lines of one `crt-list` named one by one.
const MAX_CRT_LIST_PROBLEMS: usize = 10;

pub(crate) struct Files {
    /// The config's directory, canonicalized; `None` when no file may be read.
    base: Option<PathBuf>,
    pub copied: Vec<CopiedFile>,
    /// What `list` said of each file reference, so a file named many times is read once.
    listed: std::collections::BTreeMap<(String, CopiedKind), Listed>,
    /// What `crt_list` said of each file reference, for the same reason.
    crt_lists: std::collections::BTreeMap<String, CrtList>,
}

impl Files {
    pub fn new(base: Option<PathBuf>) -> Files {
        Files {
            base,
            copied: Vec::new(),
            listed: Default::default(),
            crt_lists: Default::default(),
        }
    }

    /// The canonical path and text of the file `written` names, relative to the config's
    /// directory. Anything resolving outside it, symlinks included, is refused.
    pub fn read(&self, written: &str) -> Result<(PathBuf, String), &'static str> {
        const UNREADABLE: &str = "the referenced file cannot be read";
        let base = self
            .base
            .as_ref()
            .ok_or("referenced files are not read (default-path moves them)")?;
        if written.starts_with("virt@") || written.starts_with("ref@") {
            return Err("the reference does not name a file");
        }
        let written = written
            .strip_prefix("file@")
            .or_else(|| written.strip_prefix("opt@"))
            .unwrap_or(written);
        if Path::new(written).is_absolute() {
            return Err("an absolute file path is not copied; put the file beside the config");
        }
        let path = std::fs::canonicalize(base.join(written)).map_err(|_| UNREADABLE)?;
        if !path.starts_with(base) {
            return Err("the file is outside the config's directory and is not copied");
        }
        let check = |m: std::fs::Metadata| {
            if !m.is_file() {
                Err("the referenced path is not a regular file")
            } else if m.len() > MAX_FILE_BYTES {
                Err("the referenced file is larger than 4 MiB")
            } else {
                Ok(())
            }
        };
        // Checked before opening, so a FIFO is never opened, and again on what was.
        check(std::fs::metadata(&path).map_err(|_| UNREADABLE)?)?;
        let file = std::fs::File::open(&path).map_err(|_| UNREADABLE)?;
        check(file.metadata().map_err(|_| UNREADABLE)?)?;
        let mut text = String::new();
        file.take(MAX_FILE_BYTES + 1)
            .read_to_string(&mut text)
            .map_err(|_| "the referenced file is not UTF-8 text")?;
        if text.len() as u64 > MAX_FILE_BYTES {
            return Err("the referenced file is larger than 4 MiB");
        }
        Ok((path, text))
    }

    /// What the `crt-list` file `written` names asks for. A file anvil cannot read says
    /// nothing about its client certificate checks, so that is a problem too.
    pub fn crt_list(&mut self, written: &str) -> CrtList {
        if let Some(known) = self.crt_lists.get(written) {
            return known.clone();
        }
        let out = match self.read(written) {
            Ok((_, text)) => crt_list_lines(written, &text),
            Err(why) => CrtList {
                problems: vec![format!(
                    "crt-list {written}: {why}, so what it asks of clients is unknown"
                )],
                filtered: None,
            },
        };
        self.crt_lists.insert(written.to_string(), out.clone());
        out
    }

    /// The `[lists]` name of a list file whose every entry anvil reads as HAProxy does,
    /// whether an entry holds an upper-case letter, and whether one is a bracketed IPv6
    /// address. One bad entry rejects the file: a partial list matches something else.
    pub fn list(
        &mut self,
        written: &str,
        kind: CopiedKind,
    ) -> Result<(String, bool, bool), String> {
        let key = (written.to_string(), kind);
        if let Some(known) = self.listed.get(&key) {
            return known.clone();
        }
        let out = self.list_once(written, kind);
        self.listed.insert(key, out.clone());
        out
    }

    fn list_once(
        &mut self,
        written: &str,
        kind: CopiedKind,
    ) -> Result<(String, bool, bool), String> {
        let (source, text) = self.read(written)?;
        let mut entries = Vec::new();
        let (mut upper, mut bracketed) = (false, false);
        for (line, entry) in list_lines(&text)? {
            if entry.ends_with([' ', '\t']) {
                return Err(format!(
                    "list file line {line} ends in a space or tab, which HAProxy keeps in the \
                     pattern"
                ));
            }
            match kind {
                CopiedKind::CidrList => entries.extend(source_nets(entry).ok_or_else(|| {
                    format!("list file line {line} is not one address or CIDR anvil can hold")
                })?),
                _ if plain_host(entry) => {
                    upper |= entry.bytes().any(|b| b.is_ascii_uppercase());
                    bracketed |= entry.starts_with('[');
                    entries.push(entry.to_string());
                }
                _ => {
                    return Err(format!(
                        "list file line {line} is not one host name without port anvil can hold"
                    ));
                }
            }
        }
        Ok((self.add(source, kind, &entries), upper, bracketed))
    }

    /// The canonical path of the map file `written` names and the key of each of its
    /// data lines, numbered.
    pub fn map_keys(&self, written: &str) -> Result<(PathBuf, Vec<(usize, String)>), String> {
        let (source, text) = self.read(written)?;
        let keys = map_lines(&text)?
            .into_iter()
            .map(|l| (l.at, l.key.to_string()))
            .collect();
        Ok((source, keys))
    }

    /// Record a rewritten file and return its config name. The same source read the same
    /// way is one file; different sources never share a name.
    pub fn add(&mut self, source: PathBuf, kind: CopiedKind, entries: &[String]) -> String {
        let mut contents = MARKER.to_string();
        for e in entries {
            contents.push_str(e);
            contents.push('\n');
        }
        if let Some(f) = self
            .copied
            .iter()
            .find(|f| f.source == source && f.kind == kind && f.contents == contents)
        {
            return f.name.clone();
        }
        let part = |s: Option<&std::ffi::OsStr>| -> String {
            let clean: String = s
                .and_then(|s| s.to_str())
                .unwrap_or("data")
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || "._-".contains(c) {
                        c
                    } else {
                        '_'
                    }
                })
                .take(100)
                .collect();
            clean.trim_start_matches('.').to_string()
        };
        let (stem, file) = (part(source.file_stem()), part(source.file_name()));
        let name = unique(&stem, |n| {
            self.copied.iter().any(|f| f.name.eq_ignore_ascii_case(n))
        });
        let target = unique(&file, |n| {
            ["anvil.toml", "unsupported.txt", "anvil-store", ""]
                .iter()
                .any(|r| r.eq_ignore_ascii_case(n))
                || self.copied.iter().any(|f| f.target.eq_ignore_ascii_case(n))
        });
        self.copied.push(CopiedFile {
            source,
            target,
            contents,
            kind,
            name: name.clone(),
        });
        name
    }
}

/// The lines of a `crt-list` as HAProxy reads them: `#` in the first column is a comment,
/// `[` and `]` stand apart with or without spaces, and a line is a certificate, its
/// options in brackets, then SNI filters.
fn crt_list_lines(written: &str, text: &str) -> CrtList {
    let mut out = CrtList::default();
    let mut more = 0usize;
    for (i, line) in text.lines().enumerate() {
        if line.starts_with('#') {
            continue;
        }
        let spaced = line.replace('[', " [ ").replace(']', " ] ");
        let words: Vec<&str> = spaced.split_ascii_whitespace().collect();
        if words.is_empty() {
            continue;
        }
        let at = i + 1;
        match crt_list_line(line, &words) {
            Ok(false) => {}
            Ok(true) => {
                out.filtered.get_or_insert(at);
            }
            Err(_) if out.problems.len() == MAX_CRT_LIST_PROBLEMS => more += 1,
            Err(why) => out
                .problems
                .push(format!("crt-list {written} line {at} {why}")),
        }
    }
    if more > 0 {
        out.problems.push(format!(
            "crt-list {written}: {more} more lines that anvil does not reproduce"
        ));
    }
    out
}

/// Whether a `crt-list` line has SNI filters, or why anvil does not do what it says.
fn crt_list_line(line: &str, words: &[&str]) -> Result<bool, String> {
    if line.chars().any(|c| c.is_control() && !c.is_whitespace()) {
        return Err("holds a control character".to_string());
    }
    let open = words.iter().position(|w| *w == "[");
    let close = words.iter().position(|w| *w == "]");
    let brackets = words.iter().filter(|w| matches!(**w, "[" | "]")).count();
    let (options, filters) = match (open, close) {
        (None, None) => (&[][..], &words[1..]),
        (Some(1), Some(close)) if close > 1 && brackets == 2 => {
            (&words[2..close], &words[close + 1..])
        }
        _ => return Err("is malformed: the brackets of its options".to_string()),
    };
    // Named first whatever stands before them: they decide who is served.
    const CLIENT_CHECKS: [&str; 4] = ["verify", "ca-file", "ca-verify-file", "crl-file"];
    if let Some(check) = CLIENT_CHECKS.iter().find(|c| options.contains(c)) {
        return Err(format!(
            "asks for a client certificate check ({check}), which anvil does not do"
        ));
    }
    let mut options = options.iter();
    while let Some(&option) = options.next() {
        // What a `bind` line may say too.
        let same = matches!(
            (option, options.next()),
            ("alpn", Some(&"h2,http/1.1")) | ("ssl-min-ver", Some(&"TLSv1.2"))
        );
        if !same {
            // Named only when it is HAProxy's word: any other text could be a secret.
            const KNOWN: [&str; 20] = [
                "allow-0rtt",
                "alpn",
                "ciphers",
                "ciphersuites",
                "client-sigalgs",
                "crt",
                "curves",
                "ecdhe",
                "issuer",
                "key",
                "ktls",
                "no-alpn",
                "no-ca-names",
                "npn",
                "ocsp",
                "ocsp-update",
                "sctl",
                "sigalgs",
                "ssl-max-ver",
                "ssl-min-ver",
            ];
            let named = if KNOWN.contains(&option) {
                option
            } else {
                "an option anvil does not know"
            };
            return Err(format!("has options anvil does not reproduce: {named}"));
        }
    }
    Ok(!filters.is_empty())
}

/// `name`, or the first `name-N` that is free.
pub(crate) fn unique(name: &str, taken: impl Fn(&str) -> bool) -> String {
    let mut candidate = name.to_string();
    let mut n = 1;
    while taken(&candidate) {
        n += 1;
        candidate = format!("{name}-{n}");
    }
    candidate
}

/// The numbered, trimmed lines holding data in a file anvil wrote: anvil skips empty
/// lines and lines starting with `#`.
pub(crate) fn data_lines(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l.trim()))
        .filter(|(_, l)| !l.is_empty() && !l.starts_with('#'))
}

/// The longest line HAProxy reads whole with its default `tune.bufsize` (16384): it
/// reads a longer one as several lines.
const MAX_LINE_BYTES: usize = 16383;

/// The numbered data lines of a map or list file (`what`), as HAProxy reads them: a
/// line starting with `#` in its first column is a comment, leading spaces and tabs are
/// skipped, and an empty line is ignored. A line HAProxy reads otherwise than anvil
/// refuses the file: one longer than HAProxy's buffer, or one holding a control
/// character that is not a space (HAProxy stops a key or value at a NUL). Callers
/// refuse spaces other than space and tab.
fn file_lines<'a>(
    what: &'static str,
    text: &'a str,
) -> impl Iterator<Item = Result<(usize, &'a str), String>> {
    text.lines().enumerate().filter_map(move |(i, line)| {
        let at = i + 1;
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.len() > MAX_LINE_BYTES {
            return Some(Err(format!(
                "{what} file line {at} is longer than {MAX_LINE_BYTES} bytes, which HAProxy \
                 reads as more than one line (assuming its default tune.bufsize (16384))"
            )));
        }
        if line.starts_with('#') {
            return None;
        }
        if line.chars().any(|c| c.is_control() && !c.is_whitespace()) {
            return Some(Err(format!(
                "{what} file line {at} holds a control character, where HAProxy may end the \
                 key or value"
            )));
        }
        let line = line.trim_start_matches([' ', '\t']);
        (!line.is_empty()).then_some(Ok((at, line)))
    })
}

/// The numbered entries of a list file. HAProxy keeps trailing spaces in an entry.
fn list_lines(text: &str) -> Result<Vec<(usize, &str)>, String> {
    file_lines("list", text)
        .map(|line| {
            let (at, entry) = line?;
            if entry
                .chars()
                .any(|c| c.is_whitespace() && c != ' ' && c != '\t')
            {
                return Err(format!(
                    "list file line {at} holds a space other than space or tab, which \
                     HAProxy and anvil may read otherwise"
                ));
            }
            Ok((at, entry))
        })
        .collect()
}

/// A data line of a map file, split as HAProxy splits it.
pub(crate) struct MapLine<'a> {
    /// Its line number.
    pub at: usize,
    /// Up to the first space or tab.
    pub key: &'a str,
    /// The rest, without the spaces and tabs around it: possibly empty, possibly with
    /// spaces inside.
    pub value: &'a str,
}

/// The data lines of the map file `text`, read as [`file_lines`] says, and split at the
/// first space or tab; a line holding any other space (a Unicode space) refuses the
/// file, as HAProxy and anvil may split it otherwise.
pub(crate) fn map_lines(text: &str) -> Result<Vec<MapLine<'_>>, String> {
    let blank = |c: char| c == ' ' || c == '\t';
    let mut out = Vec::new();
    for line in file_lines("map", text) {
        let (at, line) = line?;
        let line = line.trim_end_matches(blank);
        if line.chars().any(|c| c.is_whitespace() && !blank(c)) {
            return Err(format!(
                "map file line {at} holds a space other than space or tab, which HAProxy \
                 and anvil may split otherwise"
            ));
        }
        let (key, value) = line.split_once(blank).unwrap_or((line, ""));
        out.push(MapLine {
            at,
            key,
            value: value.trim_matches(blank),
        });
    }
    Ok(out)
}

/// The CIDRs that make anvil match the clients HAProxy matches with the pattern
/// `text` (configuration manual 7.1.6, "Matching IPv4 and IPv6 addresses"). anvil
/// compares an IPv4-mapped client (`::ffff:a.b.c.d`) as IPv4, so:
///
/// - an IPv4 pattern also matches IPv6 clients written `2002:<v4>::` or `::<v4>`;
/// - an IPv6 pattern covering all of `::ffff:0:0/96` also matches every IPv4 client.
pub(crate) fn source_nets(text: &str) -> Option<Vec<String>> {
    let net = text
        .parse::<IpNet>()
        .ok()
        .or_else(|| text.parse::<IpAddr>().ok().map(IpNet::from))?;
    match net {
        IpNet::V4(v4) => {
            let [a, b, c, d] = v4.network().octets().map(u16::from);
            let (high, low) = (a << 8 | b, c << 8 | d);
            let six_to_four = Ipv6Addr::new(0x2002, high, low, 0, 0, 0, 0, 0);
            let compatible = Ipv6Addr::new(0, 0, 0, 0, 0, 0, high, low);
            Some(vec![
                v4.to_string(),
                format!("{six_to_four}/{}", 16 + v4.prefix_len()),
                format!("{compatible}/{}", 96 + v4.prefix_len()),
            ])
        }
        // Without its host bits: anvil refuses a mapped address with a shorter prefix.
        IpNet::V6(v6) => {
            let v6 = v6.trunc();
            let mut out = vec![v6.to_string()];
            let mapped = Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0);
            // anvil itself reads a mapped network (prefix 96 or longer) as IPv4.
            if v6.prefix_len() < 96 && v6.contains(&mapped) {
                out.push("0.0.0.0/0".to_string());
            }
            Some(out)
        }
    }
}

/// A host name anvil compares as written, but for letter case: no port, no trailing dot.
pub(crate) fn plain_host(text: &str) -> bool {
    !text.starts_with('@')
        && Host::parse(text).is_ok_and(|h| h.as_str() == text.to_ascii_lowercase())
}
