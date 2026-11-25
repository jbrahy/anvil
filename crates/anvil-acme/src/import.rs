//! `anvil import certbot`: copy certbot's lineages (and, when it can be used, its account)
//! into the managed store.
//!
//! The certbot directory is only ever read. Each lineage is written with
//! `ManagedStore::write_cert`, so it gets the same versioned, atomic layout as an issued
//! certificate and a `meta.toml` that makes the scheduler renew it.

use crate::cert::cert_info;
use crate::store::{ManagedStore, Meta, StoreError, account_file_name};
use crate::{CertInfo, Challenge};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use time::OffsetDateTime;
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, thiserror::Error)]
pub enum ImportError {
    #[error("{} cannot be read: {kind}", path.display())]
    Source {
        path: PathBuf,
        kind: std::io::ErrorKind,
    },
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// What an import did, as the lines `anvil import certbot` prints.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub imported: usize,
    pub skipped: usize,
    /// One line per lineage, then the total line, then one line per account.
    pub lines: Vec<String>,
}

/// Import every lineage under `certbot_dir/live` into the store at `store_dir`. With
/// `dry_run`, read and report only: nothing is written, not even the store directory.
pub fn import_certbot(
    certbot_dir: &Path,
    store_dir: &Path,
    dry_run: bool,
) -> Result<ImportReport, ImportError> {
    let live = certbot_dir.join("live");
    let mut names = Vec::new();
    for entry in std::fs::read_dir(&live).map_err(|e| ImportError::Source {
        path: live.clone(),
        kind: e.kind(),
    })? {
        let entry = entry.map_err(|e| ImportError::Source {
            path: live.clone(),
            kind: e.kind(),
        })?;
        // `live/README` and stray files are not lineages.
        if entry.path().is_dir()
            && let Some(name) = entry.file_name().to_str()
        {
            names.push(name.to_string());
        }
    }
    names.sort();

    let store = if dry_run {
        None
    } else {
        Some(ManagedStore::open(store_dir)?)
    };

    // Read each lineage first, so the accounts are settled before any Meta names one.
    let lineages: Vec<(String, Result<Lineage, String>)> = names
        .into_iter()
        .map(|n| {
            let l = read_lineage(certbot_dir, &n);
            (n, l)
        })
        .collect();

    let mut report = ImportReport::default();
    let mut accounts: BTreeMap<(String, String), AccountOutcome> = BTreeMap::new();
    for (_, l) in &lineages {
        if let Ok(Lineage {
            conf:
                Conf {
                    server: Some(server),
                    account: Some(id),
                },
            ..
        }) = l
        {
            accounts
                .entry((server.clone(), id.clone()))
                .or_insert_with(|| {
                    import_account(certbot_dir, store_dir, store.as_ref(), server, id)
                });
        }
    }

    for (name, l) in &lineages {
        let line = match l {
            Err(reason) => Err(reason.clone()),
            Ok(l) => import_lineage(name, l, store_dir, store.as_ref(), &accounts),
        };
        match line {
            Ok(text) => {
                report.imported += 1;
                report.lines.push(text);
            }
            Err(reason) => {
                report.skipped += 1;
                report.lines.push(format!("skipped {name}: {reason}"));
            }
        }
    }
    report.lines.push(format!(
        "{}{} imported, {} skipped",
        if dry_run {
            "dry run, nothing written: "
        } else {
            ""
        },
        report.imported,
        report.skipped
    ));
    if accounts.is_empty() {
        report
            .lines
            .push("account: none named by a renewal conf; anvil will register its own".into());
    }
    for ((server, id), outcome) in &accounts {
        report.lines.push(match outcome {
            AccountOutcome::Imported => {
                let verb = if dry_run { "would import" } else { "imported" };
                format!("account: {verb} {id} for {server}")
            }
            AccountOutcome::Present => {
                format!("account: {id} for {server} is already in the store")
            }
            AccountOutcome::Kept => format!(
                "account: {id} for {server} not imported, anvil already has a different account for it"
            ),
            AccountOutcome::Unusable(why) => format!(
                "account: {id} for {server} not imported ({why}); anvil will register a new account"
            ),
        });
    }
    Ok(report)
}

#[derive(Debug, PartialEq, Eq)]
enum AccountOutcome {
    Imported,
    /// The store already holds this very account.
    Present,
    /// The store holds another account for that CA, and it is left alone.
    Kept,
    Unusable(&'static str),
}

impl AccountOutcome {
    /// Whether the store's account file for that CA is this account.
    fn is_ours(&self) -> bool {
        matches!(self, AccountOutcome::Imported | AccountOutcome::Present)
    }
}

#[derive(Default)]
struct Conf {
    server: Option<String>,
    account: Option<String>,
}

struct Lineage {
    chain: String,
    key: Zeroizing<String>,
    info: CertInfo,
    conf: Conf,
}

/// The `server` and `account` of `renewal/<name>.conf`: `key = value` lines, first one wins.
/// A missing or unreadable conf is an empty one.
fn read_conf(certbot_dir: &Path, name: &str) -> Conf {
    let mut conf = Conf::default();
    let Ok(text) =
        std::fs::read_to_string(certbot_dir.join("renewal").join(format!("{name}.conf")))
    else {
        return conf;
    };
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = v.trim();
        if v.is_empty() {
            continue;
        }
        match k.trim() {
            "server" if conf.server.is_none() => conf.server = Some(v.to_string()),
            "account" if conf.account.is_none() => conf.account = Some(v.to_string()),
            _ => {}
        }
    }
    conf
}

fn leaf_der(pem: &str) -> Option<Vec<u8>> {
    let leaf = CertificateDer::pem_slice_iter(pem.as_bytes())
        .next()?
        .ok()?;
    Some(leaf.as_ref().to_vec())
}

/// Read `live/<name>`, following its symlinks into `archive/`. The reason is shown to the
/// user and never holds key material.
fn read_lineage(certbot_dir: &Path, name: &str) -> Result<Lineage, String> {
    if name.starts_with('.') {
        return Err("not a usable directory name".into());
    }
    let dir = certbot_dir.join("live").join(name);
    let chain = std::fs::read_to_string(dir.join("fullchain.pem"))
        .map_err(|_| "fullchain.pem cannot be read")?;
    let key = Zeroizing::new(
        std::fs::read_to_string(dir.join("privkey.pem"))
            .map_err(|_| "privkey.pem cannot be read")?,
    );
    let info = cert_info(&chain).map_err(|_| "fullchain.pem holds no usable certificate")?;
    if info.names.is_empty() {
        return Err("the certificate names no DNS name".into());
    }
    if info.not_after <= OffsetDateTime::now_utc() {
        return Err("the certificate has expired".into());
    }
    if !key_matches(&chain, &key) {
        return Err("privkey.pem is not the key of fullchain.pem".into());
    }
    Ok(Lineage {
        chain,
        key,
        info,
        conf: read_conf(certbot_dir, name),
    })
}

/// Whether the private key belongs to the leaf, so a mismatched pair is never served.
fn key_matches(chain: &str, key_pem: &str) -> bool {
    let Some(der) = leaf_der(chain) else {
        return false;
    };
    let Ok((_, cert)) = x509_parser::parse_x509_certificate(&der) else {
        return false;
    };
    let Ok(key) = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()) else {
        return false;
    };
    let Ok(signing) = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key) else {
        return false;
    };
    signing
        .public_key()
        .is_some_and(|spki| spki.as_ref() == cert.public_key().raw)
}

fn import_lineage(
    name: &str,
    l: &Lineage,
    store_dir: &Path,
    store: Option<&ManagedStore>,
    accounts: &BTreeMap<(String, String), AccountOutcome>,
) -> Result<String, String> {
    // What the store holds now: the same leaf is nothing new; a certificate that expires
    // later than certbot's is anvil's own renewal and is kept.
    let held = std::fs::read_to_string(store_dir.join("certs").join(name).join("fullchain.pem"))
        .ok()
        .and_then(|pem| Some((leaf_der(&pem)?, cert_info(&pem).ok()?)));
    if let Some((held_leaf, held_info)) = held {
        if Some(&held_leaf) == leaf_der(&l.chain).as_ref() {
            return Err("already in the store".into());
        }
        if held_info.not_after >= l.info.not_after {
            return Err("the store holds a certificate that expires later".into());
        }
    }
    // The account counts only when this import brought the account that issued the lineage.
    let account = match (&l.conf.server, &l.conf.account) {
        (Some(s), Some(id))
            if accounts
                .get(&(s.clone(), id.clone()))
                .is_some_and(|a| a.is_ours()) =>
        {
            account_file_name(s)
        }
        _ => String::new(),
    };
    if let Some(store) = store {
        let meta = Meta {
            names: l.info.names.clone(),
            issuer: l.info.issuer.clone(),
            not_before: l.info.not_before,
            not_after: l.info.not_after,
            ari_window: None,
            ari_explanation_url: None,
            // Not read by the scheduler: a certificate is ordered with the challenges the
            // plan offers for its names, so this only has to be a valid value.
            challenge: Challenge::Http01,
            account,
            last_error: None,
            failures: 0,
            next_attempt: None,
        };
        store
            .write_cert(name, &l.chain, &l.key, &meta)
            .map_err(|e| format!("the store refused it ({e})"))?;
    }
    let d = l.info.not_after.date();
    Ok(format!(
        "imported {name} ({} names, expires {:04}-{:02}-{:02})",
        l.info.names.len(),
        d.year(),
        u8::from(d.month()),
        d.day()
    ))
}

#[derive(Deserialize)]
struct Jwk {
    kty: String,
    crv: Option<String>,
    d: Option<String>,
    x: Option<String>,
    y: Option<String>,
}

impl Drop for Jwk {
    fn drop(&mut self) {
        self.d.zeroize();
    }
}

#[derive(Deserialize)]
struct Regr {
    uri: String,
}

/// A path segment that cannot climb out of the directory it is joined to.
fn plain(s: &str) -> bool {
    !s.is_empty() && s != "." && s != ".." && !s.contains(['/', '\\', '\0'])
}

fn decode(s: &Option<String>) -> Option<Zeroizing<Vec<u8>>> {
    let s = s.as_deref()?.trim_end_matches('=');
    URL_SAFE_NO_PAD.decode(s).ok().map(Zeroizing::new)
}

/// certbot keeps `accounts/<server host + path>/<id>`. Convert it into the instant-acme
/// credentials the store keeps per CA, unless the store already has an account for that CA.
fn import_account(
    certbot_dir: &Path,
    store_dir: &Path,
    store: Option<&ManagedStore>,
    server: &str,
    id: &str,
) -> AccountOutcome {
    let Some(rest) = server.strip_prefix("https://") else {
        return AccountOutcome::Unusable("the server is not an https URL");
    };
    let mut dir = certbot_dir.join("accounts");
    for seg in rest.trim_end_matches('/').split('/') {
        if !plain(seg) {
            return AccountOutcome::Unusable("the server URL is not usable");
        }
        dir.push(seg);
    }
    if !plain(id) {
        return AccountOutcome::Unusable("the account id is not usable");
    }
    dir.push(id);

    let Ok(regr) = std::fs::read(dir.join("regr.json")) else {
        return AccountOutcome::Unusable("its registration file is missing");
    };
    let Ok(Regr { uri }) = serde_json::from_slice(&regr) else {
        return AccountOutcome::Unusable("its registration file cannot be read");
    };
    let Ok(raw) = std::fs::read(dir.join("private_key.json")).map(Zeroizing::new) else {
        return AccountOutcome::Unusable("its key file is missing");
    };
    let Ok(jwk) = serde_json::from_slice::<Jwk>(&raw) else {
        return AccountOutcome::Unusable("its key file cannot be read");
    };
    if jwk.kty != "EC" || jwk.crv.as_deref() != Some("P-256") {
        return AccountOutcome::Unusable("its key is not ECDSA P-256");
    }
    let (Some(d), Some(x), Some(y)) = (decode(&jwk.d), decode(&jwk.x), decode(&jwk.y)) else {
        return AccountOutcome::Unusable("its key cannot be read");
    };
    if d.len() != 32 || x.len() != 32 || y.len() != 32 {
        return AccountOutcome::Unusable("its key cannot be read");
    }
    let mut public = vec![0x04];
    public.extend_from_slice(&x);
    public.extend_from_slice(&y);
    let Ok(pair) = EcdsaKeyPair::from_private_key_and_public_key(
        &ECDSA_P256_SHA256_FIXED_SIGNING,
        &d,
        &public,
    ) else {
        return AccountOutcome::Unusable("its key is not a valid P-256 key");
    };
    let Ok(pkcs8) = pair.to_pkcs8v1() else {
        return AccountOutcome::Unusable("its key is not a valid P-256 key");
    };

    let existing = std::fs::read(store_dir.join("accounts").join(account_file_name(server)))
        .map(Zeroizing::new)
        .ok();
    if let Some(bytes) = existing {
        let same = serde_json::from_slice::<serde_json::Value>(&bytes)
            .ok()
            .is_some_and(|v| v.get("id").and_then(|i| i.as_str()) == Some(uri.as_str()));
        return if same {
            AccountOutcome::Present
        } else {
            AccountOutcome::Kept
        };
    }
    if let Some(store) = store {
        let json = Zeroizing::new(
            serde_json::json!({
                "id": uri,
                "key_pkcs8": URL_SAFE_NO_PAD.encode(pkcs8.as_ref()),
                "directory": server,
            })
            .to_string()
            .into_bytes(),
        );
        if store.write_account(server, &json).is_err() {
            return AccountOutcome::Unusable("the store could not write it");
        }
    }
    AccountOutcome::Imported
}
