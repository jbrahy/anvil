//! A private key decoded from PEM by anvil itself, so that every copy of the key anvil makes
//! (the base64 text joined from its lines, the decoded DER) is wiped when dropped. A general
//! PEM reader (rustls-pki-types' `from_pem_slice`) leaves the base64 text of the key in
//! freed buffers it does not wipe.
//!
//! Outside anvil's control, and so not wiped by anvil: the signer built from the key (aws-lc
//! parses the DER into its own structures and holds the key there for as long as the
//! certificate is served; how aws-lc clears what it frees, including the structures of a
//! key type tried and refused on the way, is aws-lc's business), and any copy the rustls
//! crypto provider makes before handing the key to it. With the aws-lc-rs provider anvil
//! uses (rustls 0.23.46), rustls passes the DER through as it is; its ring provider would
//! rewrap an `EC PRIVATE KEY` (SEC1) as PKCS#8 in a buffer it does not wipe. The file's own
//! bytes are read into a buffer the caller wipes.

use base64::Engine;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// `PRIVATE KEY`
    Pkcs8,
    /// `RSA PRIVATE KEY`
    Pkcs1,
    /// `EC PRIVATE KEY`
    Sec1,
}

/// A private key decoded from PEM; its DER is wiped when this is dropped. `Debug` shows
/// the kind of key only.
pub struct PemKey {
    der: Zeroizing<Vec<u8>>,
    kind: Kind,
}

impl std::fmt::Debug for PemKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PemKey")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl PemKey {
    /// Decode the one private key in `pem`: a `PRIVATE KEY` (PKCS#8), `RSA PRIVATE KEY`
    /// (PKCS#1) or `EC PRIVATE KEY` (SEC1) block. Other blocks (`EC PARAMETERS`, say) and
    /// text outside the armor are ignored. Refused: no private key, more than one, an
    /// encrypted one, a header line in the key block, armor left open or closed with another
    /// label, base64 that does not decode, and a decoded key that is not exactly one DER
    /// SEQUENCE (bytes after it, or cut short). No error carries any of the file's bytes.
    pub fn parse(pem: &[u8]) -> Result<PemKey, String> {
        // Sized for the whole file, so joining the lines never reallocates (which would
        // leave an unwiped copy behind).
        let mut b64 = Zeroizing::new(Vec::with_capacity(pem.len()));
        let mut found = None;
        // The label of the block being read, and its kind when it is a private key.
        let mut block: Option<(&[u8], Option<Kind>)> = None;
        for line in pem.split(|&b| b == b'\n') {
            let line = line.trim_ascii();
            match block {
                None => {
                    if let Some(label) = armor(line, b"-----BEGIN ") {
                        let kind = kind_of(label)?;
                        if kind.is_some() && found.is_some() {
                            return Err("holds more than one private key".to_string());
                        }
                        block = Some((label, kind));
                    } else if line.starts_with(b"-----") {
                        return Err(MALFORMED.to_string());
                    }
                }
                Some((label, kind)) => {
                    if let Some(end) = armor(line, b"-----END ") {
                        if end != label {
                            return Err(MALFORMED.to_string());
                        }
                        if kind.is_some() {
                            found = kind;
                        }
                        block = None;
                    } else if line.starts_with(b"-----") {
                        return Err(MALFORMED.to_string());
                    } else if kind.is_some() {
                        if line.contains(&b':') {
                            return Err(header_error(line).to_string());
                        }
                        b64.extend_from_slice(line);
                    }
                }
            }
        }
        if block.is_some() {
            return Err(MALFORMED.to_string());
        }
        let kind = found.ok_or_else(|| "holds no private key".to_string())?;
        let mut der = Zeroizing::new(vec![0; base64::decoded_len_estimate(b64.len())]);
        // The decoder's error names the offending byte, a byte of the key: it is dropped.
        let len = base64::engine::general_purpose::STANDARD
            .decode_slice(&b64[..], &mut der[..])
            .map_err(|_| "the private key is not valid base64".to_string())?;
        if len == 0 {
            return Err("the private key is empty".to_string());
        }
        der.truncate(len);
        if !one_sequence(&der) {
            return Err(NOT_ONE_SEQUENCE.to_string());
        }
        Ok(PemKey { der, kind })
    }

    /// The key, borrowed from this `PemKey` (no copy).
    pub fn key(&self) -> PrivateKeyDer<'_> {
        let der = &self.der[..];
        match self.kind {
            Kind::Pkcs8 => PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der)),
            Kind::Pkcs1 => PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der)),
            Kind::Sec1 => PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der)),
        }
    }
}

const MALFORMED: &str = "the PEM armor is malformed";
const ENCRYPTED: &str = "an encrypted private key is not supported";
const HEADER: &str = "the private key block has a PEM header";
const NOT_ONE_SEQUENCE: &str = "the private key is not exactly one DER SEQUENCE";

/// The error for the header line `line` inside a key block: the RFC 1421 headers of an
/// encrypted key (`Proc-Type: 4,ENCRYPTED`, `DEK-Info: ...`) say so; any other header is
/// refused as a header.
fn header_error(line: &[u8]) -> &'static str {
    let value = |name: &[u8]| line.strip_prefix(name).map(<[u8]>::trim_ascii);
    if value(b"Proc-Type:") == Some(b"4,ENCRYPTED") || value(b"DEK-Info:").is_some() {
        ENCRYPTED
    } else {
        HEADER
    }
}

/// Whether `der` is exactly one SEQUENCE with a definite length (short form, or long form
/// of up to 4 bytes) that ends where `der` ends: nothing after it, nothing cut short.
fn one_sequence(der: &[u8]) -> bool {
    let [0x30, first, rest @ ..] = der else {
        return false;
    };
    let (len, body) = if *first < 0x80 {
        (usize::from(*first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || rest.len() < n {
            return false;
        }
        let (len, body) = rest.split_at(n);
        let len = len.iter().fold(0, |acc, b| (acc << 8) | usize::from(*b));
        (len, body)
    };
    len == body.len()
}

/// The label of an armor line `<prefix><label>-----`.
fn armor<'a>(line: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    line.strip_prefix(prefix)?.strip_suffix(b"-----")
}

/// The kind of key a block labelled `label` holds; `None` for a block that is not a private
/// key.
fn kind_of(label: &[u8]) -> Result<Option<Kind>, String> {
    Ok(Some(match label {
        b"PRIVATE KEY" => Kind::Pkcs8,
        b"RSA PRIVATE KEY" => Kind::Pkcs1,
        b"EC PRIVATE KEY" => Kind::Sec1,
        b"ENCRYPTED PRIVATE KEY" => return Err(ENCRYPTED.to_string()),
        l if l.ends_with(b"PRIVATE KEY") => {
            return Err(
                "the private key type is not supported (use PRIVATE KEY, RSA PRIVATE KEY or \
                 EC PRIVATE KEY)"
                    .to_string(),
            );
        }
        _ => return Ok(None),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key_pem() -> String {
        rcgen::KeyPair::generate().unwrap().serialize_pem()
    }

    #[test]
    fn a_pkcs8_key_decodes_to_its_der() {
        let kp = rcgen::KeyPair::generate().unwrap();
        let key = PemKey::parse(kp.serialize_pem().as_bytes()).unwrap();
        assert_eq!(key.kind, Kind::Pkcs8);
        assert_eq!(&key.der[..], &kp.serialize_der()[..]);
        assert!(format!("{key:?}").starts_with("PemKey { kind: Pkcs8"));
    }

    #[test]
    fn other_blocks_and_text_around_the_key_are_ignored() {
        let pem = format!(
            "Bag Attributes\n-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n\
             -----END EC PARAMETERS-----\r\n{}",
            key_pem().replace('\n', "\r\n")
        );
        assert!(PemKey::parse(pem.as_bytes()).is_ok());
    }

    fn pem_of(der: &[u8]) -> String {
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        format!("-----BEGIN PRIVATE KEY-----\n{b64}\n-----END PRIVATE KEY-----\n")
    }

    /// The block holds one DER SEQUENCE and nothing else: a byte after it, a SEQUENCE cut
    /// short, another outer tag or a length beyond the block are refused. Long-form lengths
    /// (an RSA key) still load.
    #[test]
    fn the_key_must_be_exactly_one_der_sequence() {
        let ec = rcgen::KeyPair::generate().unwrap().serialize_der();
        let rsa = rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256)
            .unwrap()
            .serialize_der();
        assert!(rsa[1] == 0x82, "a long-form length");
        for der in [&ec, &rsa] {
            assert_eq!(
                &PemKey::parse(pem_of(der).as_bytes()).unwrap().der[..],
                &der[..]
            );
        }
        let mut trailing = ec.clone();
        trailing.push(0);
        let mut other_tag = ec.clone();
        other_tag[0] = 0x31;
        let mut too_long = rsa.clone();
        too_long[3] = too_long[3].wrapping_add(1);
        for der in [
            trailing,
            ec[..ec.len() - 1].to_vec(),
            other_tag,
            too_long,
            rsa[..1].to_vec(),
            vec![0x30, 0x80, 0, 0],
            vec![0x30, 0x85, 0, 0, 0, 0, 1, 0],
        ] {
            assert_eq!(
                PemKey::parse(pem_of(&der).as_bytes()).unwrap_err(),
                NOT_ONE_SEQUENCE,
                "{der:02x?}"
            );
        }
    }

    /// Bad armor, a second key, no key, an encrypted key and bad base64 are refused, and
    /// no error repeats the file's content.
    #[test]
    fn bad_armor_is_refused() {
        let good = key_pem();
        let body: String = good.lines().filter(|l| !l.starts_with("-----")).collect();
        let cases = [
            (good.replace("-----END PRIVATE KEY-----", ""), MALFORMED),
            (
                good.replace("END PRIVATE KEY", "END RSA PRIVATE KEY"),
                MALFORMED,
            ),
            (good.replace("-----BEGIN PRIVATE KEY-----", ""), MALFORMED),
            (
                good.replace("-----BEGIN PRIVATE KEY-----", "-----BEGIN PRIVATE KEY"),
                MALFORMED,
            ),
            (format!("{good}{good}"), "holds more than one private key"),
            (body.clone(), "holds no private key"),
            (String::new(), "holds no private key"),
            (
                "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".to_string(),
                "holds no private key",
            ),
            (
                good.replace("PRIVATE KEY", "ENCRYPTED PRIVATE KEY"),
                ENCRYPTED,
            ),
            (
                good.replace(
                    "-----BEGIN PRIVATE KEY-----\n",
                    "-----BEGIN PRIVATE KEY-----\nComment: made by hand\n",
                ),
                HEADER,
            ),
            (
                good.replace(
                    "-----BEGIN PRIVATE KEY-----\n",
                    "-----BEGIN PRIVATE KEY-----\nProc-Type: 4,CRL\n",
                ),
                HEADER,
            ),
            (
                good.replace(
                    "-----BEGIN PRIVATE KEY-----\n",
                    "-----BEGIN PRIVATE KEY-----\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n",
                ),
                ENCRYPTED,
            ),
            (
                good.replace(
                    "-----BEGIN PRIVATE KEY-----\n",
                    "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n",
                )
                .replace("END PRIVATE KEY", "END RSA PRIVATE KEY"),
                ENCRYPTED,
            ),
            (
                good.replace("PRIVATE KEY", "OPENSSH PRIVATE KEY"),
                "the private key type is not supported (use PRIVATE KEY, RSA PRIVATE KEY or EC \
                 PRIVATE KEY)",
            ),
            (
                good.replacen(&body[..8], "!!!!!!!!", 1),
                "the private key is not valid base64",
            ),
            (
                "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n".to_string(),
                "the private key is empty",
            ),
        ];
        for (pem, want) in cases {
            let err = PemKey::parse(pem.as_bytes()).unwrap_err();
            assert_eq!(err, want, "{pem}");
            assert!(!err.contains(&body[..8]));
        }
    }
}
