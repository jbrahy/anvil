use crate::AcmeError;
use rustls::pki_types::{CertificateDer, pem::PemObject};
use time::OffsetDateTime;

/// Facts about the leaf of a certificate chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertInfo {
    pub names: Vec<String>,
    pub issuer: String,
    pub not_before: OffsetDateTime,
    pub not_after: OffsetDateTime,
}

/// Read the leaf (the first certificate) of a PEM chain.
pub fn cert_info(chain_pem: &str) -> Result<CertInfo, AcmeError> {
    use x509_parser::extensions::GeneralName;
    let bad = AcmeError::Certificate;
    let leaf = CertificateDer::pem_slice_iter(chain_pem.as_bytes())
        .next()
        .ok_or(bad("the chain holds no certificate"))?
        .map_err(|_| bad("the chain is not valid PEM"))?;
    let (_, cert) = x509_parser::parse_x509_certificate(leaf.as_ref())
        .map_err(|_| bad("the leaf certificate cannot be parsed"))?;
    let mut names = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for gn in &san.value.general_names {
            if let GeneralName::DNSName(n) = gn {
                names.push(n.to_ascii_lowercase());
            }
        }
    }
    let ts = |t: x509_parser::time::ASN1Time| {
        OffsetDateTime::from_unix_timestamp(t.timestamp())
            .map_err(|_| bad("a validity time is out of range"))
    };
    Ok(CertInfo {
        names,
        issuer: cert.issuer().to_string(),
        not_before: ts(cert.validity().not_before)?,
        not_after: ts(cert.validity().not_after)?,
    })
}
