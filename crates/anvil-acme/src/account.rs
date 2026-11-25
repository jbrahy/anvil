use crate::AcmeError;
use crate::http::{AcmeHttp, RetrySlot};
use crate::store::{ManagedStore, account_file_name, check_private_file};
use instant_acme::{AccountCredentials, NewAccount};
use rustls::RootCertStore;
use std::io;
use zeroize::Zeroizing;

/// The ACME account. Holds the account key; it prints nothing but its id.
pub struct Account {
    inner: instant_acme::Account,
    file: String,
    retry: RetrySlot,
}

impl Account {
    pub fn id(&self) -> &str {
        self.inner.id()
    }

    /// The name of the account file in `<store>/accounts/`. `Meta::account` records it, so
    /// a certificate can be traced to the account that issued it.
    pub fn file_name(&self) -> &str {
        &self.file
    }

    pub(crate) fn inner(&self) -> &instant_acme::Account {
        &self.inner
    }

    /// The latest `Retry-After` the CA sent this account with an error, when it was sent at
    /// or after `since`.
    pub fn retry_after_since(&self, since: std::time::SystemTime) -> Option<std::time::SystemTime> {
        match *self.retry.lock().unwrap_or_else(|p| p.into_inner()) {
            Some((seen, until)) if seen >= since => Some(until),
            _ => None,
        }
    }
}

impl std::fmt::Debug for Account {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Account")
            .field("id", &self.id())
            .finish_non_exhaustive()
    }
}

/// Load the account for `directory_url` from `<store>/accounts/<sha256 of the URL>.json`,
/// or register one there and save it (mode 600). Each CA directory has its own account. An
/// existing file that group or other can access is refused.
pub async fn load_or_create(
    store: &ManagedStore,
    directory_url: &str,
    email: &str,
    roots: &RootCertStore,
) -> Result<Account, AcmeError> {
    let retry = RetrySlot::default();
    let builder = || {
        instant_acme::Account::builder_with_http(Box::new(
            AcmeHttp::new(roots).with_retry_slot(retry.clone()),
        ))
    };
    let path = store.account_path(directory_url);
    let file = account_file_name(directory_url);
    match std::fs::read(&path) {
        Ok(bytes) => {
            let bytes = Zeroizing::new(bytes);
            check_private_file(&path)?;
            let creds: AccountCredentials = serde_json::from_slice(&bytes)
                .map_err(|_| AcmeError::Credentials("the credentials cannot be read"))?;
            let inner = builder().from_credentials(creds).await?;
            Ok(Account { inner, file, retry })
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let contact = format!("mailto:{email}");
            let (inner, creds) = builder()
                .create(
                    &NewAccount {
                        contact: &[contact.as_str()],
                        terms_of_service_agreed: true,
                        only_return_existing: false,
                    },
                    directory_url.to_string(),
                    None,
                )
                .await?;
            let json = Zeroizing::new(
                serde_json::to_vec(&creds)
                    .map_err(|_| AcmeError::Credentials("the credentials cannot be saved"))?,
            );
            store.write_account(directory_url, &json)?;
            Ok(Account { inner, file, retry })
        }
        Err(e) => Err(AcmeError::AccountIo(e.kind())),
    }
}
