use crate::AcmeError;
use crate::http::AcmeHttp;
use crate::store::ManagedStore;
use instant_acme::{AccountCredentials, NewAccount};
use rustls::RootCertStore;
use std::io;
use zeroize::Zeroizing;

/// The ACME account. Holds the account key; it prints nothing but its id.
pub struct Account {
    inner: instant_acme::Account,
}

impl Account {
    pub fn id(&self) -> &str {
        self.inner.id()
    }

    pub(crate) fn inner(&self) -> &instant_acme::Account {
        &self.inner
    }
}

impl std::fmt::Debug for Account {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Account")
            .field("id", &self.id())
            .finish_non_exhaustive()
    }
}

/// Load the account from `<store>/account.json`, or register one at `directory_url` and
/// save it there (mode 600). A stored account that belongs to another directory is an
/// error: it is never reused, and never replaced.
pub async fn load_or_create(
    store: &ManagedStore,
    directory_url: &str,
    email: &str,
    roots: &RootCertStore,
) -> Result<Account, AcmeError> {
    let builder = || instant_acme::Account::builder_with_http(Box::new(AcmeHttp::new(roots)));
    let path = store.account_path();
    match std::fs::read(&path) {
        Ok(bytes) => {
            let bytes = Zeroizing::new(bytes);
            let stored: serde_json::Value = serde_json::from_slice(&bytes)
                .map_err(|_| AcmeError::Credentials("the file is not valid JSON"))?;
            if stored.get("directory").and_then(|d| d.as_str()) != Some(directory_url) {
                return Err(AcmeError::AccountDirectory);
            }
            let creds: AccountCredentials = serde_json::from_slice(&bytes)
                .map_err(|_| AcmeError::Credentials("the credentials cannot be read"))?;
            let inner = builder().from_credentials(creds).await?;
            Ok(Account { inner })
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
            store.write_account(&json)?;
            Ok(Account { inner })
        }
        Err(_) => Err(AcmeError::Credentials("the file cannot be read")),
    }
}
