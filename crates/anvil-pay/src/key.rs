//! The gas key: the account that pays to send payments. It is read once from a file only its
//! owner can read, and never appears in an error or in `Debug`.

use crate::eth::{Address, Hash, Signed, Transaction, assemble, signing_hash, unhex};
use k256::ecdsa::SigningKey;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use zeroize::Zeroizing;

/// `0x`, 64 hex digits and some white space.
const MAX_FILE: usize = 80;

/// k256 wipes the key when this is dropped.
pub struct GasKey {
    key: SigningKey,
    address: Address,
}

impl fmt::Debug for GasKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GasKey").finish_non_exhaustive()
    }
}

impl GasKey {
    /// `None` for zero and for a number that is not below the order.
    fn from_secret(secret: &[u8; 32]) -> Option<GasKey> {
        let key = SigningKey::from_slice(secret).ok()?;
        let address = Address::of(key.verifying_key());
        Some(GasKey { key, address })
    }

    /// Writes a new key to `path`, which must not exist, readable by its owner only.
    pub fn create(path: &Path) -> io::Result<Address> {
        let mut secret = Zeroizing::new([0u8; 32]);
        let key = loop {
            getrandom::fill(secret.as_mut()).map_err(|_| io::Error::other("no random bytes"))?;
            if let Some(key) = GasKey::from_secret(&secret) {
                break key;
            }
        };
        let mut text = Zeroizing::new([0u8; 67]);
        text[..2].copy_from_slice(b"0x");
        text[66] = b'\n';
        for (pair, byte) in text[2..66]
            .as_chunks_mut::<2>()
            .0
            .iter_mut()
            .zip(secret.iter())
        {
            pair[0] = b"0123456789abcdef"[usize::from(byte >> 4)];
            pair[1] = b"0123456789abcdef"[usize::from(byte & 0x0f)];
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(text.as_slice())?;
        // The address is about to be funded: the key must survive a crash.
        file.sync_all()?;
        Ok(key.address)
    }

    /// Reads a key from a file that group and others have no access to. The error names the
    /// file and never what is in it.
    pub fn read(path: &Path) -> Result<GasKey, String> {
        let fail = |why: &str| format!("gas key {}: {why}", path.display());
        let mut file = File::open(path).map_err(|e| fail(&e.to_string()))?;
        // Of the open file, so a link is judged by what it leads to.
        let meta = file.metadata().map_err(|e| fail(&e.to_string()))?;
        if !meta.is_file() {
            return Err(fail("not a file"));
        }
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(fail("group or others have access: chmod 600 it"));
        }
        let mut buffer = Zeroizing::new([0u8; MAX_FILE + 1]);
        let mut len = 0;
        while len < buffer.len() {
            match file.read(&mut buffer[len..]) {
                Ok(0) => break,
                Ok(n) => len += n,
                Err(e) => return Err(fail(&e.to_string())),
            }
        }
        let text = buffer[..len].trim_ascii();
        let hex = text.strip_prefix(b"0x").unwrap_or(text);
        let mut secret = Zeroizing::new([0u8; 32]);
        if len > MAX_FILE || !unhex(hex, secret.as_mut()) {
            return Err(fail("not 64 hex digits"));
        }
        GasKey::from_secret(&secret).ok_or_else(|| fail("not a secp256k1 key"))
    }

    pub fn address(&self) -> Address {
        self.address
    }

    /// The parity, `r` and `s` of the signature of `hash`. k256 gives the low `s`.
    fn signature(&self, hash: &Hash) -> (bool, Hash, Hash) {
        let (signature, id) = self.key.sign_prehash_recoverable(hash);
        let bytes = signature.to_bytes();
        let (mut r, mut s) = ([0; 32], [0; 32]);
        r.copy_from_slice(&bytes[..32]);
        s.copy_from_slice(&bytes[32..]);
        (id.is_y_odd(), r, s)
    }

    pub fn sign(&self, t: &Transaction) -> Signed {
        let (parity, r, s) = self.signature(&signing_hash(t));
        assemble(t, parity, &r, &s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eth::recover;

    /// Regression caught: the wrong parity or a high `s`, so the chain reads another sender
    /// or refuses the transaction.
    #[test]
    fn a_signed_transaction_is_from_the_key() {
        let key = GasKey::from_secret(&[0x46; 32]).unwrap();
        let mut parities = [false; 2];
        for number in 0..64 {
            let t = Transaction {
                chain_id: 84532,
                number,
                tip: 1,
                max_fee: 2,
                gas: 21_000,
                to: key.address(),
                data: Vec::new(),
            };
            let hash = signing_hash(&t);
            let (parity, r, s) = key.signature(&hash);
            assert!(s[0] < 0x80, "high s");
            assert_eq!(recover(&hash, &r, &s, parity), Some(key.address()));
            assert!(key.sign(&t).raw == assemble(&t, parity, &r, &s).raw);
            parities[usize::from(parity)] = true;
        }
        assert_eq!(parities, [true, true]);
    }
}
