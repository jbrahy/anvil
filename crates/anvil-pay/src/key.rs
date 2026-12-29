//! The gas key: the account that pays to send payments. It is read once from a file only its
//! owner can read, and never appears in an error or in `Debug`.

use crate::eth::{Address, Hash, Signed, Transaction, assemble, signing_hash, unhex};
use k256::ecdsa::SigningKey;
use std::fmt;
use std::fs::{self, File, OpenOptions};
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
        // And its name with it.
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
        File::open(parent.unwrap_or(Path::new(".")))?.sync_all()?;
        Ok(key.address)
    }

    /// Reads a key from a file that group and others have no access to. The error names the
    /// file and never what is in it.
    pub fn read(path: &Path) -> Result<GasKey, String> {
        let fail = |why: &str| format!("gas key {}: {why}", path.display());
        let mut file = open_private(path).map_err(|why| fail(&why))?;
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

/// Opens a file that holds a secret: a regular file that group and others have no access to.
/// The error says why and names nothing.
pub(crate) fn open_private(path: &Path) -> Result<File, String> {
    const NOT_A_FILE: &str = "not a file";
    // Asked first, because opening a FIFO waits for a writer and would hang the start.
    if !fs::metadata(path).map_err(|e| e.to_string())?.is_file() {
        return Err(NOT_A_FILE.to_owned());
    }
    let file = File::open(path).map_err(|e| e.to_string())?;
    // Of the open file, so a link is judged by what it leads to. This is the check that
    // counts: the path may have changed since it was asked.
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err(NOT_A_FILE.to_owned());
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err("group or others have access: chmod 600 it".to_owned());
    }
    Ok(file)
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

    /// Signed by viem 2.58.15 with the same key, chain 84532, a tip of 1000000, a fee cap of
    /// 2^64 + 7, 150000 gas, no value and the data `deadbeef`. The nonces were searched for
    /// the cases: (nonce, raw, hash). Each has parity 0; the second has an `r` and the third
    /// an `s` that starts with a zero byte.
    const VIEM: [(u64, &str, &str); 3] = [
        (
            2,
            "02f87683014a3402830f424089010000000000000007830249f094036cbd53842c5426634e7929541ec2318f3dcf7e8084deadbeefc080a048d9ae6acd5025fb8e92353a47dc2272ec598b192e96c16aae5db8e141f1cafea071ea50d6b199d1f3f52a0f5c1d287519239b2b4c727e90589321e177f05508fd",
            "7e5215a8a3a3eedf62d2165189fab36516029c07456d08fce89edca313d7d9d7",
        ),
        (
            28,
            "02f87583014a341c830f424089010000000000000007830249f094036cbd53842c5426634e7929541ec2318f3dcf7e8084deadbeefc0809f71b649eb99882eb3c7cfb7d3d1169486997d0b1c720a8e8b2074ec25d39aa3a00516c43f2fd884bb648cc611b8de1a8e21cc4d5daad0d9179895ecdfa04de6ee",
            "2e1efdf4b136ea9ea6ce412b2d385b8e09ce0852f2d3617108a9f831a840da4d",
        ),
        (
            9,
            "02f87583014a3409830f424089010000000000000007830249f094036cbd53842c5426634e7929541ec2318f3dcf7e8084deadbeefc080a0fb349aa94bbd11f86a24ba0871c52f9132c889b7c7e519c3593f4b2eb29528c79f01b1d59a92efb7e454690d338521a7bb6bd320741533d69cfa623635634b4f",
            "adc91981b2873b6af6f15efa69d8e38a1a2748d6861072836438b62818b0ebce",
        ),
    ];

    /// Regression caught: a parity of zero, or an `r` or `s` with a leading zero byte, encoded
    /// as the bytes they are rather than as numbers, so the chain refuses the transaction.
    #[test]
    fn signed_transactions_match_viem() {
        let key = GasKey::from_secret(&[0x46; 32]).unwrap();
        for (number, raw, hash) in VIEM {
            let mut to = [0; 20];
            assert!(unhex(b"036CbD53842c5426634e7929541eC2318f3dCF7e", &mut to));
            let signed = key.sign(&Transaction {
                chain_id: 84532,
                number,
                tip: 1_000_000,
                max_fee: (1 << 64) + 7,
                gas: 150_000,
                to: Address(to),
                data: vec![0xde, 0xad, 0xbe, 0xef],
            });
            let mut expected = vec![0; raw.len() / 2];
            assert!(unhex(raw.as_bytes(), &mut expected));
            assert!(signed.raw == expected, "raw of nonce {number}");
            let mut expected = [0; 32];
            assert!(unhex(hash.as_bytes(), &mut expected));
            assert!(signed.hash == expected, "hash of nonce {number}");
        }
    }
}
