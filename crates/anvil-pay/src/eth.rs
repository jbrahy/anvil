//! The bytes Ethereum signs and sends: addresses, the EIP-712 digest of an EIP-3009
//! authorization, the `transferWithAuthorization` call and the EIP-1559 transaction.

use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use sha3::{Digest, Keccak256};
use std::fmt;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Address(pub [u8; 20]);

impl Address {
    /// `0x` and 40 hex digits, in either case, as anvil's config takes them.
    pub(crate) fn parse(written: &str) -> Option<Address> {
        let mut address = [0; 20];
        unhex(written.strip_prefix("0x")?.as_bytes(), &mut address).then_some(Address(address))
    }

    /// The last twenty bytes of the hash of the public key's two coordinates.
    pub(crate) fn of(key: &VerifyingKey) -> Address {
        let hash = keccak(&[&key.to_sec1_point(false).as_bytes()[1..]]);
        let mut address = [0; 20];
        address.copy_from_slice(&hash[12..]);
        Address(address)
    }
}

/// EIP-55: the case of each letter is a checksum.
impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hex: String = self.0.iter().map(|byte| format!("{byte:02x}")).collect();
        let check = keccak(&[hex.as_bytes()]);
        f.write_str("0x")?;
        for (i, digit) in hex.chars().enumerate() {
            let nibble = if i % 2 == 0 {
                check[i / 2] >> 4
            } else {
                check[i / 2] & 0x0f
            };
            let digit = if nibble >= 8 {
                digit.to_ascii_uppercase()
            } else {
                digit
            };
            fmt::Write::write_char(f, digit)?;
        }
        Ok(())
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

pub type Hash = [u8; 32];

fn keccak(parts: &[&[u8]]) -> Hash {
    let mut hasher = Keccak256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// Fills `out` from exactly twice as many hex digits. `false` for anything else.
pub(crate) fn unhex(hex: &[u8], out: &mut [u8]) -> bool {
    let digit = |d: u8| char::from(d).to_digit(16);
    let (pairs, rest) = hex.as_chunks::<2>();
    rest.is_empty()
        && pairs.len() == out.len()
        && pairs.iter().zip(out).all(|(&[high, low], byte)| {
            let (Some(high), Some(low)) = (digit(high), digit(low)) else {
                return false;
            };
            *byte = (high * 16 + low) as u8;
            true
        })
}

/// A number as an ABI word.
fn uint(value: u128) -> Hash {
    let mut word = [0; 32];
    word[16..].copy_from_slice(&value.to_be_bytes());
    word
}

/// An address as an ABI word.
fn padded(address: Address) -> Hash {
    let mut word = [0; 32];
    word[12..].copy_from_slice(&address.0);
    word
}

/// The EIP-712 domain of a token.
pub struct Domain {
    pub name: String,
    pub version: String,
    pub chain_id: u64,
    pub token: Address,
}

impl Domain {
    pub fn separator(&self) -> Hash {
        keccak(&[
            &keccak(&[b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"]),
            &keccak(&[self.name.as_bytes()]),
            &keccak(&[self.version.as_bytes()]),
            &uint(self.chain_id.into()),
            &padded(self.token),
        ])
    }
}

/// An EIP-3009 `TransferWithAuthorization` message.
#[derive(Clone, PartialEq, Eq)]
pub struct Authorization {
    pub from: Address,
    pub to: Address,
    pub value: u128,
    pub valid_after: u64,
    pub valid_before: u64,
    pub nonce: Hash,
}

impl Authorization {
    /// The six fields as ABI words, in the order both the digest and the call take them.
    fn words(&self) -> [Hash; 6] {
        [
            padded(self.from),
            padded(self.to),
            uint(self.value),
            uint(self.valid_after.into()),
            uint(self.valid_before.into()),
            self.nonce,
        ]
    }

    /// What the payer signs.
    fn digest(&self, domain: &Domain) -> Hash {
        let kind = keccak(&[b"TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"]);
        let message = keccak(&[&kind, self.words().as_flattened()]);
        keccak(&[&[0x19, 0x01], &domain.separator(), &message])
    }
}

/// The payer's signature of an [`Authorization`]. Whoever holds both can move the money, so
/// this has no `Debug`.
pub struct PayerSignature {
    pub v: u8,
    pub r: Hash,
    pub s: Hash,
}

impl PayerSignature {
    /// `0x`, then `r`, `s` and `v`. `None` for anything the token would refuse: `v` other
    /// than 27 or 28, or an `s` in the upper half of the order.
    pub fn parse(hex: &str) -> Option<PayerSignature> {
        let mut bytes = [0; 65];
        if !unhex(hex.strip_prefix("0x")?.as_bytes(), &mut bytes) {
            return None;
        }
        let (mut r, mut s) = ([0; 32], [0; 32]);
        r.copy_from_slice(&bytes[..32]);
        s.copy_from_slice(&bytes[32..64]);
        let v = bytes[64];
        if !matches!(v, 27 | 28) || low_s(&r, &s).is_none() {
            return None;
        }
        Some(PayerSignature { v, r, s })
    }
}

/// Who signed `a` with `s`. The caller compares it with `a.from`.
pub fn recover_payer(a: &Authorization, s: &PayerSignature, d: &Domain) -> Option<Address> {
    let parity = match s.v {
        27 => false,
        28 => true,
        _ => return None,
    };
    recover(&a.digest(d), &s.r, &s.s, parity)
}

/// The call data of `transferWithAuthorization` with `v, r, s`.
pub fn transfer_call(a: &Authorization, s: &PayerSignature) -> Vec<u8> {
    let mut call = vec![0xe3, 0xee, 0x16, 0x0e];
    call.extend_from_slice(a.words().as_flattened());
    call.extend_from_slice(&uint(s.v.into()));
    call.extend_from_slice(&s.r);
    call.extend_from_slice(&s.s);
    call
}

/// An EIP-1559 transaction with no value and an empty access list. No `Debug`: `data` holds
/// the payer's signature.
pub struct Transaction {
    pub chain_id: u64,
    pub number: u64,
    pub tip: u128,
    pub max_fee: u128,
    pub gas: u64,
    pub to: Address,
    pub data: Vec<u8>,
}

impl Transaction {
    /// The list's items, without its header: what is signed, and what is sent before the
    /// signature.
    fn items(&self) -> Vec<u8> {
        let mut out = Vec::new();
        rlp_int(&self.chain_id.to_be_bytes(), &mut out);
        rlp_int(&self.number.to_be_bytes(), &mut out);
        rlp_int(&self.tip.to_be_bytes(), &mut out);
        rlp_int(&self.max_fee.to_be_bytes(), &mut out);
        rlp_int(&self.gas.to_be_bytes(), &mut out);
        rlp_bytes(&self.to.0, &mut out);
        rlp_int(&[], &mut out); // value
        rlp_bytes(&self.data, &mut out);
        out.push(0xc0); // access list
        out
    }

    /// The transaction in `raw`, as this program signed it: what a replacement is built from,
    /// also after a restart. `None` for anything else.
    pub(crate) fn read(raw: &[u8]) -> Option<Transaction> {
        let (list, items, rest) = rlp_item(raw.strip_prefix(&[0x02])?)?;
        if !list || !rest.is_empty() {
            return None;
        }
        let mut items = items;
        let mut next = || {
            let (list, payload, rest) = rlp_item(items)?;
            items = rest;
            Some((list, payload))
        };
        let mut string = || next().and_then(|(list, payload)| (!list).then_some(payload));
        Some(Transaction {
            chain_id: integer(string()?)?.try_into().ok()?,
            number: integer(string()?)?.try_into().ok()?,
            tip: integer(string()?)?,
            max_fee: integer(string()?)?,
            gas: integer(string()?)?.try_into().ok()?,
            to: Address(string()?.try_into().ok()?),
            data: {
                string()?; // value
                string()?.to_vec()
            },
        })
    }
}

/// The first RLP item of `bytes`: whether it is a list, its payload, and what follows it.
fn rlp_item(bytes: &[u8]) -> Option<(bool, &[u8], &[u8])> {
    let (&first, rest) = bytes.split_first()?;
    let (list, short) = match first {
        0..=0x7f => return Some((false, &bytes[..1], rest)),
        0x80..=0xbf => (false, first - 0x80),
        _ => (true, first - 0xc0),
    };
    let (rest, len) = if short <= 55 {
        (rest, usize::from(short))
    } else {
        let (size, rest) = rest.split_at_checked(usize::from(short - 55))?;
        (rest, usize::try_from(integer(size)?).ok()?)
    };
    let (payload, rest) = rest.split_at_checked(len)?;
    Some((list, payload, rest))
}

fn integer(big_endian: &[u8]) -> Option<u128> {
    let fold = |n: u128, &byte: &u8| n << 8 | u128::from(byte);
    (big_endian.len() <= 16).then(|| big_endian.iter().fold(0, fold))
}

/// A signed transaction, ready to send.
pub struct Signed {
    pub raw: Vec<u8>,
    pub hash: Hash,
}

/// The type byte and the list of `items`.
fn typed(items: &[u8]) -> Vec<u8> {
    let mut out = vec![0x02];
    rlp_header(0xc0, items.len(), &mut out);
    out.extend_from_slice(items);
    out
}

pub(crate) fn signing_hash(t: &Transaction) -> Hash {
    keccak(&[&typed(&t.items())])
}

pub(crate) fn assemble(t: &Transaction, parity: bool, r: &Hash, s: &Hash) -> Signed {
    let mut items = t.items();
    rlp_int(&[u8::from(parity)], &mut items);
    rlp_int(r, &mut items);
    rlp_int(s, &mut items);
    let raw = typed(&items);
    let hash = keccak(&[&raw]);
    Signed { raw, hash }
}

/// Refuses what is not a signature, and an `s` in the upper half of the order: it has a twin
/// that signs the same message, which the token refuses and k256's recovery accepts.
fn low_s(r: &Hash, s: &Hash) -> Option<Signature> {
    let signature = Signature::from_slice([*r, *s].as_flattened()).ok()?;
    (signature.normalize_s() == signature).then_some(signature)
}

/// Who signed `hash`.
pub(crate) fn recover(hash: &Hash, r: &Hash, s: &Hash, parity: bool) -> Option<Address> {
    let signature = low_s(r, s)?;
    let id = RecoveryId::from_byte(u8::from(parity))?;
    let key = VerifyingKey::recover_from_prehash(hash, &signature, id).ok()?;
    Some(Address::of(&key))
}

/// The header of a string (`base` 0x80) or a list (0xc0) of `len` bytes.
fn rlp_header(base: u8, len: usize, out: &mut Vec<u8>) {
    if len <= 55 {
        out.push(base + len as u8);
    } else {
        let big = len.to_be_bytes();
        let big = &big[big.iter().take_while(|&&byte| byte == 0).count()..];
        out.push(base + 55 + big.len() as u8);
        out.extend_from_slice(big);
    }
}

fn rlp_bytes(bytes: &[u8], out: &mut Vec<u8>) {
    if !matches!(bytes, [0..=0x7f]) {
        rlp_header(0x80, bytes.len(), out);
    }
    out.extend_from_slice(bytes);
}

/// An integer is the string of its bytes without leading zeros.
fn rlp_int(big_endian: &[u8], out: &mut Vec<u8>) {
    let zeros = big_endian.iter().take_while(|&&byte| byte == 0).count();
    rlp_bytes(&big_endian[zeros..], out);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(hex: &str) -> Vec<u8> {
        let hex = hex.strip_prefix("0x").unwrap_or(hex);
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    fn array<const N: usize>(hex: &str) -> [u8; N] {
        bytes(hex).try_into().unwrap()
    }

    fn address(hex: &str) -> Address {
        Address(array(hex))
    }

    /// Circle's test USDC on Base Sepolia.
    fn usdc() -> Domain {
        Domain {
            name: "USDC".to_owned(),
            version: "2".to_owned(),
            chain_id: 84532,
            token: address("0x036CbD53842c5426634e7929541ec2318f3dCF7e"),
        }
    }

    // A payment collected on Base Sepolia, read from the chain on 2026-12-28.
    const TX_HASH: &str = "0x4c5a98b2c352cf8d7fcd6ef530e4e7b6cab5ecd947b9e13687259e0fd10a0546";
    const TX_SIGNING_HASH: &str =
        "0xc7d6331da1edd5f2c50dbb097f3bb290930c7e228e11c5a83418f2cc2933b44d";
    const TX_SENDER: &str = "0xd407e409e34e0b9afb99ecceb609bdbcd5e7f1bf";
    const TX_R: &str = "0xb90fd2dafb6e5330b2754e28804e4ea24d5c132aaf59e8a3bb649c47a133dfb6";
    const TX_S: &str = "0x463536bb873b24fff87875a882a07e7948a4805742146577e830fb9c412ee365";
    /// The call data: the selector and nine words.
    const TX_INPUT: [&str; 10] = [
        "e3ee160e",
        "000000000000000000000000fc56dd43e809365fea62e8b45ae4206d8004929c",
        "0000000000000000000000003ff308dec3f1e11fb2b6f0bb3418ebc2897f2f6e",
        "0000000000000000000000000000000000000000000000000000000000002710",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "000000000000000000000000000000000000000000000000000000006b32937b",
        "67df7864755e2f3e7dac479260d6182bfb788befcb57809fe61fd6157b79d6e1",
        "000000000000000000000000000000000000000000000000000000000000001b",
        "5bf53abe92738dda4981b124db55c3075d7393201175264b251ab9d995f33735",
        "50178e7af3c2450b9d69a811fa0f79410e54961d97f72ece5e3864358d5ffa67",
    ];

    fn real_transaction() -> Transaction {
        Transaction {
            chain_id: 84532,
            number: 0x4a2f52,
            tip: 0xf4240,
            max_fee: 0x6acfc0,
            gas: 0x15273,
            to: usdc().token,
            data: bytes(&TX_INPUT.concat()),
        }
    }

    // Signed by the Go client in tools/x402-payclient (x402 2.22.0) with a key made for it and
    // thrown away.
    const GO_PAYER: &str = "0x4356aB7e1ed1aEa697731bbD4D384BB6a541CEfD";
    const GO_SIGNATURE: &str = "0xb0a13c61d0769d85bd668fcfe68fe700479213be1863e83bfd1bb567b9efd1c8425e3dab57288131db83e7db4194f60e1511ba7b52cb18a44dd300fdc78fab961c";

    fn go_authorization() -> Authorization {
        Authorization {
            from: address(GO_PAYER),
            to: address("0x3ff308dEC3f1e11Fb2B6f0Bb3418eBc2897f2F6e"),
            value: 10_000,
            valid_after: 0,
            valid_before: 1_798_508_387,
            nonce: array("0xc75eaa305d874768551b6eae42a0fbaf43e8cb1138e9b32919371d7d5b33500f"),
        }
    }

    /// The order of the secp256k1 group.
    const N: &str = "0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";

    /// `n - s`: the other signature of the same message by the same key.
    fn negate(s: &Hash) -> Hash {
        let n: Hash = array(N);
        let mut out = [0; 32];
        let mut borrow = 0;
        for i in (0..32).rev() {
            let d = i16::from(n[i]) - i16::from(s[i]) - borrow;
            borrow = i16::from(d < 0);
            out[i] = d.rem_euclid(256) as u8;
        }
        out
    }

    fn hex_of(v: u8, r: &Hash, s: &Hash) -> String {
        let all: String = r
            .iter()
            .chain(s)
            .chain([&v])
            .map(|b| format!("{b:02x}"))
            .collect();
        format!("0x{all}")
    }

    /// Regression caught: a replacement built from fields read wrong out of the journal's bytes,
    /// or a damaged line that stops the program.
    #[test]
    fn a_signed_transaction_reads_back() {
        let t = real_transaction();
        let raw = assemble(&t, true, &array(TX_R), &array(TX_S)).raw;
        let back = Transaction::read(&raw).unwrap();
        assert_eq!(
            (back.chain_id, back.number, back.tip, back.max_fee, back.gas),
            (t.chain_id, t.number, t.tip, t.max_fee, t.gas)
        );
        assert_eq!((back.to, back.data), (t.to, t.data));
        for length in 0..raw.len() {
            assert!(Transaction::read(&raw[..length]).is_none(), "{length}");
        }
    }

    /// Regression caught: a wrong field order, integer encoding or type byte, so the hash
    /// told to the site is not the one the chain knows.
    #[test]
    fn the_real_transaction_encodes_to_its_hash() {
        let t = real_transaction();
        assert!(
            signing_hash(&t) == array::<32>(TX_SIGNING_HASH),
            "signing hash"
        );
        let signed = assemble(&t, true, &array(TX_R), &array(TX_S));
        assert!(signed.hash == array::<32>(TX_HASH), "transaction hash");
        assert_eq!(signed.raw[0], 2);
    }

    /// Regression caught: parity, r or s handled so that a key's address comes out wrong.
    #[test]
    fn the_sender_is_recovered() {
        let from = recover(&array(TX_SIGNING_HASH), &array(TX_R), &array(TX_S), true);
        assert_eq!(from, Some(address(TX_SENDER)));
    }

    /// Regression caught: a domain that differs from the token's, so no signature verifies.
    #[test]
    fn the_token_domain_matches_the_chain() {
        let chain: Hash =
            array("0x71f17a3b2ff373b803d70a5a07c046c1a2bc8e89c09ef722fcb047abe94c9818");
        assert!(usdc().separator() == chain);
    }

    /// Regression caught: the call laid out so that the token reads other values than were
    /// signed. The expected bytes are what a real client's payment was collected with.
    #[test]
    fn the_real_call_is_rebuilt_and_its_payer_recovered() {
        let word = |i: usize| -> Hash { array(TX_INPUT[i]) };
        let a = Authorization {
            from: address("0xfc56dd43e809365fea62e8b45ae4206d8004929c"),
            to: address("0x3ff308dec3f1e11fb2b6f0bb3418ebc2897f2f6e"),
            value: 10_000,
            valid_after: 0,
            valid_before: 0x6b32937b,
            nonce: word(6),
        };
        let s = PayerSignature::parse(&hex_of(27, &word(8), &word(9))).expect("parses");
        let call = transfer_call(&a, &s);
        assert_eq!(call.len(), 292);
        assert!(call == bytes(&TX_INPUT.concat()), "call data");
        assert_eq!(recover_payer(&a, &s, &usdc()), Some(a.from));
    }

    /// Regression caught: a digest that a widely used client does not sign. Also checks
    /// EIP-55 against the address that client printed.
    #[test]
    fn a_real_client_authorization_recovers() {
        let s = PayerSignature::parse(GO_SIGNATURE).expect("parses");
        let payer = recover_payer(&go_authorization(), &s, &usdc()).expect("recovers");
        assert_eq!(payer, address(GO_PAYER));
        assert_eq!(payer.to_string(), GO_PAYER);
    }

    /// The examples of EIP-55.
    #[test]
    fn addresses_are_shown_with_their_checksum() {
        for shown in [
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
            "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
            "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
        ] {
            assert_eq!(address(shown).to_string(), shown);
            assert_eq!(format!("{:?}", address(shown)), shown);
        }
    }

    /// The published RLP examples and the edges between its forms.
    #[test]
    fn rlp_matches_published_vectors() {
        let string = |input: &[u8]| {
            let mut out = Vec::new();
            rlp_bytes(input, &mut out);
            out
        };
        let int = |input: &[u8]| {
            let mut out = Vec::new();
            rlp_int(input, &mut out);
            out
        };
        assert_eq!(string(b""), [0x80]);
        assert_eq!(string(b"dog"), b"\x83dog");
        assert_eq!(string(&[0x00]), [0x00]);
        assert_eq!(string(&[0x7f]), [0x7f]);
        assert_eq!(string(&[0x80]), [0x81, 0x80]);
        assert_eq!(string(&[7; 55]), [&[0xb7][..], &[7; 55]].concat());
        assert_eq!(string(&[7; 56]), [&[0xb8, 56][..], &[7; 56]].concat());
        assert_eq!(string(&[7; 1024]), [&[0xb9, 4, 0][..], &[7; 1024]].concat());
        assert_eq!(int(&0u64.to_be_bytes()), [0x80]);
        assert_eq!(int(&15u64.to_be_bytes()), [0x0f]);
        assert_eq!(int(&1024u64.to_be_bytes()), [0x82, 0x04, 0x00]);
        // An r or s that starts with a zero byte is sent without it.
        let mut r = [9; 32];
        r[0] = 0;
        assert_eq!(int(&r), [&[0x80 + 31][..], &[9; 31]].concat());
    }

    /// Regression caught: a signature the token refuses being accepted here, so gas is spent
    /// on a transfer that reverts.
    #[test]
    fn high_s_wrong_v_and_64_bytes_are_refused() {
        let good = PayerSignature::parse(GO_SIGNATURE).expect("parses");
        let (r, s, v) = (good.r, good.s, good.v);
        // The twin signs the same message by the same key: only the low s rule refuses it.
        let (high, flipped) = (negate(&s), 55 - v);
        assert!(
            PayerSignature::parse(&hex_of(flipped, &r, &high)).is_none(),
            "high s"
        );
        let twin = PayerSignature {
            v: flipped,
            r,
            s: high,
        };
        assert_eq!(recover_payer(&go_authorization(), &twin, &usdc()), None);
        for wrong in [0, 1, 26, 29, 30, 255] {
            assert!(
                PayerSignature::parse(&hex_of(wrong, &r, &s)).is_none(),
                "v {wrong}"
            );
            let built = PayerSignature { v: wrong, r, s };
            assert_eq!(
                recover_payer(&go_authorization(), &built, &usdc()),
                None,
                "v {wrong}"
            );
        }
        let whole = hex_of(v, &r, &s);
        assert!(
            PayerSignature::parse(&whole[..2 + 128]).is_none(),
            "64 bytes"
        );
        assert!(
            PayerSignature::parse(&format!("{whole}00")).is_none(),
            "66 bytes"
        );
        assert!(PayerSignature::parse(&whole[2..]).is_none(), "no 0x");
        assert!(
            PayerSignature::parse(&format!("0x{}", "é".repeat(65))).is_none(),
            "not hex"
        );
        assert!(
            PayerSignature::parse(&format!("0x+{}", &whole[3..])).is_none(),
            "a sign"
        );
        assert!(
            PayerSignature::parse(&hex_of(v, &[0; 32], &s)).is_none(),
            "r of zero"
        );
    }

    /// Regression caught: a field left out of the digest, which anyone could then change.
    #[test]
    fn a_changed_field_recovers_someone_else() {
        let s = PayerSignature::parse(GO_SIGNATURE).expect("parses");
        let payer = address(GO_PAYER);
        assert_eq!(recover_payer(&go_authorization(), &s, &usdc()), Some(payer));
        type Change = fn(&mut Authorization);
        let changes: [(&str, Change); 6] = [
            ("from", |a| a.from.0[19] ^= 1),
            ("to", |a| a.to.0[19] ^= 1),
            ("value", |a| a.value += 1),
            ("valid_after", |a| a.valid_after += 1),
            ("valid_before", |a| a.valid_before += 1),
            ("nonce", |a| a.nonce[31] ^= 1),
        ];
        for (field, change) in changes {
            let mut a = go_authorization();
            change(&mut a);
            assert_ne!(recover_payer(&a, &s, &usdc()), Some(payer), "{field}");
        }
    }

    /// Regression caught: a number cut to 64 bits on its way into the call. The expected
    /// bytes are viem 2.58.15's `encodeFunctionData` for these arguments.
    #[test]
    fn a_value_above_u64_reaches_the_call_whole() {
        let a = Authorization {
            from: Address([0x11; 20]),
            to: Address([0x22; 20]),
            value: 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210,
            valid_after: 1,
            valid_before: u64::MAX,
            nonce: [0x33; 32],
        };
        let s = PayerSignature {
            v: 28,
            r: [0x44; 32],
            s: [0x55; 32],
        };
        let expected = [
            "e3ee160e",
            "0000000000000000000000001111111111111111111111111111111111111111",
            "0000000000000000000000002222222222222222222222222222222222222222",
            "000000000000000000000000000000000123456789abcdeffedcba9876543210",
            "0000000000000000000000000000000000000000000000000000000000000001",
            "000000000000000000000000000000000000000000000000ffffffffffffffff",
            "3333333333333333333333333333333333333333333333333333333333333333",
            "000000000000000000000000000000000000000000000000000000000000001c",
            "4444444444444444444444444444444444444444444444444444444444444444",
            "5555555555555555555555555555555555555555555555555555555555555555",
        ];
        assert!(transfer_call(&a, &s) == bytes(&expected.concat()));
    }
}
