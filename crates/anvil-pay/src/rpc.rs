//! One provider over JSON-RPC, and the reading of what it answers. An answer is a stranger's
//! text: what does not read exactly is unusable, and none of it is kept or shown.

use crate::eth::{Address, Hash, unhex};
use anvil_x402::HttpsClient;
use http::header::CONTENT_TYPE;
use http::{HeaderMap, HeaderValue, Uri};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

/// A provider that takes longer than this is down for the call in hand.
pub const PROVIDER_TIMEOUT: Duration = Duration::from_millis(1500);
/// The most that is read of one answer.
pub const MAX_ANSWER: usize = 256 * 1024;

/// `keccak256("Transfer(address,address,uint256)")`, the first topic of a token's transfer.
const TRANSFER: Hash = [
    0xdd, 0xf2, 0x52, 0xad, 0x1b, 0xe2, 0xc8, 0x9b, 0x69, 0xc2, 0xb0, 0x68, 0xfc, 0x37, 0x8d, 0xaa,
    0x95, 0x2b, 0xa7, 0xf1, 0x63, 0xc4, 0xa1, 0x16, 0x28, 0xf5, 0x5a, 0x4d, 0xf5, 0x23, 0xb3, 0xef,
];

/// What a provider answered, with its error text already judged and dropped.
#[derive(Debug, PartialEq)]
pub enum Answer {
    Result(Value),
    /// The call ran and the contract refused it.
    Reverted,
    /// A node holds the transaction already.
    Known,
    /// Any other error, or no usable answer at all.
    Failed,
}

/// Reads the body of a JSON-RPC answer.
pub fn answer(body: &[u8]) -> Answer {
    let Ok(Value::Object(mut answer)) = serde_json::from_slice(body) else {
        return Answer::Failed;
    };
    match answer.get("error") {
        None | Some(Value::Null) => answer
            .remove("result")
            .map_or(Answer::Failed, Answer::Result),
        Some(error) => {
            let message = error["message"].as_str().unwrap_or_default();
            let message = message.to_ascii_lowercase();
            // How node programs say each. "unknown transaction type" is why the second form
            // must start the message.
            if error["code"] == 3 || message.starts_with("execution reverted") {
                Answer::Reverted
            } else if message.starts_with("known transaction")
                || ["already known", "alreadyknown", "already imported"]
                    .iter()
                    .any(|form| message.contains(form))
            {
                Answer::Known
            } else {
                Answer::Failed
            }
        }
    }
}

/// `0x` and hex digits.
fn digits(value: &Value) -> Option<&str> {
    let hex = value.as_str()?.strip_prefix("0x")?;
    hex.bytes().all(|b| b.is_ascii_hexdigit()).then_some(hex)
}

/// A number as JSON-RPC writes it.
pub fn quantity(value: &Value) -> Option<u128> {
    u128::from_str_radix(digits(value)?, 16).ok()
}

fn small(value: &Value) -> Option<u64> {
    quantity(value)?.try_into().ok()
}

/// Exactly `N` bytes.
fn bytes<const N: usize>(value: &Value) -> Option<[u8; N]> {
    let mut out = [0; N];
    unhex(digits(value)?.as_bytes(), &mut out).then_some(out)
}

/// One ABI word, which is what a call that returns one value answers. A call to an address
/// without code answers `0x`, which is not one.
pub fn word(value: &Value) -> Option<Hash> {
    bytes(value)
}

/// A word that holds a number that fits.
pub fn uint(value: &Value) -> Option<u128> {
    let word = word(value)?;
    let (high, low) = word.split_first_chunk::<16>()?;
    (high == &[0; 16]).then_some(u128::from_be_bytes(low.try_into().ok()?))
}

/// Whole bytes, of any number: what a call returned.
pub fn is_data(value: &Value) -> bool {
    digits(value).is_some_and(|hex| hex.len() % 2 == 0)
}

/// The number, time and base fee of a block.
#[derive(Debug, PartialEq, Eq)]
pub struct Head {
    pub number: u64,
    pub time: u64,
    pub base_fee: u128,
}

pub fn block_number(block: &Value) -> Option<u64> {
    small(&block["number"])
}

pub fn head(block: &Value) -> Option<Head> {
    Some(Head {
        number: block_number(block)?,
        time: small(&block["timestamp"])?,
        base_fee: quantity(&block["baseFeePerGas"])?,
    })
}

/// A token's `Transfer` event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transfer {
    pub token: Address,
    pub from: Address,
    pub to: Address,
    pub value: u128,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Receipt {
    /// Not mined, or never sent.
    Unknown,
    Mined {
        /// `false` when it reverted.
        ok: bool,
        block: u64,
        /// All the sender paid, in wei.
        cost: u128,
        transfers: Vec<Transfer>,
    },
}

/// A receipt of the transaction `tx`.
pub fn receipt(value: &Value, tx: &Hash) -> Option<Receipt> {
    if value.is_null() {
        return Some(Receipt::Unknown);
    }
    if bytes::<32>(&value["transactionHash"])? != *tx {
        return None;
    }
    let ok = match quantity(&value["status"])? {
        0 => false,
        1 => true,
        _ => return None,
    };
    let mut transfers = Vec::new();
    for log in value["logs"].as_array()? {
        transfers.extend(transfer(log)?);
    }
    Some(Receipt::Mined {
        ok,
        block: small(&value["blockNumber"])?,
        cost: cost(value)?,
        transfers,
    })
}

/// The inner `None` is a log of something else. A removed log, or a transfer that cannot be
/// read, makes the whole receipt unusable: left out, it would not be counted.
fn transfer(log: &Value) -> Option<Option<Transfer>> {
    // A reorganisation took it back: what this receipt says no longer holds.
    if !matches!(log["removed"], Value::Null | Value::Bool(false)) {
        return None;
    }
    let topics = log["topics"].as_array()?;
    // A token's transfer has three topics; another kind of contract's has four.
    if topics.len() != 3 || bytes::<32>(&topics[0]) != Some(TRANSFER) {
        return Some(None);
    }
    let holder = |topic: &Value| {
        let word = bytes::<32>(topic)?;
        let (zeros, address) = word.split_first_chunk::<12>()?;
        (zeros == &[0; 12]).then_some(Address(address.try_into().ok()?))
    };
    Some(Some(Transfer {
        token: Address(bytes(&log["address"])?),
        from: holder(&topics[1])?,
        to: holder(&topics[2])?,
        value: uint(&log["data"])?,
    }))
}

/// Gas, the L1 fee and the operator fee. The receipt holds the operator fee's two terms and
/// not the fee; this is the formula since the Jovian fork.
fn cost(receipt: &Value) -> Option<u128> {
    let gas = quantity(&receipt["gasUsed"])?;
    let optional = |name: &str| match &receipt[name] {
        Value::Null => Some(0),
        value => quantity(value),
    };
    let operator = gas
        .checked_mul(optional("operatorFeeScalar")?)?
        .checked_mul(100)?
        .checked_add(optional("operatorFeeConstant")?)?;
    gas.checked_mul(quantity(&receipt["effectiveGasPrice"])?)?
        .checked_add(optional("l1Fee")?)?
        .checked_add(operator)
}

/// One provider, on connections that are kept and used again.
#[derive(Clone)]
pub(crate) struct Provider {
    pub(crate) url: Uri,
    pub(crate) https: Arc<HttpsClient>,
}

impl Provider {
    pub(crate) async fn call(&self, method: &str, params: Value) -> Answer {
        let call = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let body = call.to_string().into_bytes();
        match self
            .https
            .post(
                self.url.clone(),
                headers,
                body,
                PROVIDER_TIMEOUT,
                MAX_ANSWER,
            )
            .await
        {
            Ok(body) => answer(&body),
            Err(_) => Answer::Failed,
        }
    }

    /// The result of a call, or nothing.
    pub(crate) async fn result(&self, method: &str, params: Value) -> Option<Value> {
        match self.call(method, params).await {
            Answer::Result(value) => Some(value),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reads(body: &str) -> Answer {
        answer(body.as_bytes())
    }

    /// Regression caught: `null`, which means "not mined", mistaken for a missing result or
    /// the other way round.
    #[test]
    fn a_null_result_is_not_a_missing_one() {
        assert_eq!(reads(r#"{"result":null}"#), Answer::Result(Value::Null));
        assert_eq!(
            reads(r#"{"result":null,"error":null}"#),
            Answer::Result(Value::Null)
        );
        assert_eq!(reads(r#"{"id":1}"#), Answer::Failed);
        assert_eq!(reads(r#"[{"result":"0x1"}]"#), Answer::Failed);
        // With an error there is no result, whatever else is there.
        let both = r#"{"result":"0x1","error":{"code":-32000,"message":"x"}}"#;
        assert_eq!(reads(both), Answer::Failed);
        assert_eq!(receipt(&Value::Null, &[0; 32]), Some(Receipt::Unknown));
        assert_eq!(receipt(&json!({}), &[0; 32]), None);
    }

    /// Regression caught: a transfer that a reorganisation took back counted as made.
    #[test]
    fn a_removed_log_is_no_receipt() {
        let log = |removed: Value| {
            let value = json!({
                "transactionHash": format!("0x{}", "00".repeat(32)),
                "status": "0x1", "blockNumber": "0x1",
                "gasUsed": "0x2", "effectiveGasPrice": "0x3",
                "logs": [{"topics": [], "removed": removed}],
            });
            receipt(&value, &[0; 32])
        };
        assert!(log(json!(false)).is_some());
        assert!(log(Value::Null).is_some());
        assert_eq!(log(json!(true)), None);
        assert_eq!(log(json!("true")), None);
    }

    /// Regression caught: a parser that takes what is not a number for one, or cuts one short.
    #[test]
    fn numbers_and_words_read_exactly() {
        assert_eq!(quantity(&json!("0x0")), Some(0));
        for wrong in [
            json!("0x"),
            json!("0x+1"),
            json!("1"),
            json!(1),
            json!(format!("0x1{}", "0".repeat(32))),
        ] {
            assert_eq!(quantity(&wrong), None, "{wrong}");
        }
        assert_eq!(word(&json!(format!("0x{}", "0".repeat(62)))), None);
        assert_eq!(word(&json!("0x")), None);
        assert_eq!(uint(&json!(format!("0x1{}", "0".repeat(63)))), None);
        assert!(is_data(&json!("0x")));
        assert!(!is_data(&json!("0x1")));
        assert!(!is_data(&Value::Null));
    }

    /// Regression caught: a cost that wraps to a small one, or panics.
    #[test]
    fn a_cost_too_large_is_no_receipt() {
        let max = format!("0x{}", "f".repeat(32));
        let mut value = json!({
            "transactionHash": format!("0x{}", "00".repeat(32)),
            "status": "0x1", "blockNumber": "0x1", "logs": [],
            "gasUsed": "0x2", "effectiveGasPrice": "0x3",
        });
        let read = |value: &Value| receipt(value, &[0; 32]);
        assert!(matches!(read(&value), Some(Receipt::Mined { cost: 6, .. })));
        for field in [
            "effectiveGasPrice",
            "l1Fee",
            "operatorFeeScalar",
            "operatorFeeConstant",
        ] {
            let before = value[field].clone();
            value[field] = json!(max);
            assert_eq!(read(&value), None, "{field}");
            value[field] = before;
        }
        value["status"] = json!("0x2");
        assert_eq!(read(&value), None);
    }
}
