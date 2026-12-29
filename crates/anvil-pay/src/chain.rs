//! All providers together. Each question goes to all of them at once, and an answer counts
//! when two give it (one, when only one is configured): a slow, broken or lying provider can
//! stop sales, not make one.

use crate::config::RpcUrl;
use crate::eth::{Address, Domain, Hash};
use crate::rpc::{self, Answer, Provider};
pub use crate::rpc::{PROVIDER_TIMEOUT, Receipt, Transfer};
use anvil_x402::HttpsClient;
use rustls::RootCertStore;
use serde_json::{Value, json};
use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout_at};

/// Providers whose heads are further apart than this do not count as agreeing.
pub const HEAD_SPREAD: u64 = 5;
/// Nor does one whose head is older than this.
pub const HEAD_AGE: u64 = 30;

/// The pause before a provider is asked for its number again: a moment apart is not a
/// disagreement.
const ASK_AGAIN: Duration = Duration::from_millis(100);
/// How long [`Chain::send`] waits for the others once one has taken the transaction.
const SEND_GRACE: Duration = Duration::from_millis(250);

/// The L1 and operator fee oracle of an OP Stack chain.
const ORACLE: &str = "0x420000000000000000000000000000000000000F";
const DOMAIN_SEPARATOR: [u8; 4] = [0x36, 0x44, 0xe5, 0x15];
const BALANCE_OF: [u8; 4] = [0x70, 0xa0, 0x82, 0x31];
const AUTHORIZATION_STATE: [u8; 4] = [0xe9, 0x4a, 0x01, 0x02];
const L1_FEE_UPPER_BOUND: [u8; 4] = [0xf1, 0xc7, 0xa5, 0x8b];
const OPERATOR_FEE: [u8; 4] = [0x27, 0x5a, 0xed, 0xd2];

/// Why there is no answer. Fixed text only: nothing a provider says gets in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainError {
    NoAgreement,
    NoAnswer,
    WrongChain,
    WrongToken,
}

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoAgreement => "the providers do not agree",
            Self::NoAnswer => "too few providers answered",
            Self::WrongChain => "a provider is on another chain",
            Self::WrongToken => "the token or its EIP-712 name and version are not as configured",
        })
    }
}

impl std::error::Error for ChainError {}

/// What one provider's answer says about the token.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Token {
    Right,
    Wrong,
    Reverted,
    Unknown,
}

/// The chain as agreeing providers see it now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    /// The lowest of their head blocks.
    pub head: u64,
    /// The wallet's gas money, the lowest.
    pub balance: u128,
    /// The highest of their fees.
    pub base_fee: u128,
    pub tip: u128,
}

#[derive(Clone)]
pub struct Chain {
    providers: Vec<Provider>,
}

impl Chain {
    pub fn new(rpc: &[RpcUrl], roots: RootCertStore) -> Result<Chain, String> {
        if rpc.is_empty() {
            return Err("no provider".to_owned());
        }
        let https = Arc::new(HttpsClient::new(roots, PROVIDER_TIMEOUT)?);
        let providers = rpc
            .iter()
            .map(|url| Provider {
                url: url.uri().clone(),
                https: https.clone(),
            })
            .collect();
        Ok(Chain { providers })
    }

    /// How many must say the same.
    fn needed(&self) -> usize {
        self.providers.len().min(2)
    }

    /// Asks every provider and returns as soon as `agreed` accepts what has come in; each
    /// provider is in it once. `Err` holds what had come in when there was nothing left to
    /// wait for.
    async fn ask<T, R, F>(
        &self,
        call: impl Fn(Provider) -> F,
        agreed: impl Fn(&[T]) -> Option<R>,
    ) -> Result<R, Vec<T>>
    where
        T: Send + 'static,
        F: Future<Output = Option<T>> + Send + 'static,
    {
        // Dropping the set stops the calls that are no longer needed.
        let mut calls = JoinSet::new();
        for provider in &self.providers {
            calls.spawn(call(provider.clone()));
        }
        let mut answers = Vec::new();
        let until = deadline();
        while let Ok(Some(done)) = timeout_at(until, calls.join_next()).await {
            let Ok(Some(answer)) = done else {
                continue;
            };
            answers.push(answer);
            if let Some(result) = agreed(&answers) {
                return Ok(result);
            }
        }
        Err(answers)
    }

    /// Whether too few answered, or enough did and differed.
    fn failed<T>(&self, answers: &[T]) -> ChainError {
        if answers.len() < self.needed() {
            ChainError::NoAnswer
        } else {
            ChainError::NoAgreement
        }
    }

    /// The answer that enough providers give word for word.
    async fn same<T, F>(&self, call: impl Fn(Provider) -> F) -> Result<T, ChainError>
    where
        T: Clone + PartialEq + Send + 'static,
        F: Future<Output = Option<T>> + Send + 'static,
    {
        let needed = self.needed();
        self.ask(call, |answers| twice(answers, needed))
            .await
            .map_err(|answers| self.failed(&answers))
    }

    /// For numbers that may differ a little between honest providers: `pick` of the first
    /// enough that answer, the value that is safer to act on.
    async fn safer<T, F>(
        &self,
        call: impl Fn(Provider) -> F,
        pick: fn(T, T) -> T,
    ) -> Result<T, ChainError>
    where
        T: Copy + Send + 'static,
        F: Future<Output = Option<T>> + Send + 'static,
    {
        let needed = self.needed();
        let enough = |answers: &[T]| {
            (answers.len() >= needed).then(|| answers.iter().copied().reduce(pick))?
        };
        self.ask(call, enough)
            .await
            .map_err(|_| ChainError::NoAnswer)
    }

    /// The chain id and the token's domain separator. One that is wrong is named even when
    /// another provider is down.
    pub async fn check(&self, domain: &Domain) -> Result<(), ChainError> {
        let (chain, token) = (u128::from(domain.chain_id), domain.token);
        let separator = domain.separator();
        let call = |provider: Provider| async move {
            let (id, answered) = tokio::join!(
                provider.result("eth_chainId", json!([])),
                eth_call(&provider, token, &DOMAIN_SEPARATOR, &[]),
            );
            let id = rpc::quantity(&id?)?;
            // A result or a revert judges the token; another error says nothing about it.
            let token = match answered {
                Answer::Result(value) if rpc::word(&value) == Some(separator) => Token::Right,
                Answer::Result(_) => Token::Wrong,
                Answer::Reverted => Token::Reverted,
                _ => Token::Unknown,
            };
            Some((id, token))
        };
        let needed = self.needed();
        let right = |answers: &[(u128, Token)]| {
            let right = answers.iter().filter(|a| **a == (chain, Token::Right));
            (right.count() >= needed).then_some(())
        };
        self.ask(call, right).await.map_err(|answers| {
            let count = |token| answers.iter().filter(|(_, t)| *t == token).count();
            if answers.iter().any(|(id, _)| *id != chain) {
                ChainError::WrongChain
            } else if count(Token::Wrong) > 0 || count(Token::Reverted) >= needed {
                ChainError::WrongToken
            } else {
                ChainError::NoAnswer
            }
        })
    }

    /// The head that enough providers are near, with the wallet's balance and the fees.
    pub async fn view(&self, wallet: Address) -> Result<View, ChainError> {
        let call = |provider: Provider| async move {
            let (block, balance, tip) = tokio::join!(
                provider.result("eth_getBlockByNumber", json!(["latest", false])),
                provider.result("eth_getBalance", json!([wallet.to_string(), "latest"])),
                provider.result("eth_maxPriorityFeePerGas", json!([])),
            );
            Some((
                rpc::head(&block?)?,
                rpc::quantity(&balance?)?,
                rpc::quantity(&tip?)?,
            ))
        };
        let needed = self.needed();
        let near = |answers: &[(rpc::Head, u128, u128)]| {
            let now = now();
            let fresh = || {
                answers
                    .iter()
                    .filter(|a| a.0.time.saturating_add(HEAD_AGE) >= now)
            };
            fresh().find_map(|(low, ..)| {
                let near = || {
                    fresh().filter(|(head, ..)| {
                        (low.number..=low.number.saturating_add(HEAD_SPREAD)).contains(&head.number)
                    })
                };
                if near().count() < needed {
                    return None;
                }
                Some(View {
                    head: low.number,
                    balance: near().map(|a| a.1).min()?,
                    base_fee: near().map(|a| a.0.base_fee).max()?,
                    tip: near().map(|a| a.2).max()?,
                })
            })
        };
        self.ask(call, near)
            .await
            .map_err(|answers| self.failed(&answers))
    }

    /// Whether the call would succeed. `false` is a revert, and nothing else.
    pub async fn simulate(
        &self,
        from: Address,
        to: Address,
        data: &[u8],
        gas: u64,
    ) -> Result<bool, ChainError> {
        let call = json!([
            {"from": from.to_string(), "to": to.to_string(), "data": hex(data),
             "gas": format!("{gas:#x}")},
            "latest",
        ]);
        self.same(|provider| {
            let call = call.clone();
            async move {
                match provider.call("eth_call", call).await {
                    Answer::Result(value) => rpc::is_data(&value).then_some(true),
                    Answer::Reverted => Some(false),
                    _ => None,
                }
            }
        })
        .await
    }

    /// Whether `account` has code, a delegation by EIP-7702 too: then the token asks that
    /// code whether a signature is good, and it may answer a simulation as it pleases.
    pub async fn has_code(&self, account: Address) -> Result<bool, ChainError> {
        self.same(|provider| async move {
            let params = json!([account.to_string(), "latest"]);
            let code = provider.result("eth_getCode", params).await?;
            rpc::is_data(&code).then(|| code != "0x")
        })
        .await
    }

    /// The lowest of the balances.
    pub async fn token_balance(&self, token: Address, owner: Address) -> Result<u128, ChainError> {
        let call = |provider: Provider| async move {
            rpc::uint(&returned(&provider, token, &BALANCE_OF, &[padded(owner)]).await?)
        };
        self.safer(call, u128::min).await
    }

    /// Whether the token has this authorization as used or cancelled.
    pub async fn used(
        &self,
        token: Address,
        payer: Address,
        nonce: &Hash,
    ) -> Result<bool, ChainError> {
        let words = [padded(payer), *nonce];
        self.same(|provider| async move {
            let value = returned(&provider, token, &AUTHORIZATION_STATE, &words).await?;
            match rpc::uint(&value)? {
                0 => Some(false),
                1 => Some(true),
                _ => None,
            }
        })
        .await
    }

    /// What a transaction of `bytes` and `gas` may cost beyond its gas: twice the L1 fee's
    /// upper bound and the operator fee, the higher of the providers'.
    pub async fn extra_fees(&self, bytes: usize, gas: u64) -> Result<u128, ChainError> {
        let (size, gas) = (number_word(bytes as u64), number_word(gas));
        let call = |provider: Provider| async move {
            let oracle = Address::parse(ORACLE)?;
            let (size, gas) = ([size], [gas]);
            let (l1, operator) = tokio::join!(
                returned(&provider, oracle, &L1_FEE_UPPER_BOUND, &size),
                returned(&provider, oracle, &OPERATOR_FEE, &gas),
            );
            rpc::uint(&l1?)?
                .checked_add(rpc::uint(&operator?)?)?
                .checked_mul(2)
        };
        self.safer(call, u128::max).await
    }

    /// The number the wallet's next transaction takes, those not yet mined counted.
    pub async fn number(&self, wallet: Address) -> Result<u64, ChainError> {
        // Each provider is asked again and again on its own, so that a slow one is heard
        // however often the others have answered by then.
        let (sender, mut heard) = mpsc::channel(self.providers.len());
        let mut calls = JoinSet::new();
        for (i, provider) in self.providers.iter().enumerate() {
            let (provider, sender) = (provider.clone(), sender.clone());
            calls.spawn(async move {
                let count = |at| json!([wallet.to_string(), at]);
                loop {
                    let (latest, pending) = tokio::join!(
                        provider.result("eth_getTransactionCount", count("latest")),
                        provider.result("eth_getTransactionCount", count("pending")),
                    );
                    let number = || {
                        let number = rpc::quantity(&latest?)?.max(rpc::quantity(&pending?)?);
                        u64::try_from(number).ok()
                    };
                    if sender.send((i, number())).await.is_err() {
                        return;
                    }
                    sleep(ASK_AGAIN).await;
                }
            });
        }
        let needed = self.needed();
        // What each said last, and whether it was heard from and ever answered.
        let mut last = vec![None; self.providers.len()];
        let mut heard_from = vec![false; self.providers.len()];
        let mut answered = heard_from.clone();
        let until = deadline();
        while let Ok(Some((i, number))) = timeout_at(until, heard.recv()).await {
            last[i] = number;
            heard_from[i] = true;
            answered[i] |= number.is_some();
            let numbers: Vec<u64> = last.iter().flatten().copied().collect();
            if let Some(number) = twice(&numbers, needed) {
                return Ok(number);
            }
            let can_answer = answered.iter().filter(|&&a| a).count();
            if can_answer < needed && heard_from.iter().all(|&h| h) {
                break;
            }
        }
        let answered: Vec<_> = answered.into_iter().filter(|&a| a).collect();
        Err(self.failed(&answered))
    }

    /// How far the wallet's mined transactions go.
    pub async fn mined(&self, wallet: Address) -> Result<u64, ChainError> {
        self.reached(wallet, "latest").await
    }

    /// The same in the blocks that can no longer change.
    pub async fn mined_finally(&self, wallet: Address) -> Result<u64, ChainError> {
        self.reached(wallet, "finalized").await
    }

    /// Every provider's count of the wallet's transactions, by its host, from all that answer
    /// in time and no fewer than enough.
    async fn heard(
        &self,
        wallet: Address,
        at: &'static str,
    ) -> Result<Vec<(String, u64)>, ChainError> {
        let call = |provider: Provider| async move {
            let params = json!([wallet.to_string(), at]);
            let count = provider.result("eth_getTransactionCount", params).await?;
            let host = provider.url.host().unwrap_or_default().to_owned();
            Some((host, u64::try_from(rpc::quantity(&count)?).ok()?))
        };
        let all = self.providers.len();
        let every = |answers: &[(String, u64)]| (answers.len() == all).then(|| answers.to_vec());
        let mut answers = self.ask(call, every).await.unwrap_or_else(|some| some);
        if answers.len() < self.needed() {
            return Err(ChainError::NoAnswer);
        }
        answers.sort();
        Ok(answers)
    }

    /// What each provider has the wallet at, what waits to be mined counted: for a decision
    /// that one provider behind must not make.
    pub async fn counts(&self, wallet: Address) -> Result<Vec<(String, u64)>, ChainError> {
        self.heard(wallet, "pending").await
    }

    /// The highest count that enough providers have reached, so that neither one behind nor
    /// one ahead decides.
    async fn reached(&self, wallet: Address, at: &'static str) -> Result<u64, ChainError> {
        let heard = self.heard(wallet, at).await?;
        let mut counts: Vec<u64> = heard.into_iter().map(|(_, count)| count).collect();
        counts.sort_unstable_by(|a, b| b.cmp(a));
        Ok(counts[self.needed() - 1])
    }

    /// When the block was made, as enough providers have it.
    pub async fn block_time(&self, number: u64) -> Result<u64, ChainError> {
        self.same(|provider| async move {
            let params = json!([format!("{number:#x}"), false]);
            let block = provider.result("eth_getBlockByNumber", params).await?;
            let asked = rpc::block_number(&block)? == number;
            asked
                .then(|| rpc::quantity(&block["timestamp"]))??
                .try_into()
                .ok()
        })
        .await
    }

    /// Hands a signed transaction to every provider and says how many had taken it by the
    /// time it returns. The count is no proof of anything: only a receipt is.
    pub async fn send(&self, raw: &[u8]) -> usize {
        let params = json!([hex(raw)]);
        let (sender, mut taken) = mpsc::channel(self.providers.len());
        for provider in &self.providers {
            let (provider, params, sender) = (provider.clone(), params.clone(), sender.clone());
            // A task of its own: nothing stops it before the provider has the transaction.
            tokio::spawn(async move {
                let took = match provider.call("eth_sendRawTransaction", params).await {
                    Answer::Result(hash) => rpc::word(&hash).is_some(),
                    Answer::Known => true,
                    _ => false,
                };
                let _ = sender.send(took).await;
            });
        }
        drop(sender);
        let (mut count, mut until) = (0, deadline());
        while let Ok(Some(took)) = timeout_at(until, taken.recv()).await {
            if took {
                if count == 0 {
                    until = until.min(Instant::now() + SEND_GRACE);
                }
                count += 1;
            }
        }
        count
    }

    /// The receipt that enough providers give. Their costs may differ; the higher is taken.
    pub async fn receipt(&self, tx: &Hash) -> Result<Receipt, ChainError> {
        let tx = *tx;
        let call = |provider: Provider| async move {
            let value = provider
                .result("eth_getTransactionReceipt", json!([hex(&tx)]))
                .await?;
            rpc::receipt(&value, &tx)
        };
        let needed = self.needed();
        let matching = |answers: &[Receipt]| {
            answers.iter().find_map(|one| {
                let mut alike = answers.iter().filter(|other| same_receipt(one, other));
                let first = alike.next()?.clone();
                let mut count = 1;
                let receipt = alike.fold(first, |a, b| {
                    count += 1;
                    dearer(a, b)
                });
                (count >= needed).then_some(receipt)
            })
        };
        self.ask(call, matching)
            .await
            .map_err(|answers| self.failed(&answers))
    }

    /// The number and time of the last block that can no longer change; the lower of the
    /// providers'.
    pub async fn finalized(&self) -> Result<(u64, u64), ChainError> {
        let call = |provider: Provider| async move {
            let block = provider
                .result("eth_getBlockByNumber", json!(["finalized", false]))
                .await?;
            let time = rpc::quantity(&block["timestamp"])?.try_into().ok()?;
            Some((rpc::block_number(&block)?, time))
        };
        self.safer(call, std::cmp::min::<(u64, u64)>).await
    }
}

fn deadline() -> Instant {
    Instant::now() + PROVIDER_TIMEOUT
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(u64::MAX, |d| d.as_secs())
}

/// The first answer that `needed` providers gave.
fn twice<T: Clone + PartialEq>(answers: &[T], needed: usize) -> Option<T> {
    answers
        .iter()
        .find(|one| answers.iter().filter(|other| other == one).count() >= needed)
        .cloned()
}

/// Equal in all but the cost.
fn same_receipt(a: &Receipt, b: &Receipt) -> bool {
    match (a, b) {
        (
            Receipt::Mined {
                ok,
                block,
                transfers,
                ..
            },
            Receipt::Mined {
                ok: other_ok,
                block: other_block,
                transfers: other_transfers,
                ..
            },
        ) => (ok, block, transfers) == (other_ok, other_block, other_transfers),
        _ => a == b,
    }
}

fn dearer(mut a: Receipt, b: &Receipt) -> Receipt {
    if let (Receipt::Mined { cost, .. }, Receipt::Mined { cost: other, .. }) = (&mut a, b) {
        *cost = (*cost).max(*other);
    }
    a
}

fn hex(bytes: &[u8]) -> String {
    let digits: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("0x{digits}")
}

fn padded(address: Address) -> Hash {
    let mut word = [0; 32];
    word[12..].copy_from_slice(&address.0);
    word
}

fn number_word(number: u64) -> Hash {
    let mut word = [0; 32];
    word[24..].copy_from_slice(&number.to_be_bytes());
    word
}

async fn eth_call(provider: &Provider, to: Address, selector: &[u8], words: &[Hash]) -> Answer {
    let data = [selector, words.as_flattened()].concat();
    let params = json!([{"to": to.to_string(), "data": hex(&data)}, "latest"]);
    provider.call("eth_call", params).await
}

/// What the call returned, or nothing.
async fn returned(
    provider: &Provider,
    to: Address,
    selector: &[u8],
    words: &[Hash],
) -> Option<Value> {
    match eth_call(provider, to, selector, words).await {
        Answer::Result(value) => Some(value),
        _ => None,
    }
}
