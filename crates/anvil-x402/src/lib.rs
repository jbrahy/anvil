//! x402 v2 protocol types, header encoding, and cheap local payment checks.

mod local;
mod types;

pub use local::{
    LocalReject, MAX_SIGNATURE_HEADER_BYTES, decode_signature, encode_header, local_check,
};
pub use types::{
    OfferSettings, PaymentPayload, PaymentRequired, PaymentRequirements, ResourceInfo,
    SettleResponse, VerifyResponse, offer,
};
