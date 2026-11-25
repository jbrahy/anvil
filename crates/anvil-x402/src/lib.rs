//! x402 v2 protocol types, header encoding, and cheap local payment checks.

mod cdp;
mod facilitator;
mod local;
mod types;

pub use cdp::Jwt;
pub use facilitator::{
    CONNECT_TIMEOUT, FacError, Facilitator, FacilitatorAuth, FacilitatorConfig, MAX_FIELD_BYTES,
    MAX_IN_FLIGHT, MAX_RESPONSE_BYTES, SETTLE_RESERVE, SETTLE_TIMEOUT, VERIFY_TIMEOUT,
    system_roots,
};
pub use local::{
    LocalReject, MAX_SIGNATURE_HEADER_BYTES, decode_signature, encode_header, local_check,
};
pub use types::{
    OfferSettings, PaymentPayload, PaymentRequired, PaymentRequirements, ResourceInfo,
    SettleResponse, VerifyResponse, offer,
};
