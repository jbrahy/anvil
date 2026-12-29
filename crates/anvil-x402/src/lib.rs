//! x402 v2 protocol types, header encoding, and cheap local payment checks, and the IETF
//! `Payment` scheme carrying the same payment (`auth_scheme`).

pub mod auth_scheme;
mod cdp;
mod facilitator;
mod local;
mod replay;
mod types;

pub use cdp::Jwt;
pub use facilitator::{
    CONNECT_TIMEOUT, FacError, Facilitator, FacilitatorAuth, FacilitatorConfig, HttpError,
    HttpsClient, InstanceId, MAX_FIELD_BYTES, MAX_IN_FLIGHT, MAX_RESPONSE_BYTES, SETTLE_RESERVE,
    SETTLE_TIMEOUT, VERIFY_TIMEOUT, system_roots,
};
pub use local::{
    CLOCK_SKEW_SECONDS, LocalReject, MAX_SIGNATURE_HEADER_BYTES, MIN_REMAINING_SECONDS,
    decode_signature, encode_header, local_check, take_ticket,
};
pub use replay::{
    Begin, Claim, End, Kept, MAX_IN_FLIGHT_CLAIMS, MAX_UNRESOLVED, MAX_UNRESOLVED_PER_PAYER,
    Purchase, REASK_SECONDS, REPEAT_SECONDS, Reask, ReplayKey, ReplayRefusal, ReplaySet, Secret,
    Settling, Standing, replay_key,
};
pub use types::{
    OfferSettings, PaymentPayload, PaymentRequired, PaymentRequirements, ResourceInfo,
    SettleResponse, TICKET_EXTENSION, VerifyResponse, offer, ticket, ticket_extension,
};
