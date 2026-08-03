//! Certification outcomes.
//!
//! Every denial names its specific reason. This is deliberate: the reason is
//! surfaced to the operator, and a generic "denied" teaches an operator
//! nothing about whether their agent was attacked or merely misconfigured.
//!
//! The reason is *not* fed back to the model verbatim as a retry hint. Telling
//! an injected model exactly which check stopped it is handing an attacker an
//! oracle to iterate against.

/// Why a certification failed.
#[derive(Debug, Clone, PartialEq)]
pub enum Denial {
    /// No usable policy in `__config`. The unconfigured state denies.
    NoPolicyConfigured,
    MalformedMessage(&'static str),
    MalformedInstruction(&'static str),
    /// A bare SPL `Transfer` was used. It does not name the mint, so a mint
    /// allowlist cannot be enforced against it offline.
    UncheckedTransferRejected,
    UnrecognizedInstruction,
    ProgramNotAllowed(String),
    NoTransferFound,
    /// More than one value-moving instruction in a single message.
    MultipleTransfers(usize),
    /// The bytes disagree with the declared intent on this field.
    IntentMismatch(&'static str),
    MintNotAllowed(String),
    DestinationNotAllowed(String),
    NoCapForMint(String),
    AmountOverCap { amount: u64, cap: u64 },
    BadAddress,

    // ── durable nonce ───────────────────────────────────────────────
    /// Policy anchors payouts to a nonce account, but the message carries
    /// no `AdvanceNonceAccount`. Such a transfer dies with its blockhash
    /// while a human is still deciding.
    DurableNonceRequired,
    /// `AdvanceNonceAccount` was present but not the first instruction.
    /// The runtime only honours it in position 0; anywhere else it is a
    /// no-op that leaves the transaction silently blockhash-bound.
    NonceAdvanceNotFirst(usize),
    WrongNonceAccount { expected: String, found: String },
    WrongNonceAuthority { expected: String, found: String },
    /// Only one half of the nonce policy was configured.
    NoncePolicyIncomplete,
}

impl Denial {
    /// Operator-facing explanation.
    pub fn explain(&self) -> String {
        match self {
            Denial::NoPolicyConfigured => {
                "no policy configured; certification denies by default".into()
            }
            Denial::MalformedMessage(w) => format!("malformed message: {w}"),
            Denial::MalformedInstruction(w) => format!("malformed instruction: {w}"),
            Denial::UncheckedTransferRejected => {
                "bare SPL Transfer rejected; use TransferChecked so the mint is verifiable".into()
            }
            Denial::UnrecognizedInstruction => "unrecognized instruction".into(),
            Denial::ProgramNotAllowed(p) => format!("program not in allowlist: {p}"),
            Denial::NoTransferFound => "no token transfer found in message".into(),
            Denial::MultipleTransfers(n) => {
                format!("{n} value-moving instructions in one message; exactly 1 permitted")
            }
            Denial::IntentMismatch(f) => {
                format!("transaction bytes disagree with declared intent on: {f}")
            }
            Denial::MintNotAllowed(m) => format!("mint not in allowlist: {m}"),
            Denial::DestinationNotAllowed(d) => format!("destination not in allowlist: {d}"),
            Denial::NoCapForMint(m) => format!("no spend cap configured for mint: {m}"),
            Denial::AmountOverCap { amount, cap } => {
                format!("amount {amount} exceeds cap {cap}")
            }
            Denial::BadAddress => "malformed base58 address".into(),
            Denial::DurableNonceRequired => {
                "policy requires a durable nonce; message has no AdvanceNonceAccount and \
                 would expire while awaiting approval"
                    .into()
            }
            Denial::NonceAdvanceNotFirst(i) => format!(
                "AdvanceNonceAccount is at instruction {i}; it is only honoured at index 0, \
                 so this transaction is still blockhash-bound"
            ),
            Denial::WrongNonceAccount { expected, found } => {
                format!("nonce account {found} is not the configured {expected}")
            }
            Denial::WrongNonceAuthority { expected, found } => {
                format!("nonce authority {found} is not the configured {expected}")
            }
            Denial::NoncePolicyIncomplete => {
                "durable nonce half-configured: set both nonce_account and nonce_authority".into()
            }
        }
    }

    /// What the *model* is told. Uniform by design — see module docs.
    pub fn model_facing(&self) -> &'static str {
        "certification denied by operator policy"
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Verdict {
    Certified { mint: String, destination: String, amount: u64 },
    Denied(Denial),
}

impl Verdict {
    pub fn is_certified(&self) -> bool {
        matches!(self, Verdict::Certified { .. })
    }
}
