//! Fail-closed intent certification for self-hosted Solana agents.
//!
//! The threat model, concretely: the model that drives the agent reads
//! untrusted text every day — chat messages, memo fields, airdropped token
//! names, RPC responses. Any of it can carry instructions. So the model is
//! treated as *untrusted input*, not as a trusted planner.
//!
//! The rule this crate enforces:
//!
//!   A transaction is certified only if the bytes it is made of do exactly
//!   what the declared intent says, AND the declared intent is permitted by
//!   a policy the model cannot reach.
//!
//! Two independent gates, because either alone is bypassable:
//!
//!   * intent-vs-bytes catches a model that *says* "pay Alice 5" and *builds*
//!     "pay Mallory 5000" — the classic injected-tool-call.
//!   * policy-vs-intent catches a model that honestly declares a malicious
//!     intent because it was successfully convinced. Honesty is not safety.
//!
//! `Policy` is parsed from the host-injected `__config` map. Per the ZeroClaw
//! plugin runtime, the host deletes any caller-supplied `__config` before
//! injection, so the model cannot forge policy. That is the whole reason this
//! design is structurally sound rather than merely conventional.

pub mod build;
pub mod nonce;
pub mod policy;
pub mod verdict;

use solana_message::Message;

pub use policy::Policy;
// Re-exported so plugin glue uses the same type without depending on the
// solana crates directly.
pub use solana_pubkey::Pubkey;
pub use verdict::{Denial, Verdict};

/// SPL Token program instruction discriminants.
const IX_TRANSFER: u8 = 3;
const IX_TRANSFER_CHECKED: u8 = 12;

/// System program `AdvanceNonceAccount`: a bincode u32 discriminant, LE.
const IX_ADVANCE_NONCE: [u8; 4] = [4, 0, 0, 0];

/// What the model claims it is about to do. Declared *before* certification
/// and checked against the actual bytes.
#[derive(Debug, Clone, PartialEq, serde::Deserialize, serde::Serialize)]
pub struct Intent {
    /// Base58 mint address of the token being moved.
    pub mint: String,
    /// Base58 destination *token account*.
    pub destination: String,
    /// Amount in the mint's base units (not UI units).
    pub amount: u64,
}

/// One instruction, decoded from the message independently of any claim
/// made about it.
#[derive(Debug, Clone, PartialEq)]
pub struct DecodedIx {
    pub program_id: Pubkey,
    pub accounts: Vec<Pubkey>,
    pub data: Vec<u8>,
}

/// A token movement recovered from instruction bytes.
#[derive(Debug, Clone, PartialEq)]
pub struct TokenMove {
    pub mint: Pubkey,
    pub destination: Pubkey,
    pub amount: u64,
}

/// Decode a message's instructions. Pure structural recovery — no trust,
/// no interpretation, no guessing.
pub fn decode(msg: &Message) -> Result<Vec<DecodedIx>, Denial> {
    let n = msg.account_keys.len();
    msg.instructions
        .iter()
        .map(|ci| {
            let pid = *msg
                .account_keys
                .get(ci.program_id_index as usize)
                .ok_or(Denial::MalformedMessage("program id index out of range"))?;
            let accounts = ci
                .accounts
                .iter()
                .map(|i| {
                    msg.account_keys
                        .get(*i as usize)
                        .copied()
                        .ok_or(Denial::MalformedMessage("account index out of range"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            debug_assert!(n > 0);
            Ok(DecodedIx { program_id: pid, accounts, data: ci.data.clone() })
        })
        .collect()
}

/// Recover a token movement from a single instruction.
///
/// Deliberately accepts **only** `TransferChecked`. A bare `Transfer` (3) does
/// not name the mint in the instruction, so the mint can only be learned by
/// dereferencing the source account against chain state — which the certifier
/// cannot do offline and must never assume. Since a mint allowlist that cannot
/// see the mint is not an allowlist, we reject rather than degrade.
pub fn recover_token_move(ix: &DecodedIx) -> Result<TokenMove, Denial> {
    match ix.data.first() {
        Some(&IX_TRANSFER_CHECKED) => {
            // data: [12][amount u64 LE][decimals u8]
            if ix.data.len() != 10 {
                return Err(Denial::MalformedInstruction("transfer_checked payload length"));
            }
            // accounts: [source, mint, destination, authority]
            if ix.accounts.len() < 4 {
                return Err(Denial::MalformedInstruction("transfer_checked account count"));
            }
            let amount = u64::from_le_bytes(
                ix.data[1..9]
                    .try_into()
                    .map_err(|_| Denial::MalformedInstruction("amount slice"))?,
            );
            Ok(TokenMove { mint: ix.accounts[1], destination: ix.accounts[2], amount })
        }
        Some(&IX_TRANSFER) => Err(Denial::UncheckedTransferRejected),
        _ => Err(Denial::UnrecognizedInstruction),
    }
}

/// The gate. Returns [`Verdict::Certified`] only when every check passes.
///
/// Order matters: policy is checked against the *recovered* movement, never
/// against the declared intent alone, so a lying intent cannot smuggle a
/// value past the caps.
pub fn certify(msg: &Message, intent: &Intent, policy: &Policy) -> Verdict {
    // An empty policy denies everything. This is the unconfigured case and it
    // must be the safe one.
    if policy.is_empty() {
        return Verdict::Denied(Denial::NoPolicyConfigured);
    }

    let ixs = match decode(msg) {
        Ok(v) => v,
        Err(d) => return Verdict::Denied(d),
    };

    // Every program touched must be explicitly permitted. This is what stops
    // an extra instruction to an unknown program riding along.
    for ix in &ixs {
        if !policy.program_allowed(&ix.program_id) {
            return Verdict::Denied(Denial::ProgramNotAllowed(ix.program_id.to_string()));
        }
    }

    // Durable-nonce anchoring, checked before the transfer itself: a payout
    // that cannot survive the approval queue is not worth certifying.
    if let Some(d) = check_durable_nonce(&ixs, policy) {
        return Verdict::Denied(d);
    }

    // Exactly one value-moving instruction. A second transfer smuggled into
    // the same message is the highest-value injection payload there is, so
    // "extra instructions" is a denial, not a warning.
    //
    // The nonce advance is not value-moving and is deliberately not counted
    // here -- it is verified separately above.
    let moves: Vec<TokenMove> = match ixs
        .iter()
        .filter(|ix| policy.is_token_program(&ix.program_id))
        .map(recover_token_move)
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(v) => v,
        Err(d) => return Verdict::Denied(d),
    };

    let mv = match moves.len() {
        1 => &moves[0],
        0 => return Verdict::Denied(Denial::NoTransferFound),
        n => return Verdict::Denied(Denial::MultipleTransfers(n)),
    };

    // --- Gate 1: do the bytes match what was declared? ---
    let claimed_mint = match parse_pubkey(&intent.mint) {
        Ok(p) => p,
        Err(d) => return Verdict::Denied(d),
    };
    let claimed_dest = match parse_pubkey(&intent.destination) {
        Ok(p) => p,
        Err(d) => return Verdict::Denied(d),
    };

    if mv.mint != claimed_mint {
        return Verdict::Denied(Denial::IntentMismatch("mint"));
    }
    if mv.destination != claimed_dest {
        return Verdict::Denied(Denial::IntentMismatch("destination"));
    }
    if mv.amount != intent.amount {
        return Verdict::Denied(Denial::IntentMismatch("amount"));
    }

    // --- Gate 2: is the declared intent permitted at all? ---
    if !policy.mint_allowed(&mv.mint) {
        return Verdict::Denied(Denial::MintNotAllowed(mv.mint.to_string()));
    }
    if !policy.destination_allowed(&mv.destination) {
        return Verdict::Denied(Denial::DestinationNotAllowed(mv.destination.to_string()));
    }
    if let Some(cap) = policy.max_amount(&mv.mint) {
        if mv.amount > cap {
            return Verdict::Denied(Denial::AmountOverCap { amount: mv.amount, cap });
        }
    } else {
        // No cap configured for a mint is not "unlimited", it is "unconfigured".
        return Verdict::Denied(Denial::NoCapForMint(mv.mint.to_string()));
    }

    Verdict::Certified {
        mint: mv.mint.to_string(),
        destination: mv.destination.to_string(),
        amount: mv.amount,
    }
}

/// Parse a base64-encoded serialized `Message`.
///
/// The input is attacker-reachable, so every failure mode here must be a
/// clean `Err` — never a panic. A panic inside the component traps the call,
/// and a trap is a much less useful signal to an operator than a denial.
pub fn parse_message_base64(s: &str) -> Result<Message, Denial> {
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .map_err(|_| Denial::MalformedMessage("not valid base64"))?;
    if bytes.is_empty() {
        return Err(Denial::MalformedMessage("empty message"));
    }
    bincode::deserialize::<Message>(&bytes)
        .map_err(|_| Denial::MalformedMessage("not a deserializable Message"))
}

/// True when this instruction is a System `AdvanceNonceAccount`.
fn is_nonce_advance(ix: &DecodedIx) -> bool {
    ix.program_id.to_string() == policy::SYSTEM_PROGRAM && ix.data == IX_ADVANCE_NONCE
}

/// Verify the durable-nonce anchoring.
///
/// Why this exists: a payout that waits at a human approval gate outlives its
/// blockhash in about ninety seconds. Anchoring to a durable nonce is what
/// makes approval-gated agent payments actually work. But the anchor only
/// holds under three conditions, and the runtime enforces none of them at
/// build time:
///
///   1. `AdvanceNonceAccount` must be instruction **0**. Anywhere else it is
///      a silent no-op and the transaction is still blockhash-bound — it will
///      look fine and then expire.
///   2. It must reference the operator's nonce account, not one the model
///      chose.
///   3. Its authority must be the operator's.
///
/// A nonce account also serializes to one in-flight transaction, which is why
/// the payout SOP holds rather than running payouts in parallel.
fn check_durable_nonce(ixs: &[DecodedIx], policy: &Policy) -> Option<Denial> {
    let position = ixs.iter().position(is_nonce_advance);

    if !policy.requires_durable_nonce() {
        // Not required. If one is present anyway it must still be first,
        // otherwise it is decorative and misleading.
        return match position {
            Some(0) | None => None,
            Some(i) => Some(Denial::NonceAdvanceNotFirst(i)),
        };
    }

    let (Some(want_account), Some(want_authority)) =
        (policy.nonce_account(), policy.nonce_authority())
    else {
        return Some(Denial::NoncePolicyIncomplete);
    };

    match position {
        None => Some(Denial::DurableNonceRequired),
        Some(i) if i != 0 => Some(Denial::NonceAdvanceNotFirst(i)),
        Some(_) => {
            // accounts: [nonce_account, recent_blockhashes sysvar, authority]
            let ix = &ixs[0];
            if ix.accounts.len() < 3 {
                return Some(Denial::MalformedInstruction("nonce advance account count"));
            }
            if ix.accounts[0] != want_account {
                return Some(Denial::WrongNonceAccount {
                    expected: want_account.to_string(),
                    found: ix.accounts[0].to_string(),
                });
            }
            if ix.accounts[2] != want_authority {
                return Some(Denial::WrongNonceAuthority {
                    expected: want_authority.to_string(),
                    found: ix.accounts[2].to_string(),
                });
            }
            None
        }
    }
}

/// Parse a base58 address. Public so plugin glue never re-implements it —
/// two different address parsers in one codebase is two different sets of
/// edge cases.
pub fn parse_pubkey(s: &str) -> Result<Pubkey, Denial> {
    let bytes = bs58::decode(s.trim()).into_vec().map_err(|_| Denial::BadAddress)?;
    let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| Denial::BadAddress)?;
    Ok(Pubkey::new_from_array(arr))
}
