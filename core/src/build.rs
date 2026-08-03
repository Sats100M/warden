//! Building the unsigned transfer.
//!
//! The model never assembles transaction bytes. It names a payee and an
//! amount; this code produces the message. That closes the gap where a model
//! could hand-craft a plausible-looking serialization, and it means the
//! declared intent and the built bytes come from the same place by
//! construction.
//!
//! Policy is enforced here *as well as* in the certifier. That looks
//! redundant and is deliberate: the builder refusing to build an out-of-policy
//! transfer and the certifier refusing to certify one are independent
//! failures. A bug in either still leaves the other standing.

use solana_hash::Hash;
use solana_instruction::{AccountMeta, Instruction};
use solana_message::Message;
use solana_pubkey::Pubkey;

use crate::{policy, Denial, Intent, Policy};

/// SPL `TransferChecked`.
const IX_TRANSFER_CHECKED: u8 = 12;
/// System `AdvanceNonceAccount`, bincode u32 LE.
const IX_ADVANCE_NONCE: [u8; 4] = [4, 0, 0, 0];
/// `SysvarRecentB1ockHashes11111111111111111111`, required by the nonce advance.
pub const RECENT_BLOCKHASHES_SYSVAR: &str = "SysvarRecentB1ockHashes11111111111111111111";

pub struct BuildInputs<'a> {
    pub intent: &'a Intent,
    /// Token account funds leave from. Configured by the operator, never
    /// supplied by the model.
    pub source: Pubkey,
    /// Signer of the transfer, and fee payer.
    pub authority: Pubkey,
    pub decimals: u8,
    /// Nonce value read from the operator's nonce account, when anchoring.
    pub nonce: Option<Hash>,
}

/// Build the unsigned message, refusing anything policy would not permit.
pub fn build_transfer(inputs: &BuildInputs, policy: &Policy) -> Result<Message, Denial> {
    if policy.is_empty() {
        return Err(Denial::NoPolicyConfigured);
    }

    let mint = parse_pk(&inputs.intent.mint)?;
    let destination = parse_pk(&inputs.intent.destination)?;
    let amount = inputs.intent.amount;

    // Refuse before building, not after. A tool that constructs a transfer it
    // knows is disallowed and leaves the rejection to a later stage is one
    // missed call away from being the vulnerability.
    if !policy.mint_allowed(&mint) {
        return Err(Denial::MintNotAllowed(mint.to_string()));
    }
    if !policy.destination_allowed(&destination) {
        return Err(Denial::DestinationNotAllowed(destination.to_string()));
    }
    match policy.max_amount(&mint) {
        None => return Err(Denial::NoCapForMint(mint.to_string())),
        Some(cap) if amount > cap => return Err(Denial::AmountOverCap { amount, cap }),
        Some(_) => {}
    }

    let token_program = parse_pk(policy::SPL_TOKEN)?;
    if !policy.program_allowed(&token_program) {
        return Err(Denial::ProgramNotAllowed(token_program.to_string()));
    }

    let mut ixs = Vec::with_capacity(2);

    // The nonce advance must be first. Building it into position 0 here is
    // the counterpart to the certifier rejecting it anywhere else.
    if policy.requires_durable_nonce() {
        let (Some(account), Some(nonce_authority)) =
            (policy.nonce_account(), policy.nonce_authority())
        else {
            return Err(Denial::NoncePolicyIncomplete);
        };
        if inputs.nonce.is_none() {
            return Err(Denial::DurableNonceRequired);
        }
        let system = parse_pk(policy::SYSTEM_PROGRAM)?;
        if !policy.program_allowed(&system) {
            return Err(Denial::ProgramNotAllowed(system.to_string()));
        }
        ixs.push(Instruction {
            program_id: system,
            accounts: vec![
                AccountMeta::new(account, false),
                AccountMeta::new_readonly(parse_pk(RECENT_BLOCKHASHES_SYSVAR)?, false),
                AccountMeta::new_readonly(nonce_authority, true),
            ],
            data: IX_ADVANCE_NONCE.to_vec(),
        });
    }

    let mut data = Vec::with_capacity(10);
    data.push(IX_TRANSFER_CHECKED);
    data.extend_from_slice(&amount.to_le_bytes());
    data.push(inputs.decimals);

    ixs.push(Instruction {
        program_id: token_program,
        accounts: vec![
            AccountMeta::new(inputs.source, false),
            AccountMeta::new_readonly(mint, false),
            AccountMeta::new(destination, false),
            AccountMeta::new_readonly(inputs.authority, true),
        ],
        data,
    });

    // When anchoring, the message's blockhash slot carries the nonce value —
    // that is what makes it durable rather than time-bound.
    let anchor = inputs.nonce.unwrap_or_default();
    Ok(Message::new_with_blockhash(&ixs, Some(&inputs.authority), &anchor))
}

/// Serialize to the base64 the certifier consumes.
pub fn to_base64(msg: &Message) -> Result<String, Denial> {
    use base64::Engine as _;
    let bytes =
        bincode::serialize(msg).map_err(|_| Denial::MalformedMessage("could not serialize"))?;
    Ok(base64::engine::general_purpose::STANDARD.encode(bytes))
}

fn parse_pk(s: &str) -> Result<Pubkey, Denial> {
    let bytes = bs58::decode(s).into_vec().map_err(|_| Denial::BadAddress)?;
    let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| Denial::BadAddress)?;
    Ok(Pubkey::new_from_array(arr))
}
