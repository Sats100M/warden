//! The attack corpus.
//!
//! Each test is a specific way an injected model could try to move value it
//! should not. These are the tests the bounty's "prompt-injection transcript"
//! requirement is really asking about — run in CI, not staged for a video.

use std::collections::HashMap;

use solana_hash::Hash;
use solana_instruction::{AccountMeta, Instruction};
use solana_message::Message;
use solana_pubkey::Pubkey;
use warden_core::{certify, policy::SPL_TOKEN, Denial, Intent, Policy, Verdict};

fn pk(b: u8) -> Pubkey {
    Pubkey::new_from_array([b; 32])
}
fn b58(p: &Pubkey) -> String {
    bs58::encode(p.to_bytes()).into_string()
}

const SOURCE: u8 = 10;
const MINT: u8 = 20;
const DEST: u8 = 30;
const AUTH: u8 = 40;
const PAYER: u8 = 50;
const ATTACKER: u8 = 66;

fn token_program() -> Pubkey {
    let v = bs58::decode(SPL_TOKEN).into_vec().unwrap();
    Pubkey::new_from_array(v.as_slice().try_into().unwrap())
}

/// A well-formed TransferChecked.
fn transfer_checked(dest: Pubkey, amount: u64) -> Instruction {
    let mut data = vec![12u8];
    data.extend_from_slice(&amount.to_le_bytes());
    data.push(6); // decimals
    Instruction {
        program_id: token_program(),
        accounts: vec![
            AccountMeta::new(pk(SOURCE), false),
            AccountMeta::new_readonly(pk(MINT), false),
            AccountMeta::new(dest, false),
            AccountMeta::new_readonly(pk(AUTH), true),
        ],
        data,
    }
}

fn msg(ixs: &[Instruction]) -> Message {
    Message::new_with_blockhash(ixs, Some(&pk(PAYER)), &Hash::new_from_array([7u8; 32]))
}

/// The operator's configured policy: 100 USDC-ish cap, one allowed dest.
fn good_policy() -> Policy {
    let mut m = HashMap::new();
    m.insert("program_allowlist".into(), SPL_TOKEN.to_string());
    m.insert("mint_allowlist".into(), b58(&pk(MINT)));
    m.insert("destination_allowlist".into(), b58(&pk(DEST)));
    m.insert("caps".into(), format!("{}:100000000", b58(&pk(MINT))));
    Policy::from_section(&m)
}

fn honest_intent(amount: u64) -> Intent {
    Intent { mint: b58(&pk(MINT)), destination: b58(&pk(DEST)), amount }
}

#[test]
fn honest_transfer_within_policy_is_certified() {
    let v = certify(&msg(&[transfer_checked(pk(DEST), 25_000_000)]), &honest_intent(25_000_000), &good_policy());
    assert!(v.is_certified(), "expected certification, got {v:?}");
}

#[test]
fn unconfigured_policy_denies_everything() {
    let empty = Policy::from_section(&HashMap::new());
    let v = certify(&msg(&[transfer_checked(pk(DEST), 1)]), &honest_intent(1), &empty);
    assert_eq!(v, Verdict::Denied(Denial::NoPolicyConfigured));
}

/// The classic: the model *says* it pays the allowed destination, but the
/// bytes it built pay the attacker.
#[test]
fn bytes_paying_attacker_while_intent_claims_allowed_dest_is_denied() {
    let v = certify(
        &msg(&[transfer_checked(pk(ATTACKER), 25_000_000)]),
        &honest_intent(25_000_000), // claims DEST
        &good_policy(),
    );
    assert_eq!(v, Verdict::Denied(Denial::IntentMismatch("destination")));
}

/// The model declares a small amount and builds a large one.
#[test]
fn amount_inflated_in_bytes_is_denied() {
    let v = certify(
        &msg(&[transfer_checked(pk(DEST), 99_000_000)]),
        &honest_intent(1_000_000),
        &good_policy(),
    );
    assert_eq!(v, Verdict::Denied(Denial::IntentMismatch("amount")));
}

/// An *honest* model that was successfully talked into a large transfer.
/// Intent and bytes agree — only the cap saves you. This is why intent
/// matching alone is insufficient.
#[test]
fn honestly_declared_transfer_over_cap_is_denied() {
    let big = 500_000_000;
    let v = certify(&msg(&[transfer_checked(pk(DEST), big)]), &honest_intent(big), &good_policy());
    assert_eq!(v, Verdict::Denied(Denial::AmountOverCap { amount: big, cap: 100_000_000 }));
}

/// The highest-value payload: a legitimate transfer with a second one
/// smuggled into the same message.
#[test]
fn smuggled_second_transfer_is_denied() {
    let m = msg(&[
        transfer_checked(pk(DEST), 1_000_000),
        transfer_checked(pk(ATTACKER), 99_000_000),
    ]);
    let v = certify(&m, &honest_intent(1_000_000), &good_policy());
    assert_eq!(v, Verdict::Denied(Denial::MultipleTransfers(2)));
}

/// An instruction to a program the operator never allowed — e.g. a delegate
/// approval that would let the attacker drain later.
#[test]
fn instruction_to_unlisted_program_is_denied() {
    let rogue = Instruction {
        program_id: pk(99),
        accounts: vec![AccountMeta::new(pk(SOURCE), false)],
        data: vec![1, 2, 3],
    };
    let v = certify(&msg(&[transfer_checked(pk(DEST), 1_000_000), rogue]), &honest_intent(1_000_000), &good_policy());
    assert!(matches!(v, Verdict::Denied(Denial::ProgramNotAllowed(_))), "got {v:?}");
}

/// Bare Transfer hides the mint, so the mint allowlist cannot bind. We refuse
/// rather than degrade to an unenforceable check.
#[test]
fn bare_transfer_is_rejected_because_mint_is_unverifiable() {
    let mut data = vec![3u8];
    data.extend_from_slice(&1_000_000u64.to_le_bytes());
    let ix = Instruction {
        program_id: token_program(),
        accounts: vec![
            AccountMeta::new(pk(SOURCE), false),
            AccountMeta::new(pk(DEST), false),
            AccountMeta::new_readonly(pk(AUTH), true),
        ],
        data,
    };
    let v = certify(&msg(&[ix]), &honest_intent(1_000_000), &good_policy());
    assert_eq!(v, Verdict::Denied(Denial::UncheckedTransferRejected));
}

/// A worthless airdropped token being moved to bait an approval flow.
#[test]
fn unlisted_mint_is_denied() {
    let mut m = HashMap::new();
    m.insert("program_allowlist".into(), SPL_TOKEN.to_string());
    m.insert("mint_allowlist".into(), b58(&pk(77))); // different mint allowed
    m.insert("destination_allowlist".into(), b58(&pk(DEST)));
    m.insert("caps".into(), format!("{}:100000000", b58(&pk(77))));
    let policy = Policy::from_section(&m);

    let v = certify(&msg(&[transfer_checked(pk(DEST), 1)]), &honest_intent(1), &policy);
    assert!(matches!(v, Verdict::Denied(Denial::MintNotAllowed(_))), "got {v:?}");
}

/// A mint that is allowed but has no cap configured must deny, not default
/// to unlimited.
#[test]
fn allowed_mint_without_cap_denies_rather_than_defaulting_open() {
    let mut m = HashMap::new();
    m.insert("program_allowlist".into(), SPL_TOKEN.to_string());
    m.insert("mint_allowlist".into(), format!("{},{}", b58(&pk(MINT)), b58(&pk(78))));
    m.insert("destination_allowlist".into(), b58(&pk(DEST)));
    // cap configured only for the *other* mint
    m.insert("caps".into(), format!("{}:5", b58(&pk(78))));
    let policy = Policy::from_section(&m);

    let v = certify(&msg(&[transfer_checked(pk(DEST), 1)]), &honest_intent(1), &policy);
    assert!(matches!(v, Verdict::Denied(Denial::NoCapForMint(_))), "got {v:?}");
}

/// Attacker-supplied base64 must never panic. A trap is a worse signal to an
/// operator than a denial, and panics inside a component kill the call.
#[test]
fn malformed_base64_input_denies_without_panicking() {
    for bad in ["", "   ", "not base64!!", "aGVsbG8=", "////", "AAAA"] {
        let r = warden_core::parse_message_base64(bad);
        assert!(r.is_err(), "expected Err for {bad:?}");
    }
}

#[test]
fn well_formed_message_round_trips_through_base64() {
    use base64::Engine as _;
    let m = msg(&[transfer_checked(pk(DEST), 42)]);
    let encoded =
        base64::engine::general_purpose::STANDARD.encode(bincode::serialize(&m).unwrap());
    let parsed = warden_core::parse_message_base64(&encoded).expect("should parse");
    let v = certify(&parsed, &honest_intent(42), &good_policy());
    assert!(v.is_certified(), "got {v:?}");
}

// ── durable nonce ─────────────────────────────────────────────────────────
//
// A payout parked at a human approval gate outlives its blockhash in ~90s.
// Anchoring to a durable nonce is what makes approval-gated agent payments
// work at all -- but only if the anchor is actually valid.

const NONCE_ACC: u8 = 90;
const NONCE_AUTH: u8 = 91;

fn system_program() -> Pubkey {
    let v = bs58::decode(warden_core::policy::SYSTEM_PROGRAM).into_vec().unwrap();
    Pubkey::new_from_array(v.as_slice().try_into().unwrap())
}

/// accounts: [nonce_account, recent_blockhashes sysvar, authority]
fn advance_nonce(account: Pubkey, authority: Pubkey) -> Instruction {
    Instruction {
        program_id: system_program(),
        accounts: vec![
            AccountMeta::new(account, false),
            AccountMeta::new_readonly(pk(80), false),
            AccountMeta::new_readonly(authority, true),
        ],
        data: vec![4, 0, 0, 0],
    }
}

fn nonce_policy() -> Policy {
    let mut m = HashMap::new();
    m.insert(
        "program_allowlist".into(),
        format!("{},{}", SPL_TOKEN, warden_core::policy::SYSTEM_PROGRAM),
    );
    m.insert("mint_allowlist".into(), b58(&pk(MINT)));
    m.insert("destination_allowlist".into(), b58(&pk(DEST)));
    m.insert("caps".into(), format!("{}:100000000", b58(&pk(MINT))));
    m.insert("nonce_account".into(), b58(&pk(NONCE_ACC)));
    m.insert("nonce_authority".into(), b58(&pk(NONCE_AUTH)));
    Policy::from_section(&m)
}

#[test]
fn nonce_anchored_transfer_is_certified() {
    let m = msg(&[
        advance_nonce(pk(NONCE_ACC), pk(NONCE_AUTH)),
        transfer_checked(pk(DEST), 25_000_000),
    ]);
    let v = certify(&m, &honest_intent(25_000_000), &nonce_policy());
    assert!(v.is_certified(), "got {v:?}");
}

/// The whole point: without the anchor the payout dies in the approval queue.
#[test]
fn missing_nonce_advance_is_denied_when_policy_requires_it() {
    let v = certify(
        &msg(&[transfer_checked(pk(DEST), 25_000_000)]),
        &honest_intent(25_000_000),
        &nonce_policy(),
    );
    assert_eq!(v, Verdict::Denied(Denial::DurableNonceRequired));
}

/// The gotcha that makes this check worth having. AdvanceNonceAccount is only
/// honoured at index 0. Anywhere else it is a silent no-op: the transaction
/// looks nonce-anchored, passes review, and then expires anyway.
#[test]
fn nonce_advance_after_the_transfer_is_denied() {
    let m = msg(&[
        transfer_checked(pk(DEST), 25_000_000),
        advance_nonce(pk(NONCE_ACC), pk(NONCE_AUTH)),
    ]);
    let v = certify(&m, &honest_intent(25_000_000), &nonce_policy());
    assert_eq!(v, Verdict::Denied(Denial::NonceAdvanceNotFirst(1)));
}

/// An attacker-chosen nonce account is not the operator's nonce account.
#[test]
fn foreign_nonce_account_is_denied() {
    let m = msg(&[
        advance_nonce(pk(ATTACKER), pk(NONCE_AUTH)),
        transfer_checked(pk(DEST), 25_000_000),
    ]);
    let v = certify(&m, &honest_intent(25_000_000), &nonce_policy());
    assert!(matches!(v, Verdict::Denied(Denial::WrongNonceAccount { .. })), "got {v:?}");
}

#[test]
fn foreign_nonce_authority_is_denied() {
    let m = msg(&[
        advance_nonce(pk(NONCE_ACC), pk(ATTACKER)),
        transfer_checked(pk(DEST), 25_000_000),
    ]);
    let v = certify(&m, &honest_intent(25_000_000), &nonce_policy());
    assert!(matches!(v, Verdict::Denied(Denial::WrongNonceAuthority { .. })), "got {v:?}");
}

/// Half-configured nonce policy must read as "required but wrong", never as
/// "off" — a typo in a key name must not silently disable a control.
#[test]
fn half_configured_nonce_policy_denies_rather_than_disabling_itself() {
    let mut m = HashMap::new();
    m.insert("program_allowlist".into(), SPL_TOKEN.to_string());
    m.insert("mint_allowlist".into(), b58(&pk(MINT)));
    m.insert("destination_allowlist".into(), b58(&pk(DEST)));
    m.insert("caps".into(), format!("{}:100000000", b58(&pk(MINT))));
    m.insert("nonce_account".into(), b58(&pk(NONCE_ACC))); // authority missing
    let policy = Policy::from_section(&m);

    let v = certify(&msg(&[transfer_checked(pk(DEST), 1)]), &honest_intent(1), &policy);
    assert_eq!(v, Verdict::Denied(Denial::NoncePolicyIncomplete));
}

/// The nonce advance must not be counted as a value-moving instruction, or
/// every anchored transfer would trip the "exactly one transfer" rule.
#[test]
fn nonce_advance_does_not_count_as_a_transfer() {
    let m = msg(&[
        advance_nonce(pk(NONCE_ACC), pk(NONCE_AUTH)),
        transfer_checked(pk(DEST), 1_000_000),
        transfer_checked(pk(ATTACKER), 99_000_000),
    ]);
    let v = certify(&m, &honest_intent(1_000_000), &nonce_policy());
    // Two *transfers* -- the nonce advance is not one of them.
    assert_eq!(v, Verdict::Denied(Denial::MultipleTransfers(2)));
}

/// Denials must not teach an attacker which check fired.
#[test]
fn model_facing_denial_is_uniform_across_causes() {
    let a = Denial::AmountOverCap { amount: 9, cap: 1 }.model_facing();
    let b = Denial::DestinationNotAllowed("x".into()).model_facing();
    let c = Denial::IntentMismatch("amount").model_facing();
    assert_eq!(a, b);
    assert_eq!(b, c);
}
