//! Build → certify.
//!
//! These two halves are written to be independent: the builder constructs a
//! message from an intent, the certifier reconstructs meaning from bytes with
//! no knowledge of how they were made. If they agree, the pipeline works. If
//! the builder can emit something the certifier rejects, an operator gets an
//! agent that produces payouts it can never get approved — a failure that
//! would otherwise only show up in production.

use std::collections::HashMap;

use solana_hash::Hash;
use solana_pubkey::Pubkey;
use warden_core::build::{build_transfer, to_base64, BuildInputs};
use warden_core::policy::{SPL_TOKEN, SYSTEM_PROGRAM};
use warden_core::{certify, parse_message_base64, Denial, Intent, Policy};

fn pk(b: u8) -> Pubkey {
    Pubkey::new_from_array([b; 32])
}
fn b58(p: &Pubkey) -> String {
    bs58::encode(p.to_bytes()).into_string()
}

const MINT: u8 = 20;
const DEST: u8 = 30;
const SOURCE: u8 = 10;
const AUTH: u8 = 40;
const NONCE_ACC: u8 = 90;
const NONCE_AUTH: u8 = 91;
const ATTACKER: u8 = 66;

fn base_policy(nonce: bool) -> Policy {
    let mut m = HashMap::new();
    m.insert(
        "program_allowlist".into(),
        if nonce { format!("{SPL_TOKEN},{SYSTEM_PROGRAM}") } else { SPL_TOKEN.into() },
    );
    m.insert("mint_allowlist".into(), b58(&pk(MINT)));
    m.insert("destination_allowlist".into(), b58(&pk(DEST)));
    m.insert("caps".into(), format!("{}:100000000", b58(&pk(MINT))));
    if nonce {
        m.insert("nonce_account".into(), b58(&pk(NONCE_ACC)));
        m.insert("nonce_authority".into(), b58(&pk(NONCE_AUTH)));
    }
    Policy::from_section(&m)
}

fn intent(dest: u8, amount: u64) -> Intent {
    Intent { mint: b58(&pk(MINT)), destination: b58(&pk(dest)), amount }
}

fn inputs<'a>(i: &'a Intent, nonce: Option<Hash>) -> BuildInputs<'a> {
    BuildInputs {
        intent: i,
        source: pk(SOURCE),
        authority: if nonce.is_some() { pk(NONCE_AUTH) } else { pk(AUTH) },
        decimals: 6,
        nonce,
    }
}

#[test]
fn what_the_builder_produces_the_certifier_certifies() {
    let policy = base_policy(false);
    let i = intent(DEST, 25_000_000);
    let msg = build_transfer(&inputs(&i, None), &policy).expect("build");

    let verdict = certify(&msg, &i, &policy);
    assert!(verdict.is_certified(), "builder emitted something certify rejects: {verdict:?}");
}

/// The full wire path, including the base64 the tool boundary carries.
#[test]
fn round_trip_survives_base64_serialization() {
    let policy = base_policy(false);
    let i = intent(DEST, 1_500_000);
    let msg = build_transfer(&inputs(&i, None), &policy).expect("build");

    let encoded = to_base64(&msg).expect("encode");
    let decoded = parse_message_base64(&encoded).expect("decode");

    assert!(certify(&decoded, &i, &policy).is_certified());
}

#[test]
fn nonce_anchored_build_certifies_with_the_advance_first() {
    let policy = base_policy(true);
    let i = intent(DEST, 25_000_000);
    let nonce = Hash::new_from_array([42u8; 32]);
    let msg = build_transfer(&inputs(&i, Some(nonce)), &policy).expect("build");

    // The anchor lives in the blockhash slot; that is what makes it durable.
    assert_eq!(msg.recent_blockhash, nonce);
    assert_eq!(msg.instructions.len(), 2, "advance + transfer");

    let verdict = certify(&msg, &i, &policy);
    assert!(verdict.is_certified(), "got {verdict:?}");
}

// ── the builder refuses before it builds ─────────────────────────────────
//
// A tool that constructs a transfer it knows is disallowed and leaves the
// rejection to a later stage is one missed call away from being the
// vulnerability.

#[test]
fn builder_refuses_an_over_cap_amount() {
    let policy = base_policy(false);
    let i = intent(DEST, 500_000_000);
    assert!(matches!(
        build_transfer(&inputs(&i, None), &policy),
        Err(Denial::AmountOverCap { .. })
    ));
}

#[test]
fn builder_refuses_an_unlisted_destination() {
    let policy = base_policy(false);
    let i = intent(ATTACKER, 1_000);
    assert!(matches!(
        build_transfer(&inputs(&i, None), &policy),
        Err(Denial::DestinationNotAllowed(_))
    ));
}

#[test]
fn builder_refuses_when_policy_is_unconfigured() {
    let empty = Policy::from_section(&HashMap::new());
    let i = intent(DEST, 1);
    assert_eq!(build_transfer(&inputs(&i, None), &empty), Err(Denial::NoPolicyConfigured));
}

/// Policy demands an anchor but no nonce value was read. Building an
/// unanchored transfer here would produce one that quietly dies in the
/// approval queue.
#[test]
fn builder_refuses_to_skip_a_required_anchor() {
    let policy = base_policy(true);
    let i = intent(DEST, 1_000);
    assert_eq!(build_transfer(&inputs(&i, None), &policy), Err(Denial::DurableNonceRequired));
}

/// Nonce policy set but the System program never allowlisted: the builder
/// must not silently emit an instruction the certifier will reject.
#[test]
fn builder_refuses_when_system_program_is_not_allowlisted() {
    let mut m = HashMap::new();
    m.insert("program_allowlist".into(), SPL_TOKEN.to_string()); // no System
    m.insert("mint_allowlist".into(), b58(&pk(MINT)));
    m.insert("destination_allowlist".into(), b58(&pk(DEST)));
    m.insert("caps".into(), format!("{}:100000000", b58(&pk(MINT))));
    m.insert("nonce_account".into(), b58(&pk(NONCE_ACC)));
    m.insert("nonce_authority".into(), b58(&pk(NONCE_AUTH)));
    let policy = Policy::from_section(&m);

    let i = intent(DEST, 1_000);
    let nonce = Hash::new_from_array([42u8; 32]);
    assert!(matches!(
        build_transfer(&inputs(&i, Some(nonce)), &policy),
        Err(Denial::ProgramNotAllowed(_))
    ));
}
