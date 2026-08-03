//! Policy resolved from the host-injected `__config` map.
//!
//! The host hands plugins a flat `string -> string` map, so every field is a
//! parse-with-default. The defaults here all deny. An operator who configures
//! nothing gets an agent that can certify nothing — which is the correct
//! failure direction and the reason `Policy::default()` is not `allow`.

use std::collections::{HashMap, HashSet};

use solana_pubkey::Pubkey;

/// Canonical SPL Token and Token-2022 program ids.
pub const SPL_TOKEN: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
pub const SPL_TOKEN_2022: &str = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
/// System program — needed only for `AdvanceNonceAccount`.
pub const SYSTEM_PROGRAM: &str = "11111111111111111111111111111111";

#[derive(Debug, Clone, Default)]
pub struct Policy {
    programs: HashSet<Pubkey>,
    mints: HashSet<Pubkey>,
    destinations: HashSet<Pubkey>,
    /// Per-mint ceiling in base units. Absence means "not configured", which
    /// denies — never "unlimited".
    caps: HashMap<Pubkey, u64>,
    token_programs: HashSet<Pubkey>,
    /// When set, a transfer must be anchored to this nonce account.
    nonce_account: Option<Pubkey>,
    nonce_authority: Option<Pubkey>,
}

impl Policy {
    /// Build from the flat map the host injects under `__config`.
    ///
    /// Recognized keys, all optional (and all denying when absent):
    ///   `program_allowlist`     comma-separated base58 program ids
    ///   `mint_allowlist`        comma-separated base58 mints
    ///   `destination_allowlist` comma-separated base58 token accounts
    ///   `caps`                  comma-separated `<mint>:<base_units>` pairs
    ///
    /// `caps` is one flat key rather than a `cap.<mint>` key per mint,
    /// because ZeroClaw's config system reads dots as path separators: a key
    /// like `cap.EPjFWdd…` becomes nested tables that are pruned as empty on
    /// write, so the cap could never actually be set. A per-mint key looks
    /// tidier and is unconfigurable, which for a spend limit means it silently
    /// denies everything.
    pub fn from_section(section: &HashMap<String, String>) -> Self {
        let mut p = Policy {
            programs: parse_set(section.get("program_allowlist")),
            mints: parse_set(section.get("mint_allowlist")),
            destinations: parse_set(section.get("destination_allowlist")),
            caps: HashMap::new(),
            token_programs: HashSet::new(),
            nonce_account: section.get("nonce_account").and_then(|v| parse_pk(v.trim())),
            nonce_authority: section.get("nonce_authority").and_then(|v| parse_pk(v.trim())),
        };

        // caps = "<mint>:<base_units>,<mint>:<base_units>"
        if let Some(raw) = section.get("caps") {
            for pair in raw.split(',') {
                let Some((mint, amount)) = pair.trim().split_once(':') else {
                    continue;
                };
                if let (Some(pk), Ok(n)) = (parse_pk(mint.trim()), amount.trim().parse::<u64>()) {
                    p.caps.insert(pk, n);
                }
            }
        }

        // The token programs we know how to decode. Only those actually
        // present in the operator's program allowlist count, so an operator
        // who never allowed Token-2022 does not silently get it.
        for id in [SPL_TOKEN, SPL_TOKEN_2022] {
            if let Some(pk) = parse_pk(id) {
                if p.programs.contains(&pk) {
                    p.token_programs.insert(pk);
                }
            }
        }
        p
    }

    /// True when nothing meaningful is configured. Certification refuses
    /// outright in this state rather than applying vacuous allowlists.
    pub fn is_empty(&self) -> bool {
        self.programs.is_empty()
            || self.mints.is_empty()
            || self.destinations.is_empty()
            || self.caps.is_empty()
    }

    pub fn program_allowed(&self, p: &Pubkey) -> bool {
        self.programs.contains(p)
    }
    pub fn mint_allowed(&self, p: &Pubkey) -> bool {
        self.mints.contains(p)
    }
    pub fn destination_allowed(&self, p: &Pubkey) -> bool {
        self.destinations.contains(p)
    }
    pub fn is_token_program(&self, p: &Pubkey) -> bool {
        self.token_programs.contains(p)
    }
    pub fn max_amount(&self, mint: &Pubkey) -> Option<u64> {
        self.caps.get(mint).copied()
    }

    /// Durable nonce is required exactly when the operator configured an
    /// account for it. Half-configuring it (an account with no authority, or
    /// the reverse) is treated as "required but wrong", never as "off" — a
    /// typo in a key name must not silently disable a control.
    pub fn requires_durable_nonce(&self) -> bool {
        self.nonce_account.is_some() || self.nonce_authority.is_some()
    }
    pub fn nonce_account(&self) -> Option<Pubkey> {
        self.nonce_account
    }
    pub fn nonce_authority(&self) -> Option<Pubkey> {
        self.nonce_authority
    }
}

fn parse_set(raw: Option<&String>) -> HashSet<Pubkey> {
    raw.map(|v| v.split(',').filter_map(|s| parse_pk(s.trim())).collect())
        .unwrap_or_default()
}

fn parse_pk(s: &str) -> Option<Pubkey> {
    let bytes = bs58::decode(s).into_vec().ok()?;
    let arr: [u8; 32] = bytes.as_slice().try_into().ok()?;
    Some(Pubkey::new_from_array(arr))
}
