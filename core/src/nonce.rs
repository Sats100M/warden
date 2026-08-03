//! Parsing a durable nonce account.
//!
//! To anchor a transfer you need the nonce value currently stored in the
//! account, which means reading 80 bytes of account data and trusting your
//! own offsets. Getting this wrong is quiet: you build a transaction against
//! a garbage nonce, it certifies fine (the certifier checks structure, not
//! chain state), and it fails only at submission — after a human already
//! approved it.
//!
//! So this is parsed in the natively-testable core rather than in the
//! component, with every length check explicit.
//!
//! Layout, bincode-serialized by the System program:
//!
//! ```text
//!   0..4    version    u32 LE   (Versions enum tag; 1 = Current)
//!   4..8    state      u32 LE   (State enum tag; 1 = Initialized)
//!   8..40   authority  Pubkey
//!  40..72   nonce      Hash     ← the value to anchor against
//!  72..80   lamports_per_signature u64 LE
//! ```

use solana_hash::Hash;
use solana_pubkey::Pubkey;

use crate::Denial;

pub const NONCE_ACCOUNT_LEN: usize = 80;
const STATE_INITIALIZED: u32 = 1;

#[derive(Debug, Clone, PartialEq)]
pub struct NonceAccount {
    pub authority: Pubkey,
    pub nonce: Hash,
}

/// Parse raw account data.
///
/// An uninitialized account is rejected rather than returning a zero nonce —
/// a zeroed blockhash would produce a transaction that looks anchored and can
/// never land.
pub fn parse_nonce_account(data: &[u8]) -> Result<NonceAccount, Denial> {
    if data.len() < NONCE_ACCOUNT_LEN {
        return Err(Denial::MalformedNonceAccount("shorter than 80 bytes"));
    }

    let state = u32::from_le_bytes(
        data[4..8]
            .try_into()
            .map_err(|_| Denial::MalformedNonceAccount("state field"))?,
    );
    if state != STATE_INITIALIZED {
        return Err(Denial::MalformedNonceAccount("account is not initialized"));
    }

    let authority: [u8; 32] = data[8..40]
        .try_into()
        .map_err(|_| Denial::MalformedNonceAccount("authority field"))?;
    let nonce: [u8; 32] = data[40..72]
        .try_into()
        .map_err(|_| Denial::MalformedNonceAccount("nonce field"))?;

    if nonce == [0u8; 32] {
        return Err(Denial::MalformedNonceAccount("nonce is zero"));
    }

    Ok(NonceAccount {
        authority: Pubkey::new_from_array(authority),
        nonce: Hash::new_from_array(nonce),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(state: u32, authority: [u8; 32], nonce: [u8; 32]) -> Vec<u8> {
        let mut v = Vec::with_capacity(NONCE_ACCOUNT_LEN);
        v.extend_from_slice(&1u32.to_le_bytes()); // version
        v.extend_from_slice(&state.to_le_bytes());
        v.extend_from_slice(&authority);
        v.extend_from_slice(&nonce);
        v.extend_from_slice(&5000u64.to_le_bytes());
        v
    }

    #[test]
    fn reads_authority_and_nonce_at_the_right_offsets() {
        let a = account(1, [7u8; 32], [9u8; 32]);
        let parsed = parse_nonce_account(&a).expect("valid");
        assert_eq!(parsed.authority, Pubkey::new_from_array([7u8; 32]));
        assert_eq!(parsed.nonce, Hash::new_from_array([9u8; 32]));
    }

    #[test]
    fn uninitialized_account_is_rejected() {
        let a = account(0, [7u8; 32], [9u8; 32]);
        assert!(parse_nonce_account(&a).is_err());
    }

    /// A zeroed nonce would build a transaction that looks anchored and can
    /// never land.
    #[test]
    fn zero_nonce_is_rejected_rather_than_returned() {
        let a = account(1, [7u8; 32], [0u8; 32]);
        assert!(parse_nonce_account(&a).is_err());
    }

    #[test]
    fn truncated_data_never_panics() {
        for n in 0..NONCE_ACCOUNT_LEN {
            let a = account(1, [7u8; 32], [9u8; 32]);
            assert!(parse_nonce_account(&a[..n]).is_err(), "len {n} should error");
        }
    }
}
