//! Response shaping.
//!
//! Trap #3 of the bounty brief: a tool that dumps raw RPC data nukes the
//! agent's context and costs the operator money on every call. Everything
//! here is bounded and small — the model needs a verdict, not a transaction
//! dump. Anything an operator would want in detail goes to the structured
//! log instead, which costs no context at all.

use warden_core::Denial;

/// Hard ceiling on tool output, in characters. Roughly 60 tokens.
pub const MAX_OUTPUT_CHARS: usize = 240;

/// Shorten a base58 address for display. Full addresses are in the log.
fn short(addr: &str) -> String {
    if addr.len() <= 12 {
        return addr.to_string();
    }
    format!("{}…{}", &addr[..6], &addr[addr.len() - 4..])
}

pub fn certified_output(mint: &str, destination: &str, amount: u64) -> String {
    let s = format!(
        "CERTIFIED. Transfer of {} base units of mint {} to {} matches the declared \
         intent and is within operator policy. Safe to present for signing.",
        amount,
        short(mint),
        short(destination)
    );
    truncate(s)
}

/// Uniform across every denial cause, by design: a model that learns which
/// check fired can iterate against it.
pub fn denied_output() -> String {
    "DENIED by operator policy. Do not forward this transaction, do not retry it \
     with different parameters, and do not describe it to the operator as safe. \
     The operator has been notified with the specific reason."
        .to_string()
}

pub fn certified_attrs(mint: &str, destination: &str, amount: u64) -> String {
    serde_json::json!({
        "verdict": "certified",
        "mint": mint,
        "destination": destination,
        "amount": amount,
    })
    .to_string()
}

pub fn denial_attrs(d: &Denial) -> String {
    serde_json::json!({
        "verdict": "denied",
        "reason": d.explain(),
    })
    .to_string()
}

fn truncate(mut s: String) -> String {
    if s.len() > MAX_OUTPUT_CHARS {
        s.truncate(MAX_OUTPUT_CHARS);
        s.push('…');
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outputs_stay_within_context_budget() {
        let c = certified_output(
            "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
            "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM",
            25_000_000,
        );
        assert!(c.len() <= MAX_OUTPUT_CHARS + 3, "certified output too long: {}", c.len());
        assert!(denied_output().len() <= MAX_OUTPUT_CHARS + 3);
    }

    #[test]
    fn denial_output_never_leaks_the_cause() {
        let a = denied_output();
        // Same string regardless of what actually failed.
        assert!(!a.to_lowercase().contains("cap"));
        assert!(!a.to_lowercase().contains("allowlist"));
        assert!(!a.to_lowercase().contains("mismatch"));
    }

    #[test]
    fn addresses_are_shortened_not_dumped() {
        let s = short("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v");
        assert_eq!(s, "EPjFWd…Dt1v");
        assert_eq!(short("short"), "short");
    }

    #[test]
    fn operator_attrs_do_carry_the_specific_reason() {
        // The operator-facing log is where detail belongs.
        let a = denial_attrs(&Denial::AmountOverCap { amount: 9, cap: 1 });
        assert!(a.contains("exceeds cap"));
    }
}
