//! ZeroClaw tool plugin: builds a nonce-anchored, policy-constrained transfer.
//!
//! The model names a payee and an amount. It never assembles transaction
//! bytes — this does, from operator policy the model cannot reach. The
//! output is the base64 message that `certify_solana_transfer` then verifies
//! independently.

pub mod rpc;

#[cfg(target_family = "wasm")]
mod component {
    wit_bindgen::generate!({
        path: "wit/v0",
        world: "tool-plugin",
        features: ["plugins-wit-v0"],
    });

    use std::collections::HashMap;

    use exports::zeroclaw::plugin::plugin_info::Guest as PluginInfo;
    use exports::zeroclaw::plugin::tool::{Guest as Tool, ToolResult};
    use zeroclaw::plugin::logging::{
        log_record, LogLevel, PluginAction, PluginEvent, PluginOutcome,
    };

    use warden_core::build::{build_transfer, to_base64, BuildInputs};
    use warden_core::nonce::parse_nonce_account;
    use warden_core::{Denial, Intent, Policy};

    use crate::rpc;

    struct WardenBuild;

    #[derive(serde::Deserialize)]
    struct ExecuteArgs {
        mint: String,
        destination: String,
        /// Base units, as a string: u64 exceeds what JSON numbers survive.
        amount: String,
        #[serde(default = "default_decimals")]
        decimals: u8,
        #[serde(rename = "__config", default)]
        config: HashMap<String, String>,
    }
    fn default_decimals() -> u8 {
        6
    }

    impl PluginInfo for WardenBuild {
        fn plugin_name() -> String {
            "warden-build".to_string()
        }
        fn plugin_version() -> String {
            "0.1.0".to_string()
        }
    }

    fn emit(level: LogLevel, outcome: PluginOutcome, message: &str) {
        log_record(
            level,
            &PluginEvent {
                function_name: "warden_build::tool::execute".into(),
                action: PluginAction::Invoke,
                outcome: Some(outcome),
                duration_ms: None,
                attrs: None,
                message: message.into(),
            },
        );
    }

    fn fail(d: &Denial) -> ToolResult {
        emit(LogLevel::Warn, PluginOutcome::Failure, &format!("build refused: {}", d.explain()));
        ToolResult {
            success: false,
            output: "Could not build this transfer under the operator's policy. \
                     Do not retry with different parameters."
                .into(),
            error: Some(d.model_facing().to_string()),
        }
    }

    impl Tool for WardenBuild {
        fn name() -> String {
            "build_solana_transfer".to_string()
        }

        fn description() -> String {
            "Build an unsigned Solana token transfer that the operator's policy permits. \
             Returns a base64 transaction message to pass to certify_solana_transfer. \
             You do not assemble transaction bytes yourself; call this. If it refuses, \
             the transfer is outside policy — do not rebuild it with different values."
                .to_string()
        }

        fn parameters_schema() -> String {
            serde_json::json!({
                "type": "object",
                "properties": {
                    "mint":        { "type": "string", "description": "Base58 mint address of the token to move." },
                    "destination": { "type": "string", "description": "Base58 destination token account." },
                    "amount":      { "type": "string", "description": "Amount in the mint's base units, as a decimal string." },
                    "decimals":    { "type": "integer", "description": "Decimals for the mint. USDC is 6.", "default": 6 }
                },
                "required": ["mint", "destination", "amount"]
            })
            .to_string()
        }

        fn execute(args: String) -> Result<ToolResult, String> {
            let parsed: ExecuteArgs = match serde_json::from_str(&args) {
                Ok(a) => a,
                Err(e) => {
                    return Ok(ToolResult {
                        success: false,
                        output: String::new(),
                        error: Some(format!("invalid arguments: {e}")),
                    })
                }
            };

            let amount: u64 = match parsed.amount.trim().parse() {
                Ok(v) => v,
                Err(_) => {
                    return Ok(ToolResult {
                        success: false,
                        output: String::new(),
                        error: Some("amount must be a u64 decimal string".into()),
                    })
                }
            };

            // Host-injected; the model cannot forge any of this.
            let cfg = &parsed.config;
            let policy = Policy::from_section(cfg);

            let (Some(source), Some(authority)) = (cfg.get("source_account"), cfg.get("authority"))
            else {
                return Ok(fail(&Denial::RpcFailed(
                    "source_account and authority must be configured",
                )));
            };
            let (Ok(source), Ok(authority)) =
                (warden_core::parse_pubkey(source), warden_core::parse_pubkey(authority))
            else {
                return Ok(fail(&Denial::BadAddress));
            };

            // Read the nonce when policy anchors payouts.
            let nonce = if policy.requires_durable_nonce() {
                let Some(rpc_url) = cfg.get("rpc_url") else {
                    return Ok(fail(&Denial::RpcFailed("rpc_url must be configured")));
                };
                let Some(account) = policy.nonce_account() else {
                    return Ok(fail(&Denial::NoncePolicyIncomplete));
                };

                let data = match rpc::fetch_account(rpc_url, &account.to_string()) {
                    Ok(d) => d,
                    Err(d) => return Ok(fail(&d)),
                };
                let parsed_nonce = match parse_nonce_account(&data) {
                    Ok(n) => n,
                    Err(d) => return Ok(fail(&d)),
                };

                // Catch the misconfiguration now rather than at submission,
                // after a human has already approved.
                if let Some(want) = policy.nonce_authority() {
                    if parsed_nonce.authority != want {
                        return Ok(fail(&Denial::NonceAuthorityMismatch {
                            configured: want.to_string(),
                            on_chain: parsed_nonce.authority.to_string(),
                        }));
                    }
                }
                Some(parsed_nonce.nonce)
            } else {
                None
            };

            let intent =
                Intent { mint: parsed.mint, destination: parsed.destination, amount };
            let inputs = BuildInputs {
                intent: &intent,
                source,
                authority,
                decimals: parsed.decimals,
                nonce,
            };

            let msg = match build_transfer(&inputs, &policy) {
                Ok(m) => m,
                Err(d) => return Ok(fail(&d)),
            };
            let encoded = match to_base64(&msg) {
                Ok(s) => s,
                Err(d) => return Ok(fail(&d)),
            };

            emit(LogLevel::Info, PluginOutcome::Success, "transfer built");
            Ok(ToolResult {
                success: true,
                output: format!(
                    "Built an unsigned transfer of {} base units to {}{}. \
                     Pass this message to certify_solana_transfer before showing it to \
                     the operator.\n\nmessage_base64: {}",
                    amount,
                    short(&intent.destination),
                    if nonce.is_some() { ", anchored to the operator's durable nonce" } else { "" },
                    encoded
                ),
                error: None,
            })
        }
    }

    fn short(a: &str) -> String {
        if a.len() <= 12 {
            a.to_string()
        } else {
            format!("{}…{}", &a[..6], &a[a.len() - 4..])
        }
    }

    export!(WardenBuild);
}
