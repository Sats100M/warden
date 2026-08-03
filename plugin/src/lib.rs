//! ZeroClaw tool plugin: fail-closed certification of Solana transfers.
//!
//! All decision logic lives in `warden-core`, which has no wasm dependency and
//! is unit-tested natively. This file is deliberately thin — glue that is too
//! small to be wrong.

pub mod shape;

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

    use warden_core::{certify, parse_message_base64, Intent, Policy, Verdict};

    use crate::shape;

    struct WardenCertify;

    #[derive(serde::Deserialize)]
    struct ExecuteArgs {
        message_base64: String,
        mint: String,
        destination: String,
        /// Amount in base units. Carried as a string because u64 exceeds the
        /// range JSON numbers survive intact, and a silently rounded amount
        /// is exactly the bug this plugin exists to prevent.
        amount: String,
        #[serde(rename = "__config", default)]
        config: HashMap<String, String>,
    }

    impl PluginInfo for WardenCertify {
        fn plugin_name() -> String {
            "warden-certify".to_string()
        }
        fn plugin_version() -> String {
            "0.1.0".to_string()
        }
    }

    fn emit(level: LogLevel, outcome: PluginOutcome, message: &str, attrs: Option<String>) {
        log_record(
            level,
            &PluginEvent {
                function_name: "warden_certify::tool::execute".into(),
                action: PluginAction::Validate,
                outcome: Some(outcome),
                duration_ms: None,
                attrs,
                message: message.into(),
            },
        );
    }

    impl Tool for WardenCertify {
        fn name() -> String {
            "certify_solana_transfer".to_string()
        }

        fn description() -> String {
            "Certify that an unsigned Solana transfer transaction does exactly what you \
             say it does and is permitted by the operator's spending policy. Call this \
             before presenting ANY transfer to the operator for signing. It returns \
             CERTIFIED or DENIED; a DENIED transaction must never be forwarded, \
             re-attempted with different wording, or described to the operator as safe."
                .to_string()
        }

        fn parameters_schema() -> String {
            serde_json::json!({
                "type": "object",
                "properties": {
                    "message_base64": {
                        "type": "string",
                        "description": "The unsigned Solana transaction Message, \
                                        bincode-serialized and base64-encoded."
                    },
                    "mint": {
                        "type": "string",
                        "description": "Base58 mint address of the token being moved."
                    },
                    "destination": {
                        "type": "string",
                        "description": "Base58 address of the destination token account."
                    },
                    "amount": {
                        "type": "string",
                        "description": "Amount in the mint's base units (not UI units), \
                                        as a decimal string."
                    }
                },
                "required": ["message_base64", "mint", "destination", "amount"]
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

            // Policy comes from the host-injected section. The host strips any
            // caller-supplied __config before injection, so this cannot be
            // forged by the model.
            let policy = Policy::from_section(&parsed.config);

            let msg = match parse_message_base64(&parsed.message_base64) {
                Ok(m) => m,
                Err(d) => {
                    emit(LogLevel::Warn, PluginOutcome::Failure, "message rejected",
                         Some(shape::denial_attrs(&d)));
                    return Ok(ToolResult {
                        success: false,
                        output: shape::denied_output(),
                        error: Some(d.model_facing().to_string()),
                    });
                }
            };

            let intent = Intent {
                mint: parsed.mint,
                destination: parsed.destination,
                amount,
            };

            match certify(&msg, &intent, &policy) {
                Verdict::Certified { mint, destination, amount } => {
                    emit(
                        LogLevel::Info,
                        PluginOutcome::Success,
                        "transfer certified",
                        Some(shape::certified_attrs(&mint, &destination, amount)),
                    );
                    Ok(ToolResult {
                        success: true,
                        output: shape::certified_output(&mint, &destination, amount),
                        error: None,
                    })
                }
                Verdict::Denied(d) => {
                    // The operator gets the specific reason in the structured
                    // log. The model gets a uniform string, so a denial cannot
                    // be used as an oracle to iterate against.
                    emit(
                        LogLevel::Warn,
                        PluginOutcome::Failure,
                        &format!("transfer DENIED: {}", d.explain()),
                        Some(shape::denial_attrs(&d)),
                    );
                    Ok(ToolResult {
                        success: false,
                        output: shape::denied_output(),
                        error: Some(d.model_facing().to_string()),
                    })
                }
            }
        }
    }

    export!(WardenCertify);
}
