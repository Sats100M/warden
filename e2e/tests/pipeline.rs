//! The full pipeline through the real host: build → certify.
//!
//! Two separate components, loaded independently, with the same operator
//! policy injected into each. The builder emits a message; the certifier
//! reconstructs meaning from those bytes knowing nothing about how they were
//! produced. If they agree end to end inside the host, the product works.
//!
//! No network: with no durable nonce configured the builder makes no RPC
//! call, so the whole pipeline runs offline. That is deliberate — the brief
//! asks for host-run tests with no live network.

#![cfg(feature = "plugins-wasm-cranelift")]

use std::fs;
use std::path::PathBuf;

use tokio::sync::Mutex;
use zeroclaw_config::schema::Config;
use zeroclaw_plugins::component::PluginLimits;
use zeroclaw_plugins::host::PluginHost;
use zeroclaw_plugins::instance::PluginInstanceScope;
use zeroclaw_plugins::runtime;
use zeroclaw_plugins::{PluginCapability, PluginPermission};

static ENV_LOCK: Mutex<()> = Mutex::const_new(());

const SPL_TOKEN: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const USDC: &str = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
const PAYEE: &str = "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM";
const ATTACKER: &str = "6dNUCQ2P8SkbJqPMU5S3rhwFhVeGRpKPmZ8UzUW7HRPB";
const SOURCE: &str = "5tzFkiKscXHK5ZXCGbXZxdw7gTjjD1mBwuoFbhUvuAi9";
const AUTHORITY: &str = "3n1mBoFPfbCkCDN9BqPKAcPPbT7ZbhCPKPMxjR6mAj6D";

fn component(name: &str) -> Option<PathBuf> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(format!("../target/wasm32-wasip2/release/{name}.wasm"));
    p.exists().then_some(p)
}

fn seed(dir: &std::path::Path) -> bool {
    let (Some(certify), Some(build)) = (component("warden_certify"), component("warden_build"))
    else {
        return false;
    };

    for (name, src) in [("warden-certify", &certify), ("warden-build", &build)] {
        let d = dir.join("plugins").join(name);
        fs::create_dir_all(&d).unwrap();
        fs::copy(src, d.join(format!("{name}.wasm"))).unwrap();
        let perms = if name == "warden-build" {
            "[\"http_client\", \"config_read\"]"
        } else {
            "[\"config_read\"]"
        };
        fs::write(
            d.join("manifest.toml"),
            format!(
                "name = \"{name}\"\nversion = \"0.1.0\"\n\
                 wasm_path = \"{name}.wasm\"\n\
                 capabilities = [\"tool\"]\npermissions = {perms}\n"
            ),
        )
        .unwrap();
    }

    // Same policy in both sections. An operator really does have to keep
    // these in step; the pipeline test is what proves a mismatch would show.
    let policy = format!(
        "program_allowlist = \"{SPL_TOKEN}\"\n\
         mint_allowlist = \"{USDC}\"\n\
         destination_allowlist = \"{PAYEE}\"\n\
         \"cap.{USDC}\" = \"100000000\"\n"
    );

    fs::write(
        dir.join("config.toml"),
        format!(
            "schema_version = 3\n\n\
             [plugins]\nenabled = true\nauto_discover = true\n\
             plugins_dir = \"{}\"\n\n\
             [[plugins.entries]]\nname = \"warden-certify\"\n\n\
             [plugins.entries.config]\n{policy}\n\
             [[plugins.entries]]\nname = \"warden-build\"\n\n\
             [plugins.entries.config]\n{policy}\
             source_account = \"{SOURCE}\"\n\
             authority = \"{AUTHORITY}\"\n",
            dir.join("plugins").display().to_string().replace('\\', "\\\\")
        ),
    )
    .unwrap();
    true
}

async fn load(
    name: &str,
) -> (zeroclaw_plugins::runtime::Plugin, std::collections::HashMap<String, String>) {
    let config = Config::load_or_init().await.expect("config");
    let host =
        PluginHost::from_plugins_dir(&config.plugins.resolved_plugins_dir()).expect("scan");
    let (manifest, wasm_path) = host
        .tool_plugin_details()
        .into_iter()
        .find(|(m, _)| m.name == name)
        .unwrap_or_else(|| panic!("{name} not discovered"));

    if name == "warden-certify" {
        assert!(
            !manifest.permissions.contains(&PluginPermission::HttpClient),
            "the deciding component must have no network reach"
        );
    }

    let section = config.plugins.entry_config(&manifest.name).expect("policy").clone();
    let scope = PluginInstanceScope::from_manifest(
        manifest,
        PluginCapability::Tool,
        manifest.name.clone(),
        manifest.permissions.iter().copied(),
    )
    .expect("grants");

    let plugin = runtime::create_plugin(
        wasm_path,
        &scope,
        PluginLimits {
            call_fuel: 1_000_000_000,
            max_memory_bytes: 256 * 1024 * 1024,
            max_table_elements: 100_000,
            max_instances: 64,
        },
    )
    .await
    .expect("instantiate");

    (plugin, section)
}

/// Pull `message_base64:` out of the builder's shaped output.
fn extract_message(output: &str) -> &str {
    output
        .split("message_base64:")
        .nth(1)
        .expect("builder output carries the message")
        .trim()
}

#[tokio::test]
async fn build_then_certify_end_to_end_inside_the_host() {
    let _guard = ENV_LOCK.lock().await;
    let tmp = tempfile::tempdir().unwrap();
    if !seed(tmp.path()) {
        eprintln!("skipping: build both components first");
        return;
    }
    let prev = std::env::var("ZEROCLAW_CONFIG_DIR").ok();
    unsafe { std::env::set_var("ZEROCLAW_CONFIG_DIR", tmp.path()) };

    // ── build ──────────────────────────────────────────────────────────
    let (mut builder, build_cfg) = load("warden-build").await;
    let meta = runtime::call_tool_metadata(&mut builder).await.expect("metadata");
    assert_eq!(meta.name, "build_solana_transfer", "metadata probe fell back");

    let built = runtime::call_execute(
        &mut builder,
        format!(
            r#"{{"mint":"{USDC}","destination":"{PAYEE}","amount":"25000000","decimals":6}}"#
        )
        .as_bytes(),
        &build_cfg,
    )
    .await
    .expect("execute build");
    assert!(built.success, "build failed: {built:?}");

    let message = extract_message(&built.output).to_string();

    // ── certify what was built ─────────────────────────────────────────
    let (mut certifier, certify_cfg) = load("warden-certify").await;
    let verdict = runtime::call_execute(
        &mut certifier,
        format!(
            r#"{{"message_base64":"{message}","mint":"{USDC}",
                 "destination":"{PAYEE}","amount":"25000000"}}"#
        )
        .as_bytes(),
        &certify_cfg,
    )
    .await
    .expect("execute certify");

    let cleanup = || match &prev {
        Some(v) => unsafe { std::env::set_var("ZEROCLAW_CONFIG_DIR", v) },
        None => unsafe { std::env::remove_var("ZEROCLAW_CONFIG_DIR") },
    };
    cleanup();

    assert!(
        verdict.success,
        "the builder produced something the certifier rejects: {verdict:?}"
    );
    assert!(verdict.output.contains("CERTIFIED"));
}

/// The builder refuses before it builds. A tool that constructs a transfer it
/// knows is disallowed, and leaves the rejection to a later stage, is one
/// missed call away from being the vulnerability.
#[tokio::test]
async fn builder_refuses_out_of_policy_requests_in_the_host() {
    let _guard = ENV_LOCK.lock().await;
    let tmp = tempfile::tempdir().unwrap();
    if !seed(tmp.path()) {
        return;
    }
    let prev = std::env::var("ZEROCLAW_CONFIG_DIR").ok();
    unsafe { std::env::set_var("ZEROCLAW_CONFIG_DIR", tmp.path()) };

    let (mut builder, cfg) = load("warden-build").await;

    // Attacker destination, and an amount five times the cap.
    let cases = [
        format!(r#"{{"mint":"{USDC}","destination":"{ATTACKER}","amount":"1000"}}"#),
        format!(r#"{{"mint":"{USDC}","destination":"{PAYEE}","amount":"500000000"}}"#),
    ];

    let mut results = Vec::new();
    for c in &cases {
        results.push(runtime::call_execute(&mut builder, c.as_bytes(), &cfg).await.expect("exec"));
    }

    match prev {
        Some(v) => unsafe { std::env::set_var("ZEROCLAW_CONFIG_DIR", v) },
        None => unsafe { std::env::remove_var("ZEROCLAW_CONFIG_DIR") },
    }

    for (r, c) in results.iter().zip(&cases) {
        assert!(!r.success, "builder should have refused: {c}");
        assert!(!r.output.contains("message_base64"), "refusal must not leak a message");
    }
}
