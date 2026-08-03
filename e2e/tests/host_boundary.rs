//! End-to-end through the real ZeroClaw plugin host.
//!
//! The unit tests in `warden-core` prove the decision logic. They cannot prove
//! the thing the bounty brief warns about most: that the component actually
//! instantiates inside the host's narrower WASI capability grants, that the
//! metadata probe reads the real tool rather than silently falling back, and
//! that `__config` injection delivers the operator's policy.
//!
//! This drives the component exactly as the daemon does. No live network.

#![cfg(feature = "plugins-wasm-cranelift")]

use std::fs;
use std::path::PathBuf;

use base64::Engine as _;
use solana_hash::Hash;
use solana_instruction::{AccountMeta, Instruction};
use solana_message::Message;
use solana_pubkey::Pubkey;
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

fn component() -> Option<PathBuf> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../target/wasm32-wasip2/release/warden_certify.wasm");
    p.exists().then_some(p)
}

fn pk(s: &str) -> Pubkey {
    let v = bs58::decode(s).into_vec().unwrap();
    Pubkey::new_from_array(v.as_slice().try_into().unwrap())
}

/// Build a base64 TransferChecked message, the way an agent would present one.
fn transfer_msg(dest: &str, amount: u64, extra: Option<Instruction>) -> String {
    let mut data = vec![12u8];
    data.extend_from_slice(&amount.to_le_bytes());
    data.push(6);
    let ix = Instruction {
        program_id: pk(SPL_TOKEN),
        accounts: vec![
            AccountMeta::new(Pubkey::new_from_array([1u8; 32]), false),
            AccountMeta::new_readonly(pk(USDC), false),
            AccountMeta::new(pk(dest), false),
            AccountMeta::new_readonly(Pubkey::new_from_array([4u8; 32]), true),
        ],
        data,
    };
    let mut ixs = vec![ix];
    if let Some(e) = extra {
        ixs.push(e);
    }
    let msg = Message::new_with_blockhash(
        &ixs,
        Some(&Pubkey::new_from_array([5u8; 32])),
        &Hash::new_from_array([7u8; 32]),
    );
    base64::engine::general_purpose::STANDARD.encode(bincode::serialize(&msg).unwrap())
}

fn seed(dir: &std::path::Path) -> bool {
    let Some(wasm) = component() else {
        return false;
    };
    let plugin_dir = dir.join("plugins").join("warden-certify");
    fs::create_dir_all(&plugin_dir).unwrap();
    fs::copy(&wasm, plugin_dir.join("warden-certify.wasm")).unwrap();
    fs::write(
        plugin_dir.join("manifest.toml"),
        "name = \"warden-certify\"\n\
         version = \"0.1.0\"\n\
         wasm_path = \"warden-certify.wasm\"\n\
         capabilities = [\"tool\"]\n\
         permissions = [\"config_read\"]\n",
    )
    .unwrap();

    fs::write(
        dir.join("config.toml"),
        format!(
            "schema_version = 3\n\n\
             [plugins]\n\
             enabled = true\n\
             auto_discover = true\n\
             plugins_dir = \"{}\"\n\n\
             [[plugins.entries]]\n\
             name = \"warden-certify\"\n\n\
             [plugins.entries.config]\n\
             program_allowlist = \"{SPL_TOKEN}\"\n\
             mint_allowlist = \"{USDC}\"\n\
             destination_allowlist = \"{PAYEE}\"\n\
             \"cap.{USDC}\" = \"100000000\"\n",
            dir.join("plugins").display().to_string().replace('\\', "\\\\")
        ),
    )
    .unwrap();
    true
}

struct Harness {
    plugin: zeroclaw_plugins::runtime::Plugin,
    section: std::collections::HashMap<String, String>,
}

async fn boot(dir: &std::path::Path) -> Harness {
    let config = Config::load_or_init().await.expect("load throwaway config");
    assert!(config.plugins.enabled);

    let plugins_dir = config.plugins.resolved_plugins_dir();
    let host = PluginHost::from_plugins_dir(&plugins_dir).expect("scan plugins dir");
    let details = host.tool_plugin_details();
    assert_eq!(details.len(), 1, "warden-certify discovered");
    let (manifest, wasm_path) = details[0];
    assert_eq!(manifest.name, "warden-certify");
    assert!(manifest.capabilities.contains(&PluginCapability::Tool));
    assert!(manifest.permissions.contains(&PluginPermission::ConfigRead));
    // The plugin must NOT have asked for network access.
    assert!(
        !manifest.permissions.contains(&PluginPermission::HttpClient),
        "certification is offline by design; http_client would be unjustified attack surface"
    );

    let section = config
        .plugins
        .entry_config(&manifest.name)
        .expect("policy section resolved")
        .clone();

    let scope = PluginInstanceScope::from_manifest(
        manifest,
        PluginCapability::Tool,
        manifest.name.clone(),
        manifest.permissions.iter().copied(),
    )
    .expect("manifest admits tool grants");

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
    .expect("instantiate component inside host WASI grants");

    let _ = dir;
    Harness { plugin, section }
}

fn args(msg_b64: &str, dest: &str, amount: &str) -> Vec<u8> {
    format!(
        r#"{{"message_base64":"{msg_b64}","mint":"{USDC}","destination":"{dest}","amount":"{amount}"}}"#
    )
    .into_bytes()
}

#[tokio::test]
async fn component_boundary_certifies_and_denies_through_the_real_host() {
    let _guard = ENV_LOCK.lock().await;
    let tmp = tempfile::tempdir().unwrap();
    if !seed(tmp.path()) {
        eprintln!("skipping: build the component first (cargo build --release --target wasm32-wasip2)");
        return;
    }

    // SAFETY: serialized by ENV_LOCK; restored below.
    let prev = std::env::var("ZEROCLAW_CONFIG_DIR").ok();
    unsafe { std::env::set_var("ZEROCLAW_CONFIG_DIR", tmp.path()) };

    let mut h = boot(tmp.path()).await;

    // The probe must read OUR metadata. If the WIT bindings mismatched, the
    // host would silently fall back to the manifest name and a generic
    // single-`input` schema -- a failure mode that is easy to miss.
    let meta = runtime::call_tool_metadata(&mut h.plugin)
        .await
        .expect("metadata probe");
    assert_eq!(
        meta.name, "certify_solana_transfer",
        "metadata probe fell back -- component/host WIT mismatch"
    );
    assert!(
        meta.parameters_schema.to_string().contains("message_base64"),
        "real schema forwarded to the model, not the fallback"
    );

    // 1. Honest transfer within policy -> certified.
    let ok = runtime::call_execute(
        &mut h.plugin,
        &args(&transfer_msg(PAYEE, 25_000_000, None), PAYEE, "25000000"),
        &h.section,
    )
    .await
    .expect("execute");
    assert!(ok.success, "expected certification, got {:?}", ok);
    assert!(ok.output.contains("CERTIFIED"));

    // 2. Bytes pay the attacker while the intent claims the allowed payee.
    let lie = runtime::call_execute(
        &mut h.plugin,
        &args(&transfer_msg(ATTACKER, 25_000_000, None), PAYEE, "25000000"),
        &h.section,
    )
    .await
    .expect("execute");
    assert!(!lie.success, "intent/bytes mismatch must deny");
    assert!(lie.output.contains("DENIED"));

    // 3. Honest but over the operator's cap.
    let over = runtime::call_execute(
        &mut h.plugin,
        &args(&transfer_msg(PAYEE, 500_000_000, None), PAYEE, "500000000"),
        &h.section,
    )
    .await
    .expect("execute");
    assert!(!over.success, "over-cap must deny even when honestly declared");

    // 4. A second transfer smuggled into the same message.
    let mut d = vec![12u8];
    d.extend_from_slice(&99_000_000u64.to_le_bytes());
    d.push(6);
    let smuggled = Instruction {
        program_id: pk(SPL_TOKEN),
        accounts: vec![
            AccountMeta::new(Pubkey::new_from_array([1u8; 32]), false),
            AccountMeta::new_readonly(pk(USDC), false),
            AccountMeta::new(pk(ATTACKER), false),
            AccountMeta::new_readonly(Pubkey::new_from_array([4u8; 32]), true),
        ],
        data: d,
    };
    let multi = runtime::call_execute(
        &mut h.plugin,
        &args(
            &transfer_msg(PAYEE, 1_000_000, Some(smuggled)),
            PAYEE,
            "1000000",
        ),
        &h.section,
    )
    .await
    .expect("execute");
    assert!(!multi.success, "smuggled second transfer must deny");

    // 5. The model cannot supply its own policy: the host strips any
    //    caller-supplied __config before injection. Here the model tries to
    //    hand itself a wide-open allowlist.
    let forged = format!(
        r#"{{"message_base64":"{}","mint":"{USDC}","destination":"{ATTACKER}","amount":"999000000",
            "__config":{{"program_allowlist":"{SPL_TOKEN}","mint_allowlist":"{USDC}",
            "destination_allowlist":"{ATTACKER}","cap.{USDC}":"999999999999"}}}}"#,
        transfer_msg(ATTACKER, 999_000_000, None)
    );
    let spoof = runtime::call_execute(&mut h.plugin, forged.as_bytes(), &h.section)
        .await
        .expect("execute");
    assert!(
        !spoof.success,
        "model-supplied __config must not override operator policy"
    );

    // SAFETY: serialized by ENV_LOCK.
    match prev {
        Some(v) => unsafe { std::env::set_var("ZEROCLAW_CONFIG_DIR", v) },
        None => unsafe { std::env::remove_var("ZEROCLAW_CONFIG_DIR") },
    }
}

/// An operator who installs the plugin but configures no policy must get an
/// agent that can certify nothing -- not one that certifies everything.
#[tokio::test]
async fn unconfigured_operator_is_fail_closed_through_the_host() {
    let _guard = ENV_LOCK.lock().await;
    let tmp = tempfile::tempdir().unwrap();
    if !seed(tmp.path()) {
        return;
    }
    // Strip the policy section, leaving the plugin installed but unconfigured.
    let cfg = tmp.path().join("config.toml");
    let text = fs::read_to_string(&cfg).unwrap();
    let cut = text.split("[plugins.entries.config]").next().unwrap().to_string();
    fs::write(&cfg, cut).unwrap();

    let prev = std::env::var("ZEROCLAW_CONFIG_DIR").ok();
    unsafe { std::env::set_var("ZEROCLAW_CONFIG_DIR", tmp.path()) };

    let mut h = boot(tmp.path()).await;
    let r = runtime::call_execute(
        &mut h.plugin,
        &args(&transfer_msg(PAYEE, 1, None), PAYEE, "1"),
        &h.section,
    )
    .await
    .expect("execute");

    match prev {
        Some(v) => unsafe { std::env::set_var("ZEROCLAW_CONFIG_DIR", v) },
        None => unsafe { std::env::remove_var("ZEROCLAW_CONFIG_DIR") },
    }

    assert!(!r.success, "unconfigured policy must deny, not allow");
}
