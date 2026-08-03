# Warden

**Fail-closed intent certification for self-hosted Solana agents.**

An AI agent that can move money reads untrusted text all day — chat messages,
memo fields, the names of tokens airdropped into its wallet, RPC responses.
Any of it can carry instructions. Warden makes that not matter: the model may
propose anything, but it can never grant itself permission.

Custody tier **T1** — the agent builds unsigned transactions and a human signs.
No keys held, no third-party trust, no network calls from the certifier.

---

## How it works

Before any transfer reaches a human to sign, it must pass two independent gates
implemented in compiled Rust inside a WASM sandbox:

**Gate 1 — bytes vs. the claim.** The model declares an intent (mint,
destination, amount). Warden independently decodes the serialized transaction
and compares. Catches a model that *says* "pay payroll 25" and *builds* "pay
Mallory 5,000".

**Gate 2 — claim vs. policy.** The declared intent is checked against a spend
cap, a mint allowlist, and a destination allowlist. Catches an *honest* model
that was genuinely persuaded. Honesty is not safety.

Gate 1 alone misses the persuaded model; gate 2 alone misses the lying one.

### Two components, split on purpose

| | `warden-build` | `warden-certify` |
|---|---|---|
| Job | constructs the transfer | decides whether it may be signed |
| Permissions | `http_client`, `config_read` | `config_read` only |
| Network | reads the nonce account | **none** |

The model names a payee and an amount; it never assembles transaction bytes.
`warden-build` does that from operator policy, and enforces the policy itself
before building — a tool that constructs a transfer it knows is disallowed and
leaves the rejection to a later stage is one missed call away from being the
vulnerability.

The split matters because `http_client` is all-or-nothing: the sandbox does not
bound where a granted plugin sends data. Keeping the network grant out of the
component that *decides* means the deciding code has no reach at all. Two
components rather than one is the whole point.

### Why the model can't route around it

ZeroClaw injects plugin config under a reserved `__config` key and **deletes any
caller-supplied `__config` before injection**. Spoofing is not discouraged, it
is structurally impossible. The policy never passes through the model's context.

There is a test for exactly this: the model hands itself a wide-open allowlist
naming an attacker as an approved destination with a cap of ~1e12, and the
transfer is denied.

---

## Layout

```
warden/
├── core/          decision logic — pure Rust, no wasm deps, natively testable
├── plugin/        warden-certify — verifies bytes against intent and policy
├── plugin-build/  warden-build   — constructs the transfer in the first place
├── e2e/           tests driving both components through the real ZeroClaw host
├── agent/
│   ├── skills/warden-treasury/     the payout workflow and its safety rules
│   └── sops/
│       ├── treasury-payout/        build → certify → human approval gate
│       └── daily-treasury-brief/   cron morning summary
├── web/           the landing page (Vite; `npm run dev` / `npm run build`)
└── dist/          assembled installable plugin directory
```

The split between `core/` and `plugin/` is deliberate. The component target
cannot run `cargo test` natively, so logic trapped in wit-bindgen glue is logic
you can only verify through a wasm host. `core/` has no wasm dependency and
carries every decision; the glue is kept too thin to be wrong.

---

## Setup

### Requirements

- **`rustc` 1.96.1 or newer.** ZeroClaw 0.8.4 requires it. This is not in the
  bounty brief and the build fails on a version error before anything else.
- The `wasm32-wasip2` target.
- A ZeroClaw checkout — the plugin host is **not** in the release binaries.

### 1. Build the host with a plugin backend

```bash
git clone https://github.com/zeroclaw-labs/zeroclaw
cd zeroclaw
cargo build --release --features plugins-wasm-cranelift
```

Without this, `zeroclaw plugin ...` is an unrecognized subcommand and installed
plugins are never discovered.

### 2. Build both components

```bash
rustup target add wasm32-wasip2
cd warden
cargo test                                            # 41 native tests
cargo build --release --target wasm32-wasip2 -p warden-certify
cargo build --release --target wasm32-wasip2 -p warden-build
```

Components land at `target/wasm32-wasip2/release/warden_{certify,build}.wasm`.
Note the underscore: cargo substitutes it for the hyphen in the crate name, and
each `dist/` directory expects the file renamed to match its manifest's
`wasm_path` (`warden-certify.wasm`, `warden-build.wasm`).

```bash
cp target/wasm32-wasip2/release/warden_certify.wasm dist/warden-certify/warden-certify.wasm
cp target/wasm32-wasip2/release/warden_build.wasm   dist/warden-build/warden-build.wasm
```

### 3. Install and enable

One tool per component, so these are two separate plugin directories — the
`tool-plugin` world exports a single `tool` interface and a toolbox is N
installs.

```bash
zeroclaw plugin install ./dist/warden-certify/
zeroclaw plugin install ./dist/warden-build/
zeroclaw config set plugins.enabled true
zeroclaw plugin list
```

### 4. Configure your policy

> **Plugin config values are encrypted secrets and refuse non-TTY input.**
> Scripted setup needs `--no-interactive`, or every command dies with
> `Secret input requires a terminal on stdin and stderr`.

```bash
P=plugins.entries.warden-certify.config
USDC=EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v

zeroclaw config set --no-interactive $P.program_allowlist \
  TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA
zeroclaw config set --no-interactive $P.mint_allowlist "$USDC"
zeroclaw config set --no-interactive $P.destination_allowlist <your-payee-ata>
zeroclaw config set --no-interactive $P.caps "$USDC:100000000"   # 100 USDC
```

The builder needs the **same** policy keys under its own section, plus three of
its own. Keep the shared keys in step: a mismatch means the builder emits
transfers the certifier rejects, which shows up as an agent that can never get
a payout approved.

```bash
B=plugins.entries.warden-build.config
# ...repeat the four policy keys above under $B, then:
zeroclaw config set --no-interactive $B.source_account <treasury-token-account>
zeroclaw config set --no-interactive $B.authority      <signing-authority>
zeroclaw config set --no-interactive $B.rpc_url        https://your-rpc-endpoint
```

#### Policy keys

| Key | Meaning |
|---|---|
| `program_allowlist` | Comma-separated base58 program ids. Any instruction to a program outside this list denies the whole message. |
| `mint_allowlist` | Comma-separated base58 mints the agent may move. |
| `destination_allowlist` | Comma-separated base58 **token accounts** that may receive funds. |
| `caps` | Comma-separated `<mint>:<base_units>` pairs, e.g. `EPjFWdd…:100000000`. Per-transaction ceiling. |
| `nonce_account` | Durable nonce account payouts must be anchored to. Setting it turns the requirement on. |
| `nonce_authority` | Authority for that nonce account. |

**Every key denies when absent.** An allowed mint absent from `caps` is
treated as unconfigured, not unlimited. An empty config certifies nothing.
Setting only one of the two nonce keys reads as "required but wrong", never as
"off" — a typo in a key name must not silently disable a control.

### Durable nonces, and why they matter here

A transfer parked at a human approval gate outlives a recent blockhash in about
ninety seconds. The operator comes back from lunch, approves, and signs a dead
transaction. That is the structural problem with approval-gated agent payments,
and durable nonces are the fix.

When `nonce_account` and `nonce_authority` are set, Warden requires
`AdvanceNonceAccount` as **instruction 0**, referencing exactly that account and
authority. Three things make this worth enforcing rather than trusting:

1. **Position is load-bearing.** The runtime only honours the advance at index
   0. Anywhere else it is a silent no-op — the transaction looks anchored,
   passes review, and expires anyway. `nonce_advance_after_the_transfer_is_denied`
   pins this.
2. **The account must be the operator's**, not one the model picked.
3. **One nonce account serializes to one in-flight transaction.** This is why
   `treasury-payout` uses `admission_policy = "hold"`. Parallel pending
   approvals would need a nonce account each.

The nonce account also locks ~0.0015 SOL of rent. Using durable nonces requires
adding the System program to `program_allowlist`.

### 5. Load the SOPs

```bash
zeroclaw config set --no-interactive sop.sops_dir ./agent/sops
zeroclaw sop validate treasury-payout
zeroclaw sop validate daily-treasury-brief
```

### 6. Verify it fails closed before trusting it

```bash
cargo test -p warden-e2e
```

This drives the component through the real plugin host, not a mock. It expects
a ZeroClaw checkout as a sibling directory:

```
<parent>/zeroclaw/       ZeroClaw source
<parent>/warden/e2e/     this crate
```

If any of these tests pass when they should deny, **do not point this at real
funds.**

---

## Tests

| Suite | Count | What it covers |
|---|---:|---|
| `warden-core` adversarial | 20 | Every documented attack shape, including 7 durable-nonce cases |
| `warden-core` build round-trip | 8 | Builder output is exactly what the certifier accepts |
| unit (nonce, rpc, shaping) | 13 | Account parsing, RPC response handling, context budget |
| `warden-e2e` host | 4 | Real host: boundary, `__config` injection, fail-closed default, full build→certify pipeline |

One e2e assertion exists purely to catch a silent failure: if the WIT bindings
mismatch, the host does **not** error — it registers the tool under the manifest
name with a generic fallback schema, and the model sees a useless tool that
looks loaded. The test pins `meta.name == "certify_solana_transfer"`.

---

## Design decisions worth knowing

**Bare SPL `Transfer` is refused.** Instruction 3 does not name the mint, so a
mint allowlist cannot bind to it offline — you would have to dereference the
source account against chain state, which a certifier cannot do and must never
assume. An allowlist that cannot see what it checks is not an allowlist, so
Warden requires `TransferChecked` rather than degrading.

**Exactly one value-moving instruction per message.** A legitimate transfer with
a second smuggled alongside is the highest-value payload available. Extras deny.

**Denials are uniform toward the model.** The operator gets the specific reason
in the structured log; the model gets one flat string. Telling an injected model
which check stopped it hands the attacker an oracle to iterate against.

**`amount` crosses the tool boundary as a string.** `u64` exceeds what JSON
numbers survive intact, and a silently rounded amount is exactly the bug this
exists to prevent.

**No `http_client` permission.** Certification is a pure function of bytes and
policy. The permission is all-or-nothing and the sandbox does not bound where a
granted plugin sends data, so not requesting it is a safety property.

---

## Threat model

Warden does **not** protect you from:

- **A compromised host.** Own the machine, own the policy. Warden defends the
  model boundary, not the OS.
- **A careless operator.** A cap set too high is enforced faithfully.
- **Signing itself.** At T1 a human signs; Warden cannot stop you signing
  something it denied.
- **Chain state at execution.** Certification is offline and structural. It
  reasons about instruction bytes, not about what an account will hold when the
  transaction lands.
- **A malicious skill.** Skills are model-visible text. Warden constrains what
  the model can get *signed*, not what it is told.

Third-party trust: **none**. No MCP server, no facilitator, no hosted policy
engine, no key custodian.

---

## Notes on the bounty brief

Verified by build against ZeroClaw master (WIT pinned at `f4789d9`):

- `solana-transaction` does **not** compile to `wasm32-wasip2`. Its
  wasm-bindgen glue is gated on `target_arch = "wasm32"` rather than
  `target_os`, so browser-only code compiles into a WASI build. No feature flag
  disables it. The brief states the modular crates "all compile clean".
- `solana-message` **does** compile with the `bincode` feature, so a component
  can deserialize real transaction bytes offline. You can decode and inspect
  transactions in wasm; you cannot sign them there — which is exactly the T1
  boundary.
- `plugins/redact-text` and `plugins/telegram`, cited as reference plugins, do
  not exist in the repository. The real material is
  `docs/book/src/plugins/writing-a-tool-plugin.md` and
  `crates/zeroclaw-plugins/tests/`.

---

## License

MIT.
