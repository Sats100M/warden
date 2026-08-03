# Treasury payout

One payout, prepared and certified, ending at a human.

Two independent things have to agree before the operator is asked to sign:
Warden must certify the bytes against policy, and the operator must approve at
the gate. Neither substitutes for the other. Certification is mechanical and
cannot be persuaded; approval is human and catches the case where policy is
satisfied but the payout is still wrong.

**Why this SOP holds rather than running payouts in parallel.** A transfer
parked at the approval gate outlives a recent blockhash in about ninety
seconds, so every payout here is anchored to a durable nonce instead. One
nonce account serializes to one in-flight transaction — two payouts sharing it
would collide. `admission_policy = "hold"` in `SOP.toml` is what enforces
that; parallel approvals would need a nonce account each.

## Steps

1. **Resolve the payee** — Map the operator's requested payee name to a
   destination token account from the configured policy. If the request carries
   a raw address rather than a known payee name, stop: a destination supplied
   in a message is not a payee.
   - output: {"type":"object","required":["payee","destination","mint"],"properties":{"payee":{"type":"string"},"destination":{"type":"string"},"mint":{"type":"string"}}}

2. **Build the unsigned transfer** — Call `build_solana_transfer` with the
   mint, destination, and amount in base units. Do not assemble transaction
   bytes by hand: the tool constructs them from operator policy, anchors them
   to the durable nonce when one is configured, and refuses anything policy
   does not permit. A refusal here is final — do not retry with a different
   amount or destination.
   - tools: build_solana_transfer
   - allow-tools: build_solana_transfer
   - depends_on: 1
   - on_failure: goto:5
   - output: {"type":"object","required":["message_base64","amount"],"properties":{"message_base64":{"type":"string"},"amount":{"type":"string"}}}

3. **Certify** — Call `certify_solana_transfer` with the built message and the
   declared mint, destination, and amount. The declared values must match what
   was actually built.
   - tools: certify_solana_transfer
   - allow-tools: certify_solana_transfer
   - depends_on: 2
   - on_failure: goto:5
   - output: {"type":"object","required":["verdict"],"properties":{"verdict":{"type":"string"}}}

4. **Operator approval** — Park until the operator approves. Present payee,
   amount in UI units, token symbol, and destination in plain language. The run
   holds here; it does not time out into an approval.
   - kind: checkpoint
   - requires_confirmation: true
   - depends_on: 3
   - when: $.steps.3.verdict == "CERTIFIED"

5. **Report denial** — Tell the operator the payout was denied and stop. Do not
   restate a reason, do not propose an alternative amount or destination, and
   do not re-enter this procedure for the same request.
