# Architecture

> **Status: research prototype.** M1–M4 and M5 are implemented, including the partition/merge schedule and Experiment 3. [PLAN.md](../PLAN.md) tracks what is done and what remains.

## 1. Goals and principles

- **Offline verification first.** A membership decision must be checkable from a certificate plus local state, with no CA, broker, or online lookup.
- **Fail secure.** A valid revocation overrides admission, including during merge. No “last writer wins.”
- **Small cryptographic surface.** Ed25519 via libsodium only. No custom primitives, encodings, or RNGs.
- **Explicit trust root.** Genesis public keys, provisioned out of band, anchor every chain of trust.
- **Deterministic experiments.** Faults are injected in our own transport wrapper with a seeded RNG, not with OS tools.
- **Swappable transport.** Protocol logic depends on an abstract `Transport`, not on ZeroMQ.
- **No consensus machinery.** Nodes converge on sets of verified certificates and revocations; the prototype does not implement a replicated log or BFT consensus.

## 2. Terminology

| Term | Meaning |
|---|---|
| Node / member | A device with an Ed25519 key pair that has been admitted to the network. |
| Identity | The node’s Ed25519 public key. |
| Genesis set | Public keys provisioned before deployment; the root of trust. |
| Member set `M` | Locally derived set: genesis keys plus subjects of verified certificates, excluding revoked keys. |
| Epoch | A monotonically increasing membership generation bound into signatures; not wall-clock time. |
| Threshold `t` | Minimum number of distinct member signatures required for admission or revocation. |
| Certificate | Evidence that `t` distinct known members approved `(subject_pubkey, epoch)`. |
| Revocation | Threshold-signed record that permanently rejects a subject key. |
| View | A node’s local certificate set, revocation set, and derived member set. |

## 3. Components

| Component | Responsibility |
|---|---|
| `Node` | Owns the key pair, member set, revocation set, threshold `t`, and local view. |
| `Identity` | Ed25519 key generation, loading, and public-key handling. |
| `Cert` | Certificate data model, canonical encoding, assembly, and structural validation. |
| `Revocation` | Revocation record model, canonical encoding, strict decoding, and assembly. |
| `Verifier` | Offline threshold verification of certificates and revocations against the genesis member set; returns typed accept/reject results and the valid shares. |
| `MembershipView` | Deterministic install-only view: verifies and merges certificates/revocations, computes revoked/member state, and exposes sorted state plus a BLAKE2b digest. |
| `JoinProtocol` | `JOIN_REQ → SHARE → CERT` exchange with timeouts and retries; the final `CERT` is ACKed and retransmitted to unacknowledged members with its own bounded retry budget. |
| `RevocationProtocol` | `REVOKE_REQ → REVOKE_SHARE → REVOCATION` exchange, ACKed broadcast, and bounded retransmission to unacknowledged members. |
| `RevocationCollector` | Initiator state machine for revocation: sends requests, retries on the injected clock, validates shares by signer and signature, assembles at `t`, verifies, and runs the ACKed `REVOCATION` delivery phase. |
| `MemberNode` | Genesis member loop: answers `JOIN_REQ`/`REVOKE_REQ`/`SYNC_REQ`, installs verified `CERT`/`REVOCATION` records into its `MembershipView`, ACKs installed or unchanged records to the sender, drops traffic from revoked senders, and signs revocation shares only for its provisioned distrust set. |
| `SyncProtocol` | Explicit pull-based anti-entropy: `request_sync()` sends a view digest; a member with a different digest replies with bounded stored records plus its own digest. |
| `Transport` | Abstract message transport: start/stop, send, receive with timeout, peer events. |
| `ZmqTransport` | ZeroMQ implementation: one bound ROUTER plus one DEALER per configured peer; brokerless. |
| `InMemoryTransport` | Loopback transport for unit tests. |
| `Provisioner` | `ztm_provision`: generates member/joiner key files and a line-based `network.conf`. |
| `ztm_node` | Process entry point: member loop until `SIGINT`/`SIGTERM`, or joiner loop that exits `0`/`1`. |
| `SystemClock` | App-only monotonic clock; protocol code still uses the injected `Clock`. |
| `FaultyTransport` | Decorator that injects loss, delay, jitter, and partitions deterministically. |
| Experiment harness | `ztm_experiment`: runs Experiments 1–3 in-process over `InMemoryHub` + `FaultyTransport` + `ManualClock`, derives node keys from the experiment seed, and writes per-trial/summary/matrix CSV plus a key=value config. |

## 4. Cryptographic building blocks

- **Key pairs:** Ed25519, generated with libsodium’s `crypto_sign_keypair` / `randombytes_buf`.
- **Signatures:** `crypto_sign_detached` and `crypto_sign_verify_detached` only.
- **Comparison and cleanup:** constant-time helpers from libsodium where applicable; `sodium_memzero` for secret material.
- **Canonical encoding:** fixed-width fields, little-endian `uint64` epoch, explicit version byte. Signed bytes never come from JSON, maps, or platform-dependent layouts.
- **Domain separation:** every signed payload starts with a distinct ASCII tag to prevent cross-protocol reuse:

| Payload | Signed bytes (conceptual) |
|---|---|
| Certificate share | `"ZTM-CERT-v1" || subject_pk[32] || epoch_le64` |
| Revocation share | `"ZTM-REVOKE-v1" || subject_pk[32]` |
| Join request self-signature | `"ZTM-JOIN-v1" || subject_pk[32] || epoch_le64` |

All signatures cover the subject key (and the epoch where one exists), so a share cannot be transplanted to another subject or epoch. A join request may be replayed safely: it only causes idempotent shares for the same payload.

## 5. Data model

### Certificate

| Field | Purpose |
|---|---|
| Version | Reject incompatible encodings. |
| Subject public key | The joining node’s identity. |
| Epoch | Membership generation being approved. |
| Signatures | List of `(signer_pubkey, Ed25519 signature)` entries. |

A certificate is **evidence of approval**, not a bearer token: it grants nothing without a verifier’s local member set. Certificates do not recursively prove that their signers are members; the verifier is constructed with the keys it may count (the genesis set in the current prototype).

### Revocation

| Field | Purpose |
|---|---|
| Version | `u8 = 1`; reject incompatible encodings. |
| Subject public key | The key being revoked. |
| Signatures | List of `(signer_pubkey, signature)` entries; requires `t` distinct valid signers. |

Wire format: `version u8 || subject[32] || sig_count u16 BE || count * (signer[32] || signature[64])`. There is no epoch and no reason field: revocation is permanent and monotone. The decoder is strict (empty input, wrong version, truncation, trailing bytes, and `sig_count > MAX_SIGS` checked before allocation) and returns typed errors instead of throwing.

In the prototype, revocation is permanent for the subject key: the key is rejected as a subject and excluded as a signer. Re-admission, if needed, uses a new key.

### Verification

`Verifier::verify_certificate` and `Verifier::verify_revocation` judge one record against the verifier’s known genesis set, in order:

1. **Reject oversized records.** More than `MAX_SIGS` signature entries is malformed input.
2. **Apply epoch policy.** Certificates with an epoch below `min_epoch` are rejected; revocations have no epoch.
3. **Verify signatures.** For each entry, verify the detached signature over the canonical payload. The subject’s own signature, unknown signers, and invalid signatures are ignored.
4. **Count distinct signers.** Insert valid signer keys into a set; duplicates never increase the count.
5. **Accept iff** the set size is at least `t`. The result also carries the valid `(signer, signature)` shares so callers can merge exactly what was verified.

The verifier never trusts a record because it looks well-formed, and it never applies revocations at install time. A forged “revocation” cannot be used to deny service because it must pass the same threshold check before it can be installed.

### Membership view

`MembershipView` is an install-only, deterministic view over verified records:

- `install_certificate` and `install_revocation` verify through the `Verifier`, then merge the valid shares as a per-key `signer -> signature` set union. Certificates are keyed by `(subject, epoch)`, revocations by subject. Installing the same record twice reports `unchanged` and does not alter the state.
- Install decisions depend only on the record’s own signatures. Revocations are applied when membership is computed, so install order cannot change the result (`Q3`).
- `is_revoked(key)` checks the stored revocation set.
- `is_member(subject)` is false when the subject is revoked; otherwise it is true iff some stored `(subject, epoch)` has at least `t` distinct signers that are not revoked. A signer revoked later stops counting retroactively (`Q4`).
- `certificates()` and `revocations()` return assembled records sorted by subject and epoch; `digest()` hashes the sorted stored state with BLAKE2b; `members()` returns the certificate-derived admitted subjects in sorted order.

### Membership closure

Genesis keys are the trust root and remain eligible signers without needing a certificate. The view’s `members()` is the certificate-derived admitted subset:

```
A = { subject | subject is not revoked
                and some stored (subject, epoch) has >= t distinct non-revoked signers }
```

A signer that is not known to the verifier does not count. This is why nodes exchange certificates on reconnect; a verifier that has never seen a member’s certificate cannot count that member. A revoked key is never re-admitted (`Q6`); recovery requires a new keypair and allowlist entry.

## 6. Join protocol

```mermaid
sequenceDiagram
    participant X as Joining node X
    participant M as Reachable members
    participant N as Other nodes

    X->>M: JOIN_REQ(subject_pk, epoch, credential, self-signature)
    M->>M: verify credential, policy, and self-signature
    M-->>X: SHARE(signature over ZTM-CERT-v1 || subject_pk || epoch)
    X->>X: assemble cert, deduplicate, require t distinct valid shares
    X->>N: CERT broadcast
    N->>N: verify offline, check revocation, install
    N-->>X: ACK(CERT, subject, epoch)
    X->>N: retransmit CERT only to members without ACK, within RetryPolicy budget
```

| Message | Direction | Content | Notes |
|---|---|---|---|
| `JOIN_REQ` | X → reachable members | Subject key, epoch, credential reference, self-signature | Members apply local policy before signing. |
| `SHARE` | Member → X | Signer key + signature over the certificate payload | Idempotent; a duplicate share is harmless. |
| `CERT` | X → all reachable nodes | Assembled certificate | Nodes verify independently and update their view. |
| `ACK` | Member → sender | Kind (`CERT`/`REVOCATION`), subject, epoch | Sent after the record verified (installed or unchanged). |
| `CERT_FWD` | Node → peers | Optional gossip of a verified certificate | Anti-entropy for eventual consistency. |

**Timeouts and retries.** Each request has a deadline, a bounded retry count, and jittered backoff. Shares are idempotent. If fewer than `t` valid distinct shares arrive before the deadline, admission fails or is deferred; a partial certificate is never treated as valid. Admission success (`joined`) still happens at `t` shares; after that the joiner runs a separate delivery phase with its own retry counter using the same `RetryPolicy` backoff, cap, and seeded jitter. `delivery_complete()` becomes true when every member has ACKed or the delivery budget is exhausted, and `delivery_exhausted()` distinguishes the two; no sends occur after completion. Exhausted delivery does not undo the join; pull-based sync can repair missing views later.

**Rejection rules.** Members refuse to sign if the credential is invalid, the request is malformed, the epoch is unacceptable, the subject is revoked, or local policy denies it. Signing is logged for audit.

**After admission.** The new certificate is added to the local view, the subject enters `M`, and the certificate is gossiped. Other nodes accept only after their own verification.

## 7. Revocation protocol

1. A member (or operator) decides that a key is compromised. In this prototype that decision is represented by a provisioned per-node distrust set; detecting compromise is out of scope.
2. A `RevocationCollector` sends `REVOKE_REQ(subject)` to every genesis member and retries on its injected clock with saturated backoff and seeded jitter, only to members from which it has no valid share.
3. A `MemberNode` answers a `REVOKE_REQ` with a `REVOKE_SHARE` only when the subject is in its distrust set. The reply goes to `envelope.from`; the request carries no evidence or reason field.
4. The collector accepts a share only when the subject matches, the signer is a known member, and the signature verifies over `"ZTM-REVOKE-v1" || subject[32]`; shares are stored by signer, so forged or duplicate entries cannot inflate the count. The subject's own share is ignored because `Verifier::verify_revocation` never counts it.
5. At `>= t` distinct valid shares the collector assembles the record, verifies it with `Verifier::verify_revocation`, and broadcasts `REVOCATION` to every member. After `done`, it runs a delivery phase with its own bounded retry counter and the same `RetryPolicy` backoff, cap, and seeded jitter, retransmitting only to members that have not ACKed. `delivery_complete()` means all members ACKed or the budget was exhausted (`delivery_exhausted()`); no sends occur after completion. Exhausted delivery does not undo the revocation; sync repairs missing views later.
6. Recipients verify independently, install it in their `MembershipView`, ACK installed or unchanged records to the sender, recompute membership, and drop subsequent messages whose `envelope.from` is revoked.

| Message | Layout |
|---|---|
| `REVOKE_REQ` (type 4) | `4 || subject[32]` (33 bytes) |
| `REVOKE_SHARE` (type 5) | `5 || subject[32] || signer[32] || signature[64]` (129 bytes) |
| `REVOCATION` (type 6) | `6 || encode(Revocation)` |
| `ACK` (type 8) | `8 || kind u8 (1 = CERT, 2 = REVOCATION) || subject[32] || epoch u64 BE` (42 bytes; epoch 0 for REVOCATION) |

The decoders are strict: empty input, unknown type, truncation, trailing bytes, wrong revocation version, `sig_count > MAX_SIGS`, unknown ACK kind, and a nonzero epoch on a revocation ACK return typed errors; signature-count bounds are checked before the signature array is allocated. `REVOCATION` reuses the dedicated revocation decoder.

`ACK` is unauthenticated like all `envelope.from` data. A sender accepts it only from a known member and only for the matching `(kind, subject, epoch)`; an invalid ACK is ignored, an installed or duplicate record is ACKed again, and a rejected record produces no ACK. A spoofed ACK can stop retransmission to one member at most, and sync still repairs the view. An ACK is 42 bytes, smaller than any CERT or REVOCATION, so it cannot amplify traffic.

Revocation requires the same threshold as admission. A minority smaller than `t` cannot revoke an honest node, and a revoked key cannot be resurrected by replaying an older certificate.

`envelope.from` is unauthenticated. Dropping messages from a revoked `from` is hygiene, not a trust boundary: certificate and revocation contents are judged only by their signatures. `MemberNode` also refuses to sign a `JOIN_REQ` for a revoked subject.

## 8. Partitions and merge

During a partition:

- Each side maintains its own view and may admit a node independently if it can collect `t` signatures from its reachable members.
- A side with fewer than `t` reachable members defers admission. It does not lower the threshold.
- Revocations created on one side apply only on that side until they propagate.

On reconnect, nodes run anti-entropy:

1. Exchange certificate and revocation sets (or digests followed by missing items).
2. Verify every received item independently; discard malformed or under-threshold items.
3. Install every verified record; install order does not affect the stored sets.
4. Recompute membership: apply revocations, then count non-revoked signers per stored certificate.
5. Recompute the admitted set `A` and any per-subject epoch high-water marks.

Merge is an idempotent set union with **revocation precedence**. It does not use wall-clock ordering. Given the same inputs, nodes converge on the same accepted sets.

**Explicit sync protocol.** `MemberNode::request_sync()` is the only trigger; protocol code has no sync timer. It sends `SYNC_REQ` carrying the sender's `MembershipView` BLAKE2b digest to every other genesis member (the `Verifier` member set minus self). A recipient answers only when `envelope.from` is a genesis member, is not revoked, and its digest differs. The reply is sent to `envelope.from` and contains stored revocations first, then certificates sorted by subject and epoch, followed by the responder's own `SYNC_REQ`. Equal digests produce no reply traffic. The requester installs the records through the normal verified-install path and the two sides converge; the trailing digest lets the requester answer back when the reply was capped.

| Message | Layout |
|---|---|
| `SYNC_REQ` (type 7) | `7 || digest[32]` (33 bytes) |

The decoder is strict: empty input, truncation, trailing bytes, and unknown types return typed errors.

**Sync limits.** Only the first `SYNC_REQ` from each sender in one `step()` batch is considered; duplicates are ignored. A reply carries at most 64 items (revocations first, then certificates), so state larger than the cap is not transferred in one exchange. A sender not in the genesis member set, or a revoked sender, gets no reply. `envelope.from` is unauthenticated, so a spoofed member identity can cause one bounded reply toward that member (reflection); closing that gap requires an authenticated transport. Real-process revocation tooling (a revoker role and periodic sync in the CLI) is out of scope for this milestone.

**Experiment 3 schedule.** Six genesis members (`n=6`, `t=3`) are split into a 3-member side A (members 0–2) and side B (members 3–5), with every endpoint of a side (members, joiner, revocation collector) listed in that side's partition group. Phase 1 runs `both_admit` (A admits Y, B admits Z) or `admit_vs_revoke` (A admits X while B distrusts and revokes X) until every action has finished and its final delivery is complete (all ACKed or the delivery budget exhausted); exhausted delivery is not a setup failure. The default phase-1 window is `--phase-horizon-ms 60000`. Phase 2 heals the partition, calls `request_sync()` on every member every `sync_interval_ms`, and records convergence time when all member digests match and the scenario's expected membership holds at every member. The exposure window is out of scope. `--dump-stuck` prints each member's digest prefix and the scenario subjects' member/revoked state for any trial that ends at the phase-2 horizon.

**Conflict policy.** Two certificates for different keys are different subjects; both can be valid. The protocol does not enforce one identity per physical device. If a certificate loses signatures because a signer was revoked, the subject may fall below `t`; this is fail-secure and is listed as an open policy question.

## 9. Transport

`Transport` exposes:

- `start()` / `stop()`
- `send(PeerId, bytes)`
- `receive(timeout)` returning `(PeerId, bytes)` or a timeout result
- peer up/down notifications

`ZmqTransport` uses ZeroMQ `ROUTER`/`DEALER` sockets with no broker. Each node binds one `ROUTER` and connects one `DEALER` per peer from a configured `PublicKey` -> endpoint table. The `DEALER` identity is the node's 32-byte `PublicKey`; inbound frames whose identity is not exactly 32 bytes are dropped. Message framing keeps the routing identity separate from the payload.

**ZeroMQ identity is a routing hint, not a cryptographic identity.** The Ed25519 public key is the identity; signatures are verified regardless of the transport-level peer ID.

The transport remembers at most 1024 distinct ROUTER identities for replies. A new identity beyond the cap is still delivered, but the node has no reply path to it; this bounds memory against identity-table flooding.

`InMemoryTransport` connects nodes in-process for fast deterministic unit tests.

## 10. FaultyTransport

`FaultNetwork` holds the shared fault config, partition, event log, and send sequence for one run; `FaultyTransport` is a per-endpoint decorator that applies them.

| Knob (`FaultConfig`) | Behavior |
|---|---|
| `seed` | Seeds the per-link RNG; the same seed and config reproduce the run. |
| `loss_permille` | Drop at send time with probability `loss_permille / 1000` (`0..1000`). |
| `delay_ms` | Base delivery delay in virtual time. |
| `jitter_ms` | Add an integer draw in `[0, jitter_ms]` to the delay. |

Design rules:

- **One RNG stream per directed link** `(from, to)`, seeded by splitmix64 over the global seed and both keys. Unrelated traffic cannot perturb a link’s sequence.
- **Fixed decision order** at send time: partition, then loss, then delay + jitter.
- **Integer draws only.** Loss (`% 1000`) and jitter (`% (jitter_ms + 1)`) never use `std::*_distribution`, so traces are identical across standard libraries.
- **Delay may reorder a link.** Delayed messages wait in the sending endpoint’s queue and are released in `(deliver_at, sequence)` order when that endpoint calls `try_receive()` or `flush()` after the clock advances.
- **Partitions are groups.** Nodes in different groups cannot exchange messages; nodes not listed form one implicit group. The experiment calls `set_partition()`/`heal()`; protocol code never changes a partition.
- **Event log** records `delivered`, `dropped_loss`, `dropped_partition`, and `delayed`, with time, endpoints, and payload size. `trace_digest()` hashes the canonical log with BLAKE2b (`crypto_generichash`).
- **No OS tools.** No `tc`, `netem`, or platform-specific shims.

A determinism test replays the same seed/config/message schedule and asserts identical `trace_digest()` values; a different seed must differ.

## 11. Concurrency and timing

- One event loop per node process; timers are driven by the transport poll timeout.
- Protocol state is owned by the node and mutated on its event loop, avoiding locks in the core logic.
- Timeouts use a monotonic clock; no protocol decision reads wall-clock time.
- `SystemClock` and the short event-loop sleep live only under `apps/`; `src/` and `include/` contain no wall-clock or thread calls.
- Experiments orchestrate processes from the harness and record the schedule, seed, and binary revision.

## 12. Proposed module layout

```
include/ztm/
├── crypto.hpp              # libsodium wrappers, never primitives
├── identity.hpp
├── cert.hpp
├── revocation.hpp
├── verifier.hpp
├── membership.hpp
├── node.hpp
├── protocol/
│   ├── messages.hpp        # wire structs + canonical encode/decode
│   ├── join.hpp
│   └── revocation.hpp
└── transport/
    ├── transport.hpp
    ├── zmq_transport.hpp
    ├── in_memory_transport.hpp
    ├── fault_network.hpp
    └── faulty_transport.hpp

src/                        # implementations
apps/                       # ztm_provision, ztm_node, SystemClock
tests/                      # Catch2 unit tests and tests/e2e.sh
experiments/                # experiment drivers and plotting scripts
results/                    # generated CSV/JSON/plots
```

## 13. Testing strategy

| Level | Scope | Examples |
|---|---|---|
| Unit | Crypto wrappers, encoders, verifier | sign/verify, tamper, duplicate signer, threshold boundary, replay/epoch, revocation precedence |
| Integration | 3–5 nodes over ZeroMQ | join happy path, member offline, retries, revocation propagation |
| Fault injection | Same integration setup through `FaultyTransport` | loss/delay/jitter, partition and merge, determinism replay |
| Experiments | Full runs with metrics | admission latency, attack success, convergence |

Every new function gets a test (see [AGENTS.md](../AGENTS.md)). Unit tests use `InMemoryTransport` and fake time; integration tests are allowed to use real sockets but must have bounded deadlines and deterministic seeds.

## 14. Failure modes and non-goals

- **No confidentiality.** Messages are signed, not encrypted; traffic analysis is out of scope.
- **No global consensus.** Nodes converge on sets, not on a single ordered history.
- **No trusted time.** Epoch freshness is local policy; delayed certificates cannot always be distinguished from fresh ones.
- **No attested hardware.** A valid certificate says `t` members approved a key, not that the device is healthy or uncompromised.
- **No single identity per device.** Enrollment policy, not the protocol, binds credentials to devices.
- **No revocation of the genesis root.** Genesis compromise is catastrophic and out of scope.
- **No protection against jamming or resource exhaustion.** Liveness under network-level DoS is not guaranteed.

## 15. References

- [README.md](../README.md) — project overview, build, experiments.
- [THREAT_MODEL.md](THREAT_MODEL.md) — assets, adversary, invariants, residual risks.
- [PLAN.md](../PLAN.md) — milestones, decision log, open questions.
