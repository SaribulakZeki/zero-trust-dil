# Threat Model

> **Status: authoritative for security scope.** The assumptions, out-of-scope items, and invariants below are part of the project definition. Do not change them without maintainer approval (see [AGENTS.md](../AGENTS.md)).

## 1. Scope

This document defines what the membership protocol is expected to protect in a disconnected, degraded, or contested network, and what it explicitly does not protect. The unit of protection is a **membership decision**: “key K is a legitimate member at epoch E.” The protocol provides threshold approval and offline verification of that decision; it does not protect the later content of application traffic.

## 2. Assets

1. **Membership integrity.** Only keys approved by at least `t` distinct members are treated as members.
2. **Verifiability.** Any node can check a certificate or revocation offline using its provisioned genesis set and locally known members/revocations.
3. **Revocation effectiveness.** A revoked key is rejected as a peer and is not counted as a signer, including after a partition merge.
4. **Admission liveness.** Legitimate nodes can still join while at least `t` members are reachable.
5. **Evaluation credibility.** Experiments are reproducible from a recorded seed and configuration.

## 3. Trust anchors and assumptions

- **A1 — Genesis trust root.** The public keys of the genesis members are provisioned out of band and are authentic.
- **A2 — Key custody.** An honest node’s private key is not extractable by the adversary.
- **A3 — Cryptography.** Ed25519 as implemented by libsodium is secure; signatures are unforgeable without the private key.
- **A4 — Enrollment credential.** A joining device can present an out-of-band credential or operator authorization that members check before signing. The certificate records threshold approval of a key; it does not prove that the device is uncompromised or healthy.
- **A5 — Known member set.** A verifier has a locally known member set anchored at genesis: genesis keys plus subjects of certificates it has already verified. Certificates do not carry a recursive proof of their signers’ membership.
- **A6 — Threshold parameters.** `n` is the number of members, `t` the approval threshold, and `f` the number of compromised members, with `1 <= t <= n`. The safety target is **`t > f`**.
- **A7 — No trusted clock.** Epoch is a membership generation, not wall-clock time. Nodes may have different local clocks.
- **A8 — Network.** Links can drop, delay, duplicate, and reorder messages. Partitions may last arbitrarily long, but the network is eventually connected again.

## 4. Adversary

The adversary is a Byzantine coalition that:

- controls up to **`f` member keys**, including their private keys, and may make those members sign arbitrary statements, stay silent, or equivocate;
- can generate unlimited fake identities and key pairs;
- can observe, inject, drop, delay, duplicate, and reorder messages;
- can create, extend, and heal network partitions;
- can replay old certificates, shares, and protocol messages;
- knows the public genesis set and all public protocol data.

The adversary cannot break Ed25519, extract keys from honest nodes, compromise genesis keys, or exploit physical side channels. Its goals are to get a fake key admitted, prevent a legitimate key from being admitted, get a revoked key accepted, or make nodes hold divergent membership views.

## 5. Threats and mitigations

| ID | Threat | Mitigation | Residual risk |
|---|---|---|---|
| T1 | **Unauthorized join.** A fake or compromised device obtains membership. | Genesis anchoring plus `t` distinct member signatures; members verify the enrollment credential before signing. | If `t` or more members are compromised or fooled, admission succeeds. `t <= f` is an expected break, demonstrated by experiment 2. |
| T2 | **Sybil attack.** One attacker presents many self-generated identities. | Identities are anchored to the genesis trust root; only known members count, and signatures are counted per distinct member key. Fake keys have no standing. | Fake keys can still send unauthenticated traffic; it will not verify. |
| T3 | **Compromised members.** Up to `f` members sign for an attacker or block progress. | Safety holds while `t > f`; `t` signatures cannot be produced by fewer than `t` colluders. | Liveness loss: `f` silent members can push the reachable count below `t`. |
| T4 | **Replay.** An old certificate or signature is reused in a new context. | Signed payloads bind the subject key **and** epoch with domain separation; verifiers keep a per-subject epoch high-water mark. | A valid certificate can still be replayed within its epoch window; freshness depends on local policy, not trusted time (A7). |
| T5 | **Forgery or tampering.** An attacker modifies a certificate, revocation, or message. | Every security-relevant field is covered by an Ed25519 signature; verification uses libsodium and rejects malformed input. | None beyond A2/A3. |
| T6 | **Duplicate-signer inflation.** The same member signature is counted twice to fake a quorum. | Signatures are collected in a set keyed by signer public key; one signer contributes at most one vote. Duplicate entries are rejected or deduplicated and never increase the count. | None if implemented correctly; covered by unit tests. |
| T7 | **Revocation bypass.** A revoked node continues to be trusted, or is re-admitted by a merge. | Revocation records require `t` distinct signatures; verifiers check them before trusting any peer or certificate; revocation wins over admission on merge. A revoked key is rejected as subject and not counted as signer. | Revocation propagation can lag during a partition; a node that has not received the record cannot apply it. Signer revocation may reduce the support of previously issued certificates (see §8). |
| T8 | **Partition / split-brain.** Each side makes conflicting membership decisions. | Each side may admit only with `t` signatures from its reachable members; on merge, certificates and revocations are exchanged, verified, and merged with revocation precedence. | Conflicting admissions of different keys are both threshold-valid; there is no global consensus on a single device identity. |
| T9 | **Packet loss, delay, jitter.** Join or revocation messages never complete. | Timeouts, bounded retries, idempotent shares/messages, and duplicate tolerance; behavior is measured under loss. | If fewer than `t` members are reachable before the deadline, admission is deferred or fails. |
| T10 | **Malformed or hostile input.** Parser crashes, resource exhaustion, or ambiguous encodings. | Strict canonical decoding with length/version checks and size limits; reject unknown fields; never sign unvalidated payloads. | Network-level resource exhaustion is out of scope (§7). |

### Required threat statements

- **Compromised nodes:** the system must stay correct as long as `t > f`. If `t <= f`, the adversary can collect `t` signatures and the security guarantee is void.
- **Sybil attack:** defended by genesis anchoring and per-distinct-member signature counting.
- **Replay attack:** defended by binding signatures to subject key + epoch, with a local freshness policy.
- **Partition, packet loss, delay:** treated as normal operating conditions, not exceptions.

## 6. Security invariants

1. **I1 — Threshold.** A certificate is accepted only if it contains at least `t` valid signatures from distinct known, non-revoked members over the exact canonical payload.
2. **I2 — No double counting.** A member key contributes at most one signature to a certificate or revocation record.
3. **I3 — Revocation precedence.** If a valid revocation exists for a subject key, no certificate for that key is accepted and no message from it is trusted, regardless of admission history or merge order.
4. **I4 — Offline soundness.** Given the same genesis set, member certificates, and revocation set, every node reaches the same verification result without contacting anyone.
5. **I5 — Fail secure.** Merge is order-independent for set membership: revocations are never removed by an admission, and old state never overrides new revocations.
6. **I6 — Compromise bound.** With at most `f < t` compromised members, no key lacking valid member approval can obtain a certificate.

## 7. Out of scope

Explicitly **not** defended against:

- **Physical key extraction.** An attacker with the device can read or copy the private key.
- **Side channels.** Timing, power, electromagnetic, cache, and other implementation side channels.
- **Denial of service by jamming.** Radio jamming, link flooding, and network-level resource exhaustion.
- **Compromise of the genesis keys.** If the provisioned trust root is compromised, all guarantees fail; this is catastrophic and outside the protocol.

Also out of scope: malware on an honest node, supply-chain compromise, traffic analysis, confidentiality of messages (they are signed, not encrypted), secure boot/attestation, and coercion of operators.

## 8. The `t` trade-off

Larger `t` means more colluders are needed to admit a fake key or revoke an honest one. It also means:

- more signatures and messages per admission;
- higher latency and a larger retry budget;
- a greater chance that too few members are reachable, especially in a partition.

Admission requires at least `t` reachable members. With `f` compromised or unreachable members, liveness generally requires `n - f >= t`. A partition side with fewer than `t` members must defer admission rather than weaken the threshold.

**Safety target:** `t > f`.

**Open design question:** quorum intersection. The stated correctness condition is `t > f`, but two independently formed quorums can conflict after a partition. Guaranteeing that any two quorums share an honest member requires a stronger condition (for example, a BFT-style `n >= 3f + 1` with `t = 2f + 1`). Whether the prototype enforces such a bound is tracked in [PLAN.md](../PLAN.md).

## 9. Residual risks and limitations

- **Membership view divergence.** Offline verification is only as good as the verifier’s local member and revocation state. A node that has not received a certificate or revocation cannot apply it.
- **Revocation propagation delay.** During a partition, one side may continue to trust a node the other side has revoked. Convergence happens only after the revocation record is exchanged and verified.
- **Signer revocation is retroactive at verification time.** A revoked key is not counted as a signer, so a previously issued certificate may drop below `t`. This is fail-secure but can de-admit nodes; the alternative policy is an open question.
- **No trusted time.** Epoch freshness is a local policy. A verifier cannot distinguish a delayed valid certificate from a fresh one beyond its stored high-water mark.
- **No single identity per device.** The protocol approves keys, not physical devices. A device with two keys has two identities unless enrollment policy binds one credential to one key.
- **No consensus or total order.** Nodes converge on sets of verified certificates/revocations, not on a single global log.
- **Compromised genesis keys** invalidate every guarantee.

## 10. Evaluation mapping

| Threat | Experiment |
|---|---|
| T1, T3, T6 | Experiment 2: attack success for `f = 0, 1, 2, …` and varying `t`; expect failure while `t > f`, break at `t <= f`. |
| T9 | Experiment 1: admission latency and failure rate at 0%, 10%, 30%, and 50% packet loss. |
| T7, T8 | Experiment 3: partition, independent admission, merge, and revoked-node rejection. |
| T2, T4, T5, T10 | Unit tests: Sybil/signature counting, replay/epoch, tampering, malformed encoding. |
