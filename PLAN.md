# PLAN.md — Milestones and Shared State

This file is the **single source of truth** for project progress. Work may move between models and sessions; if it is not checked here, it is not done.

## Status legend

- `[ ]` not started
- `[~]` in progress
- `[x]` done and verified
- `[!]` blocked (add the reason below the item)

## Current state

Update this section at the end of every session.

- Last session: 2026-12-18
- Done: M1 parts A and B are committed (`a021115`, `44639aa`), M2 is committed (`476a1e1`, `76dc3a2`), M3 parts A–C1 are committed (`5197df5`), M3 part C2a adds libzmq/cppzmq discovery and `ZmqTransport`, the framing fix (`ea03581`) rejects multipart identity forgery, and M3 part C2b (`5f3b345`) adds provisioning, the node CLI, and the multi-process e2e. M4 part A (`7c1a519`) adds `FaultNetwork`/`FaultyTransport` with deterministic per-link loss, delay, jitter, partitions, and a BLAKE2b trace digest. M4 part B (`23008e3`) adds `keypair_from_seed`, `apps/ztm_experiment.cpp` with Experiment 1, CSV/config artifacts, and `tests/exp_determinism.sh`. M4 part C (`31a9f35`) adds Experiment 2 (`exp2`): t in 1..n and f in 0..n, compromised/honest allowlist split, `exp2_matrix.csv`, `exp2.config`, deterministic reruns, and the 0% loss analytic boundary check in `tests/exp2_matrix.sh`. M5 part A (`d8dd277`) adds `Revocation` (canonical no-epoch encoding, strict decoding, shares, assembly), `Verifier::verify_revocation` plus the `too_many_members` config guard, and `MembershipView` (verified installs, set-union merge, revocation precedence, membership computation, sorted state, BLAKE2b digest), with `tests/revocation_test.cpp` and `tests/membership_test.cpp`. M5 part B1 (`4fd5eeb`) adds strict `REVOKE_REQ`/`REVOKE_SHARE`/`REVOCATION` messages, `RevocationCollector` (Joiner-style virtual-clock retries, share validation, threshold assembly, single broadcast), and rebuilds `MemberNode` on `MembershipView` with a provisioned distrust set, revoked-sender hygiene, and no `admitted_` map. M5 part B2 (`570e444`) adds type-7 `SYNC_REQ`, read-only `Verifier::members()`, explicit `MemberNode::request_sync()`, bounded deterministic replies (64 items, revocations then certificates), genesis-member/revoked-sender gating, and `tests/sync_test.cpp` for divergence, deduplication, caps, ordering, security, and 30% loss convergence. M5 part C (`0443b6f`) adds Experiment 3 (`exp3`) with a 3/3 partition, both_admit and admit_vs_revoke scenarios, heal-then-sync convergence, safety checks, `exp3_trials.csv`/`exp3_summary.csv`/`exp3.config`, `tests/partition_test.cpp`, and exp3 checks in `tests/exp_determinism.sh`. The ACK/retransmission fix adds type-8 `ACK` (42 bytes, strict decoding), member ACKs for installed/unchanged CERT and REVOCATION records, bounded delivery retransmission in `Joiner` and `RevocationCollector` with `acked_count()`/`delivery_complete()`/`delivery_exhausted()`, exp3 phase 1 waiting for finished actions plus delivery completion, optional `exp3 --dump-stuck`, and `tests/ack_test.cpp`. CTest passes 191/191; baseline exp1/exp2 artifacts are byte-identical before and after. M6 part A (`a2c1762`) adds `scripts/run_all.sh` (clean-tree guard, clean configure/build/ctest, final experiment runs into `docs/results/<commit>/`, `TRIALS_SCALE=small`, `RESULTS_ROOT`, and `SKIP_CLEAN_CHECK=1` for the test), `scripts/make_tables.sh` (deterministic awk/bash Markdown tables with commit/seed/trial header), and the `report_scripts` CTest. The final runs are committed at `15190e8`, generated tables at `da02bb4`, and the pre-ACK Experiment 3 reference at `7791514`, all under `docs/results/`. M6 part B (`2060a3e`) adds `docs/RESULTS.md` with the setup, copied tables, analysis, limitations, and interview notes, and updates `README.md` with a Results section, real commands, and a Limitations section; all reported numbers were checked against the result files. The Experiment 3 `--phase-horizon-ms` default is now `60000` (usage and docs updated); `exp3 --trials 500 --seed 1 --commit check --out /tmp/chk3` matches `/tmp/ph/exp3_summary.csv`, and the `a2c1762` results are superseded per the decision log. Final results were regenerated with code commit `aead6ab` and committed at `d915fed` under `docs/results/aead6ab/`; the superseded `docs/results/a2c1762/` folder was removed with `git rm -r` (history keeps it), and `docs/RESULTS.md`/`README.md` now refer to `aead6ab`. `tests/e2e.sh` now picks `BASE_PORT` in `20000-30000`, probes all five member ports plus the joiner port block for conflicts, and retries member startup up to `5` attempts on “Address already in use”; `e2e_join` passed `30/30` repeated runs on macOS. Linux build verification via Docker on Ubuntu 24.04 arm64 (`27e7d71`) passed `192/192` tests, and dependency discovery for libsodium, ZeroMQ, cppzmq, and Catch2 is verified on macOS arm64 and on Ubuntu 24.04 arm64. A fresh `git clone` reproduced the checked-in Experiment 1–3 CSVs byte for byte for the `aead6ab` results. CTest passes 192/192.
- In progress: M6 remaining — `v0.1` tag (manual). M4 remaining — JSON config artifacts and plotting script/report template; configs are key=value and Q9 resolves plots to Markdown tables.
- Next step: commit this documentation/evidence update and create the `v0.1` tag.
- Open decisions / gotchas: node address is the `PublicKey`; transport peers are unauthenticated and trust comes only from signatures; members sign only allowlisted subjects; admitted nodes are recorded but never become signers (the signer set stays the genesis members). Q1, Q3, Q4 and Q6 are resolved for the prototype (see the decision log); Q2, Q5 and Q9 remain open; Q7 is partially resolved; Q8 is resolved. `MembershipView::members()` is certificate-derived: genesis keys stay trust anchors but are not listed without a qualifying certificate. `RetryPolicy` requires `max_timeout_ms >= initial_timeout_ms`. `SystemClock` lives only under `apps/`; `src/` and `include/` contain no wall-clock or thread calls. `ZmqTransport` remembers at most 1024 ROUTER identities, so a new identity beyond the cap can send but gets no reply path. Delayed fault messages wait in the sending endpoint's queue and only release when that endpoint calls `try_receive()`/`flush()`; the experiment flushes every endpoint each tick. Experiments derive node keys with `crypto_generichash` over `(tag, experiment seed, trial, role, index)` and use `FaultNetwork` seed `S + trial`. `MemberNode` signs revocation shares only for its provisioned distrust set; dropping envelopes whose `from` is revoked is hygiene, not a security boundary, because `from` is unauthenticated. `Joiner` and `RevocationCollector` broadcast their final CERT/REVOCATION, then retransmit only to members that have not ACKed using the same `RetryPolicy` with a separate delivery retry counter; delivery completes when all members ACK or the budget is exhausted. Exhausted delivery is not a join/revocation failure; sync repairs any remaining gap. `ACK` is unauthenticated and accepted only from known members for the matching (kind, subject, epoch), so a spoofed ACK can stop retransmission to one member at most. Sync replies are capped at 64 items and only the first request per sender per `step()` batch is answered; a spoofed `envelope.from` can cause one bounded reflection reply. M5 part A is committed at `d8dd277`; M5 part B1 is committed at `4fd5eeb`; M5 part B2 is committed at `570e444`; M5 part C is committed at `0443b6f`; the ACK/retransmission fix is committed at `8a206ef`; M6 part A is committed at `a2c1762`; final results, tables, and the pre-ACK reference are committed at `15190e8`, `da02bb4`, and `7791514`; M6 part B is committed at `2060a3e`; the Experiment 3 phase-horizon default fix is committed at `aead6ab`; regenerated results are committed at `d915fed`; the `aead6ab` documentation update is committed at `6fd331d`; the e2e port-collision fix is committed at `d5c9c22`; the Dockerfile/Linux verification is committed at `27e7d71`; this M1/M6 tick and evidence update is uncommitted. Linux was verified only on arm64; x86 is untested. `scripts/run_all.sh` refuses a dirty tree unless `SKIP_CLEAN_CHECK=1` (test only), uses `TRIALS_SCALE=small` to divide trials by 20, and `RESULTS_ROOT` to override the default `docs/results`; it writes `exp1`/`exp2`/`exp3` under `<RESULTS_ROOT>/<short-commit>/`. `scripts/make_tables.sh` reads the CSVs and `.config` files and writes byte-identical `tables.md` with no plotting dependency. Experiment 3 runs only in-process and requires `--members 6 --threshold 3`; each side has exactly `t` members, and every side endpoint (members, joiner, collector) must be listed in its partition group. Phase 1 ends only when every action has finished and its delivery is complete (all ACKed or exhausted). Loss 300 can leave a side at `setup_failed` when an action fails or its delivery is still incomplete at `phase_horizon_ms`; that is reported, not hidden, and `--dump-stuck` prints member digests plus scenario subject membership/revocation for `horizon` trials. Convergence is measured only after `heal()`, with `request_sync` driven every `sync_interval_ms`; the exposure window is out of scope.
- How to verify: `cmake -S . -B build && cmake --build build && ctest --test-dir build --output-on-failure` (expect 192/192 passing).

## Milestones

### M0 — Documentation skeleton

- [x] `README.md` — overview, build, experiments, structure
- [x] `docs/THREAT_MODEL.md` — assets, adversary, out-of-scope, invariants, trade-off
- [x] `docs/ARCHITECTURE.md` — components, formats, protocols, fault injection
- [x] `PLAN.md` — milestones, decisions, open questions
- [x] `AGENTS.md` — rules for coding agents
- [x] No source files added

**Acceptance:** scope and threat model are explicit; architecture and milestones are reviewable.

### M1 — Project skeleton, CMake, dependencies, Node + keypair

- [x] CMake project targeting C++17, warnings enabled
- [x] Dependency discovery: libsodium, ZeroMQ, cppzmq, Catch2 (pinned fetch) — discovered/fetched by CMake and verified on macOS arm64 and on Ubuntu 24.04 arm64 in Docker
- [x] Repository hygiene: `.gitignore`, build/ and results/ excluded
- [x] Toolchain smoke test: `sodium_init()` passes under CTest
- [x] `Node` owns an Ed25519 keypair; identity is the public key
- [x] Thin crypto wrapper over libsodium with typed errors
- [x] Unit tests: keygen, sign/verify, tampered message, wrong key
- [x] Builds cleanly on macOS arm64 and Linux — macOS arm64 and Ubuntu 24.04 arm64 in Docker verified

**Acceptance:** fresh configure + build succeeds; `ctest` is green; no cryptographic primitive is implemented by hand.

### M2 — Certificate and offline verification

- [x] Canonical wire format: version, subject key, epoch, signature list
- [x] Domain-separated signed payload; strict decoder with bounds checks
- [x] Certificate assembly from shares
- [x] `Verifier::verify_certificate` with typed accept/reject results
- [x] Distinct-signer set; duplicate entries never inflate the count
- [x] Reject unknown signers, insufficient signatures, malformed input
- [x] Epoch high-water mark and replay tests — fixed `min_epoch` enforcement; advancement deferred to M5 (Q1)
- [x] Unit tests for every verifier branch

**Acceptance:** a certificate with `t` distinct valid signatures is accepted; `t-1`, duplicate signers, tampered bytes, replayed epochs, and unknown signers are rejected.

### M3 — Join protocol over local ZeroMQ

- [x] `JOIN_REQ`, `SHARE`, and `CERT` messages with canonical encoding
- [x] `Transport` interface + `ZmqTransport` (ROUTER/DEALER, no broker) — real-socket tests and a multi-process e2e
- [x] `InMemoryTransport` for fast tests
- [x] Join state machine (`MemberNode`/`Joiner`) over `InMemoryTransport`
- [x] Node CLI: role, key file, network file, optional listen address
- [x] Timeouts, bounded retries, jittered backoff, idempotent shares
- [x] 3–5 node processes join a legitimate node end to end
- [x] Integration test: happy path, one member offline, and below-threshold failure

**Acceptance:** a new node joins a local 5-node network with `t=3`; logs show `t` distinct shares and a verified certificate on every node.

### M4 — FaultyTransport and experiments

- [x] `FaultyTransport` decorator: loss, delay, jitter, partition sets
- [x] Seeded per-link RNG; fixed fault-decision order
- [x] Event log (drop/deliver/partition) for audit
- [x] Determinism test: same seed/config ⇒ identical trace
- [x] Experiment 1: admission latency vs 0/10/30/50% loss
- [x] Experiment 2: attack success vs `f` and `t` (show break at `t <= f`)
- [ ] CSV + JSON config artifacts; results summary checked in
- [ ] Plotting script and report template

**Acceptance:** rerunning an experiment with the same seed produces identical results; tables/plots show the expected `t > f` boundary.

### M5 — Revocation and partition merge

- [x] Revocation record: encode, sign shares, assemble, verify
- [x] `REVOKE_REQ` → `SHARE` → `REVOCATION` flow
- [x] Revoked key rejected as subject and excluded as signer
- [x] Revocation checked before trusting any peer message
- [x] Partition schedule: independent admission on each side
- [x] Merge: exchange certs/revocations, verify, install, recompute member set
- [x] Revocation precedence test, including merge-order independence
- [x] Experiment 3: partition/merge behavior and convergence

**Acceptance:** after merge, all reachable nodes reject the revoked key and converge on the same membership view; revocation wins regardless of arrival order.

### M6 — Results write-up and README polish

- [x] Final experiment runs with recorded commit hash, seed, and config
- [x] Results tables for all three experiments (no plots; Q9 resolved to Markdown tables)
- [x] Analysis: where the system breaks (`t <= f`), liveness limits, partition behavior
- [x] README updated with real commands, measured numbers, and limitations
- [x] Reproduce-from-scratch check on a clean machine
- [ ] `v0.1` tag or equivalent milestone marker

**Acceptance:** a reader can clone, build, and reproduce every reported number using the documented commands and seeds.

## Cross-cutting tasks

- [ ] CI on macOS and Linux (optional, after M3)
- [ ] Keep README/ARCHITECTURE in sync with implementation
- [ ] Record every experiment as `(commit, seed, config, result file)`
- [ ] No hidden defaults: every protocol parameter is visible in config/logs

## Decision log

| Date | Decision | Rationale |
|---|---|---|
| 2026-11-15 | Documentation skeleton before code | Align on threat model and interfaces while changes are cheap |
| 2026-11-15 | C++17 + CMake | Required target; broad toolchain support |
| 2026-11-15 | libsodium is the only crypto dependency | Avoid custom primitives and API sprawl |
| 2026-11-15 | Brokerless ZeroMQ behind `Transport` | Simple multi-process experiments; transport can be swapped |
| 2026-11-15 | Catch2 for tests | Lightweight unit tests with a clean assertion model |
| 2026-11-15 | Fault injection in-process, not OS tools | Identical behavior on macOS and Linux; seeded reproducibility |
| 2026-11-15 | Revocation wins over admission | Fail-secure requirement; merge order must not matter |
| 2026-11-15 | Safety target is `t > f` | Stated project requirement; stronger quorum conditions are an open question |
| 2026-11-23 | Pin Catch2 to v3.7.1 via FetchContent | Stable Catch2 v3 release with no system dependency |
| 2026-11-28 | Return `SignResult`/`VerifyResult` with `CryptoError`; throw only on fatal init/keygen failure | Expected verification failures stay value-based; fatal library failures still fail loudly |
| 2026-11-28 | M2 epoch is a single `uint64_t` field inside the signed payload; who may advance it is deferred to M5 (Q1 stays open for that part) | Keep the M2 wire format minimal; epoch advancement needs merge semantics |
| 2026-11-28 | M2 verifier only checks `t` distinct valid signatures from known members; enrollment credentials are deferred to M3 (Q2 stays open) | Separate the cryptographic membership proof from enrollment policy |
| 2026-11-28 | Construct the verifier through `Verifier::create()` returning `VerifierCreateResult` | Typed construction errors without throwing from a constructor |
| 2026-11-28 | M3 node address = its `PublicKey`; mapping to network addresses lives inside `ZmqTransport` (M3 part C) | Keeps protocol and in-memory transport free of routing details |
| 2026-11-28 | M3 messages are unauthenticated at the transport level; `SHARE` carries its own signature, and the final `CERT` is verified by `Verifier`. Enrollment credentials (Q2) stay deferred | The transport is a delivery mechanism; trust comes only from Ed25519 signatures |
| 2026-11-28 | M3 members sign a `JOIN_REQ` only if the subject is in a provisioned allowlist; this is a temporary stand-in for enrollment credentials (Q2 stays open) | Keeps admission policy explicit and swappable without touching the signature check |
| 2026-11-28 | M3 admitted nodes are recorded but do not become signers; the signer set stays the genesis members. Whether admitted nodes may sign is deferred (affects trust growth) | Avoids silently widening the trust root before the membership-closure question (Q3) is settled |
| 2026-11-28 | `Joiner` validates its threshold in the constructor and throws `std::invalid_argument`; invalid threshold is a configuration error, unlike runtime certificate rejection | Fails fast at startup instead of carrying a permanently unusable joiner |
| 2026-11-28 | Protocol timers use an injected virtual clock (`Clock` interface); no wall-clock calls in protocol code. Closes Q8 for protocol logic; `FaultyTransport` follows the same clock | Deterministic tests and identical schedules on every platform |
| 2026-11-28 | Retry parameters live in an explicit `RetryPolicy` struct with no hidden defaults in protocol code (partially answers Q7; concrete default values are chosen in config) | Callers must state their timing policy; experiments stay reproducible |
| 2026-11-29 | `ZmqTransport`: every node binds one ROUTER and connects one DEALER per peer in a configured peer table (`PublicKey` -> endpoint); no broker; the DEALER identity is the node's `PublicKey`. Peers remain unauthenticated; trust comes only from signatures | Keeps routing local and explicit while preserving signature-based trust |
| 2026-11-29 | `RetryPolicy` gets a `max_timeout_ms` cap so backoff cannot overflow; multiplication saturates instead of wrapping | Bounded, reproducible retry schedules even with hostile config values |
| 2026-11-29 | Real-process runs use a `SystemClock` that lives only under `apps/`; `src/` and `include/` stay free of wall-clock calls | Keeps protocol logic deterministic and testable while still allowing a real event loop |
| 2026-11-29 | `MemberNode` answers a `JOIN_REQ` only when `envelope.from == request.subject`, so the reply cannot be redirected to a third party | Prevents a sender from making a member sign for one key and deliver the share to another |
| 2026-11-29 | `ZmqTransport` keeps at most 1024 seen ROUTER identities; beyond that, new identities can send but get no reply path (documented limitation) | Bounds memory against identity-table flooding while preserving inbound delivery |
| 2026-12-03 | `FaultyTransport` decides loss/delay/partition at send time, using a per-link RNG (`std::mt19937_64`) seeded by splitmix64 over (global seed, from key, to key). Loss and jitter use integer draws (permille / ms), never `std::*_distribution`, so traces are identical across standard libraries | A reproducible fault schedule that does not depend on the standard library's distribution implementation |
| 2026-12-03 | Delay jitter may reorder messages on a link; the protocol must tolerate reordering. Delayed messages are released in `(deliver_at, sequence number)` order | Real networks reorder; a deterministic release order keeps traces auditable without pretending messages arrive in send order |
| 2026-12-03 | A partition is a list of node groups; nodes in different groups cannot exchange messages, nodes not listed form one extra group. The partition can be changed or healed at any time by the experiment, not by protocol code | Keeps partition control outside protocol logic so experiments can script it while the protocol stays unchanged |
| 2026-12-04 | AGENTS.md records one sanctioned exception to the libsodium rule: splitmix64 seed mixing in `FaultNetwork` for non-cryptographic simulation seeding. Keys, nonces, and security-relevant values still come from libsodium | Keeps the crypto rule honest without treating the simulation RNG as cryptography |
| 2026-12-04 | Experiments run in-process: `InMemoryHub` + `FaultyTransport` + `ManualClock`, never ZeroMQ or real time. Node keys are derived deterministically from (experiment seed, trial, role, index) so traces are reproducible | The same seed reproduces the full run without OS scheduling or sockets |
| 2026-12-04 | Statistics use integer arithmetic only (median, p95, mean in ms), so CSV output is byte-identical across platforms | Reproducibility checks can compare bytes instead of formatted floating point |
| 2026-12-04 | Experiment 2 models compromised members as ordinary `MemberNode`s whose allowlist holds only the attacker subject; honest members' allowlist holds only the legitimate subject. No protocol code changes. Attack success = attacker `Joiner` reaches joined; legit success = legitimate `Joiner` reaches joined | Exercises the existing admission path instead of adding an attack-only code path |
| 2026-12-04 | Expected analytic result at 0% loss: attacker succeeds iff `f >= t`; legit node succeeds iff `n - f >= t`; both properties hold for `f < t <= n - f` (`n > 2f`). Tests enforce these | Makes the `t > f` boundary executable and catches regressions in the experiment model |
| 2026-12-04 | Revocation records carry no epoch; revocation is permanent. Revoked sets only grow, so merging is a set union and arrival order cannot matter (Q1) | A permanent revocation is monotone, which makes the view a pure function of the installed sets |
| 2026-12-04 | A revoked signer's signatures stop counting toward certificates when the membership view is computed (retroactive, fail-secure). Admitted nodes never sign, so there is no cascade; only genesis signers matter (Q4) | Fail-secure is the stated requirement, and the signer set is still the genesis set |
| 2026-12-04 | A revoked key is never re-admitted; a node needs a new keypair and allowlist entry (Q6) | Keeps revocation monotone and avoids a re-admission epoch that could resurrect a compromised key |
| 2026-12-04 | Certificates and revocations are judged at install time only by their own signatures (`>= t` distinct valid genesis signatures, subject's own signature excluded); revocations are applied only when computing `is_member`. This keeps the view a pure function of the installed sets (Q3) | Install order cannot change a decision, and membership is recomputed from the same stored sets on every query |
| 2026-12-04 | Out of scope: how honest members decide a node is compromised (provisioned distrust list in M5b). Revoked signers may still help revoke others; safety rests on `t > f` | Separates detection policy from the revocation record and keeps the current milestone scoped |
| 2026-12-04 | Each `MemberNode` has a provisioned distrust set (stand-in for compromise detection, out of scope); it signs a revocation share only for subjects in that set, regardless of whether the subject is already revoked | Keeps detection policy explicit and separate from the revocation record |
| 2026-12-04 | `MemberNode` drops every message whose `envelope.from` is revoked and never answers a `JOIN_REQ` for a revoked subject. `envelope.from` is unauthenticated, so this is hygiene, not a security boundary; certificate and revocation contents are judged only by their signatures | Prevents obvious post-revocation work without pretending the transport identity is authenticated |
| 2026-12-04 | `MemberNode` stores admitted certificates and revocations only inside `MembershipView` (the `admitted_` map is removed) | One deterministic state source avoids divergence between the view and the node |
| 2026-12-04 | State sync is pull-based anti-entropy driven by explicit calls (`MemberNode::request_sync`); no timers in protocol code. `SYNC_REQ` carries the sender's `MembershipView` digest; on mismatch the responder sends its stored revocations, then its certificates, as ordinary `REVOCATION`/`CERT` messages plus its own `SYNC_REQ`, so both sides converge; equal digests produce no traffic | Makes convergence an explicit driver decision and keeps protocol code free of wall-clock scheduling |
| 2026-12-04 | Sync replies are bounded: the first `SYNC_REQ` of each sender in one `step()` batch is answered, the rest are ignored; at most 64 items per reply, in deterministic order (revocations first, then certificates sorted by subject, epoch). State beyond the cap is not transferred in one exchange (documented limitation) | Bounds reply amplification and makes multi-item replies deterministic |
| 2026-12-04 | `SYNC_REQ` is answered only for senders in the genesis member set and never for revoked senders. `envelope.from` is unauthenticated, so a spoofed member identity can cause one bounded reply toward that member (reflection); fixing it needs an authenticated transport (future work) | Rejects unknown and revoked senders while documenting the residual reflection risk honestly |
| 2026-12-04 | Real-process revocation tooling (a revoker role in `ztm_node`, periodic sync in the CLI) is out of scope; revocation and sync are exercised in-process by tests and experiments | Keeps the milestone scoped to protocol behavior that the deterministic test harness can verify |
| 2026-12-04 | Experiment 3 uses n=6, t=3 split into two groups of 3 (members 0-2 = side A, 3-5 = side B) so both sides can act independently; every endpoint of a side (members, the joiner, the revocation collector) is listed in that side's partition group. Scenarios: both_admit (A admits Y, B admits Z) and admit_vs_revoke (A admits X; B members all distrust X and revoke it) | Both sides need their own quorum, so each side must contain at least `t` members and all of its traffic endpoints |
| 2026-12-04 | Convergence time = virtual ms from heal() until every member's digest() is equal AND the scenario's expected membership holds at every member. After heal the driver calls request_sync on every member every sync_interval_ms; no sync runs while partitioned | Makes the measured quantity explicit and keeps convergence driven by the experiment, not protocol timers |
| 2026-12-04 | Experiment 3 measures convergence and final-state safety only; the exposure window (time a revoked node is trusted by some members) is out of scope and listed as a limitation | The harness can prove eventual convergence and final-state safety, not the duration of a partition-induced trust gap |
| 2026-12-17 | The final CERT and REVOCATION broadcasts are acknowledged: a member replies ACK to the sender after the record verified (installed or already present). The sender retransmits only to members that have not ACKed, using the same RetryPolicy (separate retry counter, same backoff, cap and jitter) until all ACKed or the budget is exhausted. Join and revocation success (joined/done) still happens at t shares and is unchanged | Bounded retransmission recovers lost final records without changing threshold semantics or unbounded traffic |
| 2026-12-17 | ACK is unauthenticated like all envelope.from data: accepted only from known members and only for the matching (kind, subject, epoch). A spoofed ACK can stop retransmission to one member at most; pull-based sync still repairs it. An ACK (42 bytes) is smaller than any CERT or REVOCATION, so there is no amplification | Keeps the trust model consistent with the unauthenticated transport and bounds the impact of a forged ACK |
| 2026-12-17 | Experiment 3 phase 1 ends only when every action has finished AND its delivery is complete (all ACKed or exhausted). Exhausted delivery is not setup_failed; sync after heal is the safety net | Exercises delivery completion on both sides of a partition without turning an unreachable side into a setup failure |
| 2026-12-18 | Q9 resolved: results are checked-in CSV plus Markdown tables generated from them by a dependency-free script (awk/bash). No plotting dependency. Final results live under docs/results/<commit>/; results/ stays git-ignored as scratch space | Keeps results reproducible with only the existing toolchain and avoids a plotting dependency |
| 2026-12-18 | Final runs happen only on a clean working tree; the recorded commit is the code commit. The commit that adds the result files is a separate, later commit | Ensures the recorded commit exactly matches the code that produced the results |
| 2026-12-18 | Experiment 3 phase-1 window default raised to 60000 ms. With ACK delivery the 20000 ms window cut off late deliveries and counted them as setup_failed (45/43 of 500 at 30% loss, versus 29/27 with a 60000 ms window and the same seed). This was an experiment-parameter issue, not a protocol issue; results from commit a2c1762 are superseded | A phase-1 window shorter than the bounded ACK delivery budget misclassified late delivery as setup failure |
| 2026-12-18 | Add a Dockerfile on Ubuntu 24.04 arm64 to verify Linux dependency discovery, build, and the full test suite; 192/192 tests passed on Linux. Only arm64 was verified; x86 was not tested | Verifies the Linux build without adding project dependencies or requiring host setup |
| 2026-12-18 | `tests/e2e.sh` selects `BASE_PORT` in `20000-30000`, probes the five member ports plus the joiner port block before use, and retries startup up to `5` attempts on “Address already in use” | Keeps e2e ports below Linux/macOS ephemeral ranges and prevents port-collision flakes; `e2e_join` passed `30/30` repeats on macOS |

New decisions are appended here in the same commit as the change they describe.

## Open questions

| # | Question | Impact | Status |
|---|---|---|---|
| Q1 | What exactly is an epoch: global generation, per-subject generation, or both? Who may advance it? | Replay/freshness semantics, merge ordering | Resolved for the prototype — revocation records carry no epoch and revoked sets only grow; see decision log 2026-12-04 (Q1) |
| Q2 | What does the enrollment credential consist of (provisioned allowlist, operator signature, pre-shared secret)? | Real Sybil resistance beyond threshold signing | Open |
| Q3 | How do nodes converge on the member set after long partitions and membership churn? | Offline verification completeness | Resolved for the prototype — the view is a pure function of installed sets; install order cannot change membership; see decision log 2026-12-04 (Q3) |
| Q4 | Should signer revocation retroactively invalidate certificates, or only prevent future signatures? | Fail-secure vs availability; cascading de-admission | Resolved for the prototype — signer revocation is retroactive at membership computation, fail-secure; see decision log 2026-12-04 (Q4) |
| Q5 | Is `t > f` sufficient, or must `n` and `t` satisfy a quorum-intersection bound such as `n >= 3f + 1`, `t = 2f + 1`? | Conflict analysis across partitions | Open |
| Q6 | Can a revoked key be re-admitted (new key vs. explicit re-admission epoch)? | Revocation-policy simplicity | Resolved for the prototype — a revoked key is never re-admitted; use a new keypair; see decision log 2026-12-04 (Q6) |
| Q7 | What are the default `t`, retry budget, and timeout values? | Liveness and experiment comparability | Partially resolved — explicit `RetryPolicy`; values chosen in config |
| Q8 | Virtual clock or real time for `FaultyTransport`? | Determinism strength vs implementation complexity | Resolved — injected `Clock`; `FaultyTransport` uses the same clock |
| Q9 | Plotting toolchain: Python/matplotlib, gnuplot, or checked-in CSV only? | Reproducibility and dependencies | Resolved — checked-in CSV plus Markdown tables generated with awk/bash, no plotting dependency; see decision log 2026-12-18 (Q9) |

Resolve a question by recording the decision in the log above, updating the affected docs, and adding a test that enforces it.

## Working agreement

1. **One milestone step per commit.** Do not mix unrelated changes.
2. **Build and tests must pass** before committing. A broken state never lands.
3. **Update this file in the same commit** as the work: checkboxes, decision log, and open questions.
4. **Do not change the threat model unilaterally.** See [AGENTS.md](AGENTS.md).
5. **Experiments are recorded** with commit hash, seed, config, and result path.
6. **No scope creep.** Implement only the current milestone and its acceptance criteria.
7. **Docs stay true.** If behavior or CLI changes, update README/ARCHITECTURE immediately.

## Definition of done

A task is done when:

- the implementation matches the documented design or the docs are updated;
- every new function has a test, including failure paths;
- the full suite passes locally;
- `PLAN.md` reflects the new state;
- the change is committed with a message naming the milestone step.
