# Decentralized Zero-Trust Membership for Disconnected Networks

A C++17 research prototype for **threshold-signed membership certificates** in disconnected, degraded, or contested networks.

> **Status: research prototype.** M1–M3 are implemented: libsodium crypto, certificates, the join protocol, and a real ZeroMQ multi-process run. M4 adds deterministic fault injection and the first two in-process experiments (admission latency vs loss, and attack success vs `f` and `t`). M5 part A adds threshold-signed revocation records and a deterministic membership view; part B1 adds the revocation request/share/broadcast flow, a retrying `RevocationCollector`, and a distrust-gated `MemberNode` backed by `MembershipView`; part B2 adds explicit pull-based state sync (`SYNC_REQ`), bounded deterministic replies, and convergence tests under loss; part C adds the partitioned-admission/merge schedule and Experiment 3. Final `CERT`/`REVOCATION` broadcasts are ACKed and retransmitted to unacknowledged members with a bounded `RetryPolicy` budget; a spent budget leaves delivery exhausted and pull-based sync as the fallback. [PLAN.md](PLAN.md) is the shared source of truth for progress and decisions.

## Problem

A field radio or sensor loses contact with headquarters. A new device arrives and wants to join the network. There is no central certificate authority, no online database, and no reliable path to either. Existing nodes must decide among themselves whether the newcomer is legitimate or a compromised/fake device. Later, every other node must be able to verify that decision offline, without contacting anyone.

## Core idea

Replace the central CA with a threshold of existing members:

1. Every node has an Ed25519 key pair. **Identity = public key.**
2. **Trust root:** a small set of genesis public keys provisioned before deployment. A self-generated key is not an identity until existing members vouch for it.
3. A joining node X presents `(X_pubkey, epoch)` and its enrollment credential. Each member that accepts the credential signs `(X_pubkey, epoch)`.
4. X collects at least **t signatures from t distinct members** and assembles a `Certificate`.
5. Any node verifies offline: count valid signatures from distinct known members; accept iff `count >= t`. A set of signer keys prevents double counting.
6. **Revocation:** if X is compromised, members whose provisioned distrust set contains X return revocation shares, and the initiator broadcasts a threshold-signed revocation record once it has `t`. Nodes install verified records, drop messages from revoked senders, and **revocation wins over admission**.
7. **Partitions:** each side may admit independently when it can reach t members. On merge, certificates and revocations are exchanged; revocation wins (fail secure).

## Security summary

Under the assumptions in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), no unauthorized key can obtain a valid certificate while fewer than `t` members are compromised (`t > f`).

| Requirement | Mechanism |
|---|---|
| Offline verification | Certificate carries the signatures; no CA or online lookup |
| Sybil resistance | Genesis-anchored identities + one vote per distinct member |
| Replay resistance | Signatures bind to subject key + epoch; per-subject freshness policy |
| Compromised members | Threshold `t > f`; no t shares without t colluders |
| Fail secure | Valid revocation always overrides admission |
| Lossy / delayed network | Timeouts, retries, idempotent messages |
| Partition tolerance | Independent admission, deterministic merge, revocation precedence |

The trade-off: larger `t` is safer but admission fails when fewer than `t` members are reachable. This is measured, not hand-waved — see [Evaluation](#evaluation).

## Documentation

| Document | Purpose |
|---|---|
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | Assets, adversary, explicit out-of-scope, security invariants |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components, data formats, join/revocation/merge protocols, fault injection |
| [PLAN.md](PLAN.md) | Milestones, checklists, decision log, open questions |
| [AGENTS.md](AGENTS.md) | Rules for coding agents working in this repository |

## Build (macOS arm64, Homebrew)

Prerequisites:

```sh
brew install cmake libsodium zeromq cppzmq
```

Catch2 is pinned and fetched by CMake, so no global install is required.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

If CMake cannot find Homebrew packages on Apple Silicon:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH="$(brew --prefix)"
```

On Linux, use the same commands with the distribution packages for libsodium, ZeroMQ, and cppzmq.

> The library and tests build from M1 onward; M3 adds the real ZeroMQ transport and the `apps/` process entry points.

## Running a local network

Provision 5 members with threshold 3 and 3 joiner credentials:

```sh
./build/bin/ztm_provision /tmp/ztm-net 5 3 25000 3
```

This writes `member_<i>.key`, `joiner_<j>.key` (mode `0600`), and `network.conf` (`threshold`, `epoch`, `member <pubkey> <endpoint>`, `allow <pubkey>`).

Start each member in its own process:

```sh
./build/bin/ztm_node --role member --key /tmp/ztm-net/member_0.key --network /tmp/ztm-net/network.conf
# ... repeat for member_1 .. member_4
```

Then run a joiner:

```sh
./build/bin/ztm_node --role joiner --key /tmp/ztm-net/joiner_0.key --network /tmp/ztm-net/network.conf
```

The joiner exits `0` after printing `joined shares=<n>` and exits `1` after printing `failed retries=<n>`. Members run until `SIGINT`/`SIGTERM` and log each admitted certificate as `admitted <subject-prefix> signers=<n>`.

Retry flags: `--timeout-ms` (default 500), `--max-retries` (3), `--backoff` (2), `--max-timeout-ms` (3000), and `--jitter-seed` (0). Jitter is fixed at 100 permille. `--listen` overrides a member's bind endpoint; joiners always bind an ephemeral loopback port.

## Evaluation

The prototype is judged by reproducible numbers, not by the design alone.

| # | Experiment | Question | Metrics |
|---|---|---|---|
| 1 | Admission latency vs packet loss (0%, 10%, 30%, 50%) | Does a legitimate node still join, and how long does it take? | median/p95 admission time, failure rate, retries |
| 2 | Attack success vs `f` and `t` | Can a fake node be admitted with 0, 1, 2, … compromised members? | admission rate; expected break at `t <= f` |
| 3 | Partition and merge | Do views converge, and does revocation win? | convergence time, conflicts, revoked-node acceptance |

Experiment 1 runs the join protocol in-process over `InMemoryTransport` with deterministic loss and delay:

```sh
./build/bin/ztm_experiment exp1 --trials 20 --seed 42 --commit "$(git rev-parse HEAD)" --out results/m4-exp1
```

It sweeps loss over 0, 10, 30, and 50 percent and writes `exp1_trials.csv` (one row per trial), `exp1_summary.csv` (joined/failed/horizon counts plus integer median, p95, and mean admission time), and `exp1.config` (every parameter, the seed, and the commit string). Every run is driven by a seeded RNG; the same seed and commit reproduce byte-identical files, which `tests/exp_determinism.sh` checks in CTest.

Experiment 2 sweeps the threshold `t` and the number of compromised members `f`:

```sh
./build/bin/ztm_experiment exp2 --trials 20 --seed 42 --commit "$(git rev-parse HEAD)" --out results/m4-exp2
```

It writes `exp2_matrix.csv` (`t,f,trials,attack_joined,legit_joined`) and `exp2.config`. Compromised members are ordinary `MemberNode`s whose allowlist holds only the attacker subject; honest members allow only the legitimate subject. At 0% loss, CTest enforces the analytic boundary: the attacker joins exactly when `f >= t`, and the legitimate node joins exactly when `n - f >= t`.

Experiment 3 partitions six members into two groups of three, lets each side act independently, heals the partition, and drives explicit sync rounds until the views converge:

```sh
./build/bin/ztm_experiment exp3 --trials 20 --seed 42 --commit "$(git rev-parse HEAD)" --out results/m5-exp3
```

It sweeps `both_admit` (side A admits Y, side B admits Z) and `admit_vs_revoke` (side A admits X while side B distrusts and revokes X) over 0%, 10%, and 30% loss. `exp3_trials.csv` records the outcome (`converged`, `setup_failed`, or `horizon`), virtual convergence time after `heal()`, whether the views diverged at heal, final-state safety, and message counts; `exp3_summary.csv` aggregates per scenario and loss; `exp3.config` records every parameter. Phase 1 ends only when every action has finished and its final `CERT`/`REVOCATION` delivery is complete (all members ACKed or the delivery retry budget exhausted); exhausted delivery is not `setup_failed`. Convergence means all six member digests are equal and the scenario's expected membership holds at every member. Pass `--dump-stuck` to print member digests and scenario subject state for any `horizon` trial. The exposure window (how long a revoked node is still trusted by some members) is out of scope and is not measured.

## Project structure

```
.
├── CMakeLists.txt
├── README.md
├── PLAN.md
├── AGENTS.md
├── docs/
│   ├── THREAT_MODEL.md
│   └── ARCHITECTURE.md
├── include/ztm/        # public headers
├── src/                # library implementation
├── apps/               # ztm_provision, ztm_node, ztm_experiment, app-only SystemClock
├── tests/              # Catch2 tests, e2e.sh, exp_determinism.sh, exp2_matrix.sh
└── results/            # generated experiment artifacts (git-ignored)
```

## Testing

- Catch2 unit tests: signature verification, duplicate-signer rejection, insufficient signatures, replay/epoch handling, revocation message layouts and strict decoding, `ACK` layout and strict decoding, member ACKs for installed/unchanged records, bounded CERT/REVOCATION delivery retransmission, dropped-final-record repair, revocation encoding and threshold verification, the revocation collector (forged/duplicate/wrong-subject shares, retry failure, 30% loss), distrust-gated shares, revoked-sender hygiene, membership-view precedence and install-order independence, `SYNC_REQ` layout and strict decoding, bounded sync replies, divergent-state convergence, non-member/revoked-sender rejection, convergence under 30% loss, partitioned admission/revocation merge, minority-side join failure, sync-only convergence under 30% loss, the join state machine, retry caps, transport framing, seeded key derivation, and deterministic fault injection (loss, delay, jitter, partitions, trace digests).
- Integration test: `tests/e2e.sh` starts 5 real member processes over ZeroMQ with `t=3`, joins with all 5 up, joins again with one member offline, and confirms a third joiner fails with only 2 members.
- Determinism test: `tests/exp_determinism.sh` runs Experiments 1, 2, and 3 twice with the same seed and compares every output byte for byte, then checks that different seeds change the trials CSV, that loss never improves admission, and that every Experiment 3 loss-0 trial converges with `safety_ok=1` and `diverged_at_heal=1`.
- Boundary test: `tests/exp2_matrix.sh` runs Experiment 2 at 0% loss and checks every `(t, f)` cell against the analytic attacker and legitimate join conditions.
- Unit tests are deterministic; sleeping and real sockets appear only in integration tests.

## Scope and limitations

This is a research prototype, not production cryptography or a deployment-ready protocol. Out of scope: physical key extraction, side channels, denial of service by jamming, and compromise of genesis keys. See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the full list and residual risks.
