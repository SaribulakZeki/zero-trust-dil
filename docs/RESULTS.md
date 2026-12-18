# Results

## 1. Setup and reproducibility

All three experiments run in-process: `InMemoryHub` connects the endpoints, `FaultyTransport` injects deterministic loss, delay, jitter, and partitions, `ManualClock` supplies virtual time, and node keys are derived deterministically from the experiment seed. No wall-clock calls or real sockets are used in `src/` or `include/`.

The recorded results are from commit `aead6ab`, seed `1`, with trials `exp1=1000`, `exp2=100`, and `exp3=500`:

- Experiment 1: `members=5`, `threshold=3`, `loss_values=0,100,300,500`, `delay_ms=20`, `jitter_ms=10`, `timeout_ms=200`, `backoff=2`, `max_retries=6`, `max_timeout_ms=3000`, `jitter_permille=100`, `tick_ms=5`, `horizon_ms=60000`.
- Experiment 2: `members=5`, run at `loss_permille=0`, sweeping `threshold_values=1..5` and `compromised_values=0..5` with the same timeout/backoff/jitter settings.
- Experiment 3: `members=6`, `threshold=3`, `scenarios=both_admit,admit_vs_revoke`, `loss_values=0,100,300`, `sync_interval_ms=100`, `partition_ms=2000`, `phase_horizon_ms=60000`, and `horizon_ms=30000`.

From a clean working tree, the recorded results are reproduced with:

```sh
scripts/run_all.sh
scripts/make_tables.sh docs/results/aead6ab
```

`scripts/run_all.sh` configures, builds, runs `ctest`, and writes `exp1`, `exp2`, and `exp3` under `docs/results/<commit>/`. `scripts/make_tables.sh` reads the CSV and `*.config` files in a results directory and writes the Markdown tables. The checked-in tables are `docs/results/aead6ab/tables.md`.

The earlier results folder `docs/results/a2c1762/` was removed because that run is superseded (it remains in git history). Its Experiment 3 used a `20000` ms phase-1 window that cut off late ACK deliveries and reported `45` and `43` setup failures at `loss_permille` `300`; rerunning with a `60000` ms window gives `29` and `27`, the same setup-failure counts as before the ACK change. That was an experiment-parameter issue, not a protocol issue.

## 2. Experiment 1: admission vs loss

| loss_permille | trials | joined | failed | median_ms | p95_ms | mean_ms |
|---:|---:|---:|---:|---:|---:|---:|
| 0 | 1000 | 1000 | 0 | 55 | 60 | 53 |
| 100 | 1000 | 1000 | 0 | 55 | 245 | 67 |
| 300 | 1000 | 1000 | 0 | 240 | 685 | 227 |
| 500 | 1000 | 983 | 17 | 670 | 6390 | 1326 |

Median admission time stays at `55` ms at `loss_permille` `0` and `100`, rises to `240` ms at `300`, and reaches `670` ms at `500`. The tail rises faster: p95 goes from `60` ms at `0` to `245` ms at `100`, `685` ms at `300`, and `6390` ms at `500`. The highest loss is also the only row with failures: `983` joined and `17` failed at `loss_permille` `500`, while the other rows report `1000` joined and `0` failed.

Estimate, not measured: at `loss_permille` `300` a request/response round trip to one member succeeds with probability `0.7 * 0.7 = 0.49`, so fewer than half of the joins finish on the first attempt, which is why the median jumps.

The median and mean cover joined trials only, so they should be read alongside the `joined` and `failed` columns; at `loss_permille` `500` the timing statistics describe the `983` joined trials, not the `17` failed ones.

## 3. Experiment 2: attack success vs f and t

| t / f | 0 | 1 | 2 | 3 | 4 | 5 |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | safe+live | unsafe | unsafe | unsafe | unsafe | unsafe+not live |
| 2 | safe+live | safe+live | unsafe | unsafe | unsafe+not live | unsafe+not live |
| 3 | safe+live | safe+live | safe+live | unsafe+not live | unsafe+not live | unsafe+not live |
| 4 | safe+live | safe+live | not live | not live | unsafe+not live | unsafe+not live |
| 5 | safe+live | not live | not live | not live | not live | unsafe+not live |

`*` marks a cell where `attack_joined` or `legit_joined` is neither `0` nor `trials`; any attack success counts as unsafe and any legitimate success counts as live. The attacker joins iff `f >= t`; the legitimate node joins iff `n - f >= t`; both hold for `f < t <= n - f` (`n > 2f`). No cell is marked partial.

At `n=5` (`loss_permille=0`), the consequence per `f` is:

- `f=0`: every `t=1..5` is `safe+live`.
- `f=1`: `t=1` is `unsafe`; `t=2..4` are `safe+live`; `t=5` is `not live`.
- `f=2`: `t=1` and `t=2` are `unsafe`; `t=3` is `safe+live`; `t=4` and `t=5` are `not live`.
- `f=3`: `t=1` and `t=2` are `unsafe`; `t=3` is `unsafe+not live`; `t=4` and `t=5` are `not live`.
- `f=4`: `t=1` and `t=2` are `unsafe`; `t=3` and `t=4` are `unsafe+not live`; `t=5` is `not live`.
- `f=5`: every `t=1..5` is `unsafe+not live`.

Raising `t` raises the number of compromised members needed for the attacker to join, but it also shrinks the live region because the legitimate node needs `n - f >= t`. With `n=5`, for example, `t=3` is `safe+live` at `f=0`, `f=1`, and `f=2`, but at `f=3` it is `unsafe+not live`; `t=5` is already `not live` at `f=1`.

## 4. Experiment 3: partition and merge

Post-ACK results (`docs/results/aead6ab/exp3/exp3_summary.csv`):

| scenario | loss_permille | trials | converged | setup_failed | horizon | safety_ok_count | median_ms | p95_ms | mean_ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| both_admit | 0 | 500 | 500 | 0 | 0 | 500 | 60 | 60 | 59 |
| both_admit | 100 | 500 | 500 | 0 | 0 | 500 | 60 | 65 | 61 |
| both_admit | 300 | 500 | 471 | 29 | 0 | 471 | 80 | 155 | 87 |
| admit_vs_revoke | 0 | 500 | 500 | 0 | 0 | 500 | 60 | 60 | 59 |
| admit_vs_revoke | 100 | 500 | 500 | 0 | 0 | 500 | 60 | 65 | 61 |
| admit_vs_revoke | 300 | 500 | 473 | 27 | 0 | 473 | 80 | 155 | 87 |

Pre-ACK reference (`docs/results/before-ack-0443b6f/exp3_summary.csv`, same seed and trial count):

| scenario | loss_permille | trials | converged | setup_failed | horizon | safety_ok_count | median_ms | p95_ms | mean_ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| both_admit | 0 | 500 | 500 | 0 | 0 | 500 | 60 | 60 | 59 |
| both_admit | 100 | 500 | 497 | 0 | 3 | 497 | 60 | 85 | 64 |
| both_admit | 300 | 500 | 443 | 29 | 28 | 443 | 115 | 165 | 121 |
| admit_vs_revoke | 0 | 500 | 500 | 0 | 0 | 500 | 60 | 60 | 59 |
| admit_vs_revoke | 100 | 500 | 499 | 0 | 1 | 499 | 60 | 85 | 64 |
| admit_vs_revoke | 300 | 500 | 458 | 27 | 15 | 458 | 110 | 180 | 116 |

Horizon trials went from `3` and `28` for `both_admit` at `loss_permille` `100` and `300`, and `1` and `15` for `admit_vs_revoke` at `100` and `300`, to `0` in every row after the ACK fix. `safety_ok_count` equals `converged` in every row of both tables: `500`, `500`, `471`, `500`, `500`, `473` in the post-ACK table and `500`, `497`, `443`, `500`, `499`, `458` in the pre-ACK table. Median convergence at `loss_permille` `300` changed from `115` ms to `80` ms for `both_admit` and from `110` ms to `80` ms for `admit_vs_revoke`; at `100` it remains `60` ms in both scenarios. The p95 at `300` changed from `165` ms to `155` ms (`both_admit`) and from `180` ms to `155` ms (`admit_vs_revoke`), and the mean from `121` ms to `87` ms and from `116` ms to `87` ms.

The ACK explanation is consistent with the data, but no stuck trial was inspected, so it is a likely cause of the drop in horizon trials, not a proven one.

The `setup_failed` outcomes are a liveness limit of the `3/3` split with `t=3`: every member is needed for a `t=3` quorum, so there is no spare member to absorb loss on a side. They are not a safety issue: safety is asserted only on converged trials, and `safety_ok_count` equals `converged` in every row. At `loss_permille` `300`, `setup_failed` is `29` and `27` of `500`, the same as before the ACK change.

An earlier run at commit `a2c1762` showed `45` and `43` setup failures at `loss_permille` `300` because its `20000` ms phase-1 window cut off late ACK deliveries. That was an experiment-parameter issue, found by rerunning with a `60000` ms window; the `a2c1762` results are superseded, and the `docs/results/a2c1762/` folder was removed from the working tree while history keeps it.

## 5. Limitations

- `envelope.from` is unauthenticated: the transport identity is spoofable, and trust comes only from signatures on the record contents.
- There is no enrollment credential; the allowlist is a temporary stand-in (`Q2`).
- Compromise detection is external to the protocol; in the prototype it is represented by a provisioned distrust set.
- Admitted nodes never become signers; the signer set stays the genesis members.
- Revoked signers may still help revoke others; safety rests on `t > f`.
- Loss is independent per message, with no burst model.
- The exposure window of a revoked node (how long some members still trust it) is not measured.
- Experiment 3 covers one topology (`n=6`, `t=3`, `3/3` split).
- Time is simulated; there is no real radio or routing model.
- `splitmix64` is used only for simulation seeding (the AGENTS.md exception).
- The Linux build has not yet been verified (part C).

## 6. Interview notes

**Why is `t > f` not enough?**

`t > f` prevents fewer than `t` compromised members from producing a fake certificate, but it does not force two independently formed quorums to intersect in an honest member. During a partition each side can collect `t` signatures from its reachable members and admit different nodes, as the `both_admit` scenario exercises. The stronger quorum-intersection condition is still an open design question (`Q5`), so the prototype claims the threshold bound and deterministic merge, not global consensus.

**Why does revocation win?**

Revocation is the fail-secure rule: a valid revocation permanently rejects the subject key and removes it from signer counts, regardless of admission history or merge order (`Q1`, `Q3`, `Q4`). The membership view is a set union over verified records with revocations applied before membership is computed, so installing the same records in either order yields the same digest. In Experiment 3, `safety_ok_count` equals `converged` in every row, including the `admit_vs_revoke` scenarios where the revoked key must not be a member at any member.

**What is an epoch in this design?**

An epoch is a membership generation bound into certificate signatures, not wall-clock time; there is no trusted clock. Verifiers enforce a minimum epoch high-water mark, so an old certificate below it is rejected. Revocation records carry no epoch and are permanent, which is why revoked sets only grow and merge as a set union (`Q1`).

**Why do admitted nodes not sign?**

Admitted nodes are recorded as members, but the signer set remains the genesis members, so trust does not silently grow when a node is admitted. This avoids having to decide membership closure — whether an admitted node's certificate is itself sufficient evidence for it to sign — before that policy is settled (`Q3`). The verifier is constructed over the genesis set, and only those keys count toward thresholds.

**How does this differ from threshold signatures such as FROST?**

FROST produces one compact threshold signature shared among participants, whereas this prototype collects `t` distinct Ed25519 signatures and stores the signer public keys alongside each signature. Keeping explicit signers makes offline verification, duplicate-signer rejection, and retroactive exclusion of revoked signers straightforward, and it avoids implementing custom threshold cryptography on top of libsodium. The trade-off is larger records and no signature-compression scheme; the trusted set remains the provisioned genesis keys.
