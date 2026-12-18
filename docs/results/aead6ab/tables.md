# Experiment results

- Commit: `aead6ab`
- Seed: `1`
- Trials: exp1=1000, exp2=100, exp3=500

## Table 1: Experiment 1 — admission vs loss

| loss_permille | trials | joined | failed | median_ms | p95_ms | mean_ms |
|---:|---:|---:|---:|---:|---:|---:|
| 0 | 1000 | 1000 | 0 | 55 | 60 | 53 |
| 100 | 1000 | 1000 | 0 | 55 | 245 | 67 |
| 300 | 1000 | 1000 | 0 | 240 | 685 | 227 |
| 500 | 1000 | 983 | 17 | 670 | 6390 | 1326 |

## Table 2: Experiment 2 — attack success vs f and t

| t / f | 0 | 1 | 2 | 3 | 4 | 5 |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | safe+live | unsafe | unsafe | unsafe | unsafe | unsafe+not live |
| 2 | safe+live | safe+live | unsafe | unsafe | unsafe+not live | unsafe+not live |
| 3 | safe+live | safe+live | safe+live | unsafe+not live | unsafe+not live | unsafe+not live |
| 4 | safe+live | safe+live | not live | not live | unsafe+not live | unsafe+not live |
| 5 | safe+live | not live | not live | not live | not live | unsafe+not live |

`*` marks a cell where attack_joined or legit_joined is neither 0 nor trials; any attack success counts as unsafe and any legitimate success counts as live.

## Table 3: Experiment 3 — partition/merge convergence

| scenario | loss_permille | trials | converged | setup_failed | horizon | safety_ok_count | median_ms | p95_ms | mean_ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| both_admit | 0 | 500 | 500 | 0 | 0 | 500 | 60 | 60 | 59 |
| both_admit | 100 | 500 | 500 | 0 | 0 | 500 | 60 | 65 | 61 |
| both_admit | 300 | 500 | 471 | 29 | 0 | 471 | 80 | 155 | 87 |
| admit_vs_revoke | 0 | 500 | 500 | 0 | 0 | 500 | 60 | 60 | 59 |
| admit_vs_revoke | 100 | 500 | 500 | 0 | 0 | 500 | 60 | 65 | 61 |
| admit_vs_revoke | 300 | 500 | 473 | 27 | 0 | 473 | 80 | 155 | 87 |
