#!/usr/bin/env bash
set -euo pipefail

experiment="$1"
tmp_root="$(mktemp -d "${TMPDIR:-/tmp}/ztm-exp-determinism.XXXXXX")"
trap 'rm -rf "${tmp_root}"' EXIT

run_dir="${tmp_root}/run-a"
rerun_dir="${tmp_root}/run-b"
other_seed_dir="${tmp_root}/run-c"
exp2_run_dir="${tmp_root}/exp2-run-a"
exp2_rerun_dir="${tmp_root}/exp2-run-b"

run_exp1() {
    local out="$1"
    local seed="$2"
    "${experiment}" exp1 \
        --trials 20 \
        --seed "${seed}" \
        --commit determinism-test \
        --out "${out}" >/dev/null
}

run_exp2() {
    local out="$1"
    "${experiment}" exp2 \
        --trials 3 \
        --seed 424242 \
        --commit determinism-test \
        --out "${out}" \
        --members 5 \
        --loss-permille 0 >/dev/null
}

run_exp1 "${run_dir}" 424242
run_exp1 "${rerun_dir}" 424242
run_exp1 "${other_seed_dir}" 424243
run_exp2 "${exp2_run_dir}"
run_exp2 "${exp2_rerun_dir}"

for artifact in exp1_trials.csv exp1_summary.csv exp1.config; do
    if ! cmp -s "${run_dir}/${artifact}" "${rerun_dir}/${artifact}"; then
        echo "same seed produced a different ${artifact}" >&2
        exit 1
    fi
done

if cmp -s "${run_dir}/exp1_trials.csv" "${other_seed_dir}/exp1_trials.csv"; then
    echo "a different seed produced identical exp1_trials.csv" >&2
    exit 1
fi

joined_at_zero="$(awk -F, 'NR > 1 && $1 == 0 && $4 == "joined" { count++ } END { print count + 0 }' "${run_dir}/exp1_trials.csv")"
joined_at_five_hundred="$(awk -F, 'NR > 1 && $1 == 500 && $4 == "joined" { count++ } END { print count + 0 }' "${run_dir}/exp1_trials.csv")"

if [[ "${joined_at_zero}" -ne 20 ]]; then
    echo "expected 20/20 joined at 0 permille loss, got ${joined_at_zero}" >&2
    exit 1
fi

if [[ "${joined_at_five_hundred}" -gt "${joined_at_zero}" ]]; then
    echo "joined count at 500 permille (${joined_at_five_hundred}) exceeds count at 0 permille (${joined_at_zero})" >&2
    exit 1
fi

for artifact in exp2_matrix.csv exp2.config; do
    if ! cmp -s "${exp2_run_dir}/${artifact}" "${exp2_rerun_dir}/${artifact}"; then
        echo "same seed produced a different ${artifact}" >&2
        exit 1
    fi
done

echo "exp1 determinism ok: 20/20 joined at 0 permille, ${joined_at_five_hundred}/20 at 500 permille"
echo "exp2 determinism ok: exp2_matrix.csv and exp2.config are byte-identical"
