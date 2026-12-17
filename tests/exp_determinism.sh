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
exp3_run_dir="${tmp_root}/exp3-run-a"
exp3_rerun_dir="${tmp_root}/exp3-run-b"
exp3_other_seed_dir="${tmp_root}/exp3-run-c"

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

run_exp3() {
    local out="$1"
    local seed="$2"
    "${experiment}" exp3 \
        --trials 3 \
        --seed "${seed}" \
        --commit determinism-test \
        --out "${out}" \
        --sync-interval-ms 50 \
        --partition-ms 1000 \
        --phase-horizon-ms 20000 \
        --horizon-ms 10000 >/dev/null
}

run_exp1 "${run_dir}" 424242
run_exp1 "${rerun_dir}" 424242
run_exp1 "${other_seed_dir}" 424243
run_exp2 "${exp2_run_dir}"
run_exp2 "${exp2_rerun_dir}"
run_exp3 "${exp3_run_dir}" 424242
run_exp3 "${exp3_rerun_dir}" 424242
run_exp3 "${exp3_other_seed_dir}" 424243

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

for artifact in exp3_trials.csv exp3_summary.csv exp3.config; do
    if ! cmp -s "${exp3_run_dir}/${artifact}" "${exp3_rerun_dir}/${artifact}"; then
        echo "same seed produced a different ${artifact}" >&2
        exit 1
    fi
done

if cmp -s "${exp3_run_dir}/exp3_trials.csv" "${exp3_other_seed_dir}/exp3_trials.csv"; then
    echo "a different seed produced identical exp3_trials.csv" >&2
    exit 1
fi

exp3_zero_ok="$(awk -F, '
    NR > 1 && $2 == 0 {
        total++
        if ($5 == "converged" && $7 == 1 && $8 == 1) {
            ok++
        }
    }
    END { print (total == ok && total > 0) ? 1 : 0 }
' "${exp3_run_dir}/exp3_trials.csv")"

if [[ "${exp3_zero_ok}" -ne 1 ]]; then
    echo "exp3 loss 0 trials must all be converged with safety_ok=1 and diverged_at_heal=1" >&2
    exit 1
fi

exp3_summary_ok="$(awk -F, '
    NR > 1 {
        if ($7 != $4) {
            bad = 1
        }
    }
    END { print bad ? 0 : 1 }
' "${exp3_run_dir}/exp3_summary.csv")"

if [[ "${exp3_summary_ok}" -ne 1 ]]; then
    echo "exp3 summary safety_ok_count must equal converged in every group" >&2
    exit 1
fi

echo "exp1 determinism ok: 20/20 joined at 0 permille, ${joined_at_five_hundred}/20 at 500 permille"
echo "exp2 determinism ok: exp2_matrix.csv and exp2.config are byte-identical"
echo "exp3 determinism ok: outputs byte-identical, loss 0 converged and safe"
