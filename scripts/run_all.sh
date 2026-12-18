#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${repo_root}"

if [[ "${SKIP_CLEAN_CHECK:-0}" != "1" ]]; then
    if [[ -n "$(git status --porcelain)" ]]; then
        echo "error: working tree is not clean; commit or stash changes first" >&2
        exit 1
    fi
fi

build_dir="${BUILD_DIR:-${repo_root}/build}"

echo "== configure =="
cmake -S "${repo_root}" -B "${build_dir}" -DCMAKE_BUILD_TYPE=Release

echo "== build =="
cmake --build "${build_dir}" -j

echo "== ctest =="
ZTM_RUN_ALL_ACTIVE=1 ctest --test-dir "${build_dir}" --output-on-failure

exp1_trials=1000
exp2_trials=100
exp3_trials=500

if [[ "${TRIALS_SCALE:-}" == "small" ]]; then
    exp1_trials=$((exp1_trials / 20))
    exp2_trials=$((exp2_trials / 20))
    exp3_trials=$((exp3_trials / 20))
elif [[ -n "${TRIALS_SCALE:-}" && "${TRIALS_SCALE}" != "full" ]]; then
    echo "error: unsupported TRIALS_SCALE='${TRIALS_SCALE}' (use 'small' or leave unset)" >&2
    exit 1
fi

commit="$(git rev-parse --short HEAD)"
results_root="${RESULTS_ROOT:-docs/results}"
results_dir="${results_root}/${commit}"

mkdir -p "${results_dir}/exp1" "${results_dir}/exp2" "${results_dir}/exp3"

"${build_dir}/bin/ztm_experiment" exp1 \
    --trials "${exp1_trials}" \
    --seed 1 \
    --commit "${commit}" \
    --out "${results_dir}/exp1"

"${build_dir}/bin/ztm_experiment" exp2 \
    --trials "${exp2_trials}" \
    --seed 1 \
    --commit "${commit}" \
    --out "${results_dir}/exp2"

"${build_dir}/bin/ztm_experiment" exp3 \
    --trials "${exp3_trials}" \
    --seed 1 \
    --commit "${commit}" \
    --out "${results_dir}/exp3"

echo "${results_dir}"
