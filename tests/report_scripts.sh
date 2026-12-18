#!/usr/bin/env bash
set -euo pipefail

# run_all.sh invokes ctest with this marker so its own report_scripts test does
# not recurse into run_all.sh again.
if [[ "${ZTM_RUN_ALL_ACTIVE:-0}" == "1" ]]; then
    echo "report_scripts: nested inside run_all.sh ctest; skipping recursive run"
    exit 0
fi

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp_root="$(mktemp -d "${TMPDIR:-/tmp}/ztm-report-scripts.XXXXXX")"
trap 'rm -rf "${tmp_root}"' EXIT

results_root="${tmp_root}/results"
run_log="${tmp_root}/run_all.log"

if ! SKIP_CLEAN_CHECK=1 TRIALS_SCALE=small RESULTS_ROOT="${results_root}" \
    bash "${repo_root}/scripts/run_all.sh" >"${run_log}" 2>&1; then
    echo "run_all.sh failed:" >&2
    cat "${run_log}" >&2
    exit 1
fi

commit="$(git -C "${repo_root}" rev-parse --short HEAD)"
results_dir="${results_root}/${commit}"

for file in \
    "exp1/exp1_summary.csv" \
    "exp1/exp1.config" \
    "exp2/exp2_matrix.csv" \
    "exp2/exp2.config" \
    "exp3/exp3_summary.csv" \
    "exp3/exp3.config"; do
    if [[ ! -f "${results_dir}/${file}" ]]; then
        echo "run_all.sh did not produce ${results_dir}/${file}" >&2
        cat "${run_log}" >&2
        exit 1
    fi
done

bash "${repo_root}/scripts/make_tables.sh" "${results_dir}"
first_tables="${tmp_root}/tables.first.md"
cp "${results_dir}/tables.md" "${first_tables}"

bash "${repo_root}/scripts/make_tables.sh" "${results_dir}"
if ! cmp -s "${first_tables}" "${results_dir}/tables.md"; then
    echo "make_tables.sh output differs between two identical runs" >&2
    exit 1
fi

tables="${results_dir}/tables.md"
for heading in "Table 1" "Table 2" "Table 3"; do
    if ! grep -q "${heading}" "${tables}"; then
        echo "tables.md is missing ${heading}" >&2
        exit 1
    fi
done

for field in "Commit:" "Seed:" "Trials:"; do
    if ! grep -q "${field}" "${tables}"; then
        echo "tables.md header is missing ${field}" >&2
        exit 1
    fi
done

echo "report_scripts ok: run_all.sh small run and deterministic tables.md"
