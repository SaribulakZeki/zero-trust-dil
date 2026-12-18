#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

if [[ $# -ne 1 ]]; then
    echo "usage: $0 <results-dir>" >&2
    exit 2
fi

results_dir="$1"
if [[ ! -d "${results_dir}" ]]; then
    echo "error: results directory not found: ${results_dir}" >&2
    exit 1
fi

required=(
    "exp1/exp1_summary.csv"
    "exp1/exp1.config"
    "exp2/exp2_matrix.csv"
    "exp2/exp2.config"
    "exp3/exp3_summary.csv"
    "exp3/exp3.config"
)
for file in "${required[@]}"; do
    if [[ ! -f "${results_dir}/${file}" ]]; then
        echo "error: missing required file ${results_dir}/${file}" >&2
        exit 1
    fi
done

config_value() {
    local file="$1"
    local key="$2"
    local value
    value="$(awk -F= -v key="${key}" '
        $1 == key { print substr($0, index($0, "=") + 1); exit }
    ' "${file}")"
    if [[ -z "${value}" ]]; then
        echo "error: missing '${key}' in ${file}" >&2
        exit 1
    fi
    printf '%s\n' "${value}"
}

commit="$(config_value "${results_dir}/exp1/exp1.config" commit)"
seed="$(config_value "${results_dir}/exp1/exp1.config" seed)"
exp1_trials="$(config_value "${results_dir}/exp1/exp1.config" trials)"
exp2_trials="$(config_value "${results_dir}/exp2/exp2.config" trials)"
exp3_trials="$(config_value "${results_dir}/exp3/exp3.config" trials)"

out="${results_dir}/tables.md"
tmp="${out}.tmp.$$"
trap 'rm -f "${tmp}"' EXIT

cat > "${tmp}" <<EOF
# Experiment results

- Commit: \`${commit}\`
- Seed: \`${seed}\`
- Trials: exp1=${exp1_trials}, exp2=${exp2_trials}, exp3=${exp3_trials}

EOF

awk -F, '
function cell(value) {
    return value == "" ? "-" : value
}
NR == 1 {
    if ($0 != "loss_permille,trials,joined,failed,horizon,median_ms,p95_ms,mean_ms") {
        print "error: unexpected exp1_summary.csv header: " $0 > "/dev/stderr"
        exit 2
    }
    print "## Table 1: Experiment 1 — admission vs loss"
    print ""
    print "| loss_permille | trials | joined | failed | median_ms | p95_ms | mean_ms |"
    print "|---:|---:|---:|---:|---:|---:|---:|"
    next
}
{
    print "| " $1 " | " $2 " | " $3 " | " $4 " | " cell($6) " | " cell($7) " | " cell($8) " |"
}
' "${results_dir}/exp1/exp1_summary.csv" >> "${tmp}"
printf '\n' >> "${tmp}"

awk -F, '
function cell_label(attack, legit, trials,    attack_partial, legit_partial, unsafe, live, label) {
    if (trials <= 0) {
        return "?"
    }
    attack_partial = (attack != 0 && attack != trials)
    legit_partial = (legit != 0 && legit != trials)
    unsafe = (attack > 0)
    live = (legit > 0)
    if (unsafe && live) {
        label = "unsafe"
    } else if (!unsafe && live) {
        label = "safe+live"
    } else if (!unsafe && !live) {
        label = "not live"
    } else {
        label = "unsafe+not live"
    }
    if (attack_partial || legit_partial) {
        label = label "*"
    }
    return label
}
NR == 1 {
    if ($0 != "t,f,trials,attack_joined,legit_joined") {
        print "error: unexpected exp2_matrix.csv header: " $0 > "/dev/stderr"
        exit 2
    }
    next
}
{
    t = $1
    f = $2
    if (!have) {
        min_t = max_t = t
        min_f = max_f = f
        have = 1
    } else {
        if (t < min_t) min_t = t
        if (t > max_t) max_t = t
        if (f < min_f) min_f = f
        if (f > max_f) max_f = f
    }
    key = t SUBSEP f
    if (key in grid) {
        print "error: duplicate exp2 cell t=" t " f=" f > "/dev/stderr"
        exit 2
    }
    grid[key] = cell_label($4, $5, $3)
}
END {
    if (!have) {
        print "error: exp2_matrix.csv has no data rows" > "/dev/stderr"
        exit 2
    }
    print "## Table 2: Experiment 2 — attack success vs f and t"
    print ""
    printf "| t / f |"
    for (f = min_f; f <= max_f; ++f) {
        printf " %d |", f
    }
    printf "\n|---:|"
    for (f = min_f; f <= max_f; ++f) {
        printf "---:|"
    }
    printf "\n"
    for (t = min_t; t <= max_t; ++t) {
        printf "| %d |", t
        for (f = min_f; f <= max_f; ++f) {
            key = t SUBSEP f
            if (key in grid) {
                printf " %s |", grid[key]
            } else {
                printf " - |"
            }
        }
        printf "\n"
    }
    print ""
    print "\`*\` marks a cell where attack_joined or legit_joined is neither 0 nor trials; any attack success counts as unsafe and any legitimate success counts as live."
}
' "${results_dir}/exp2/exp2_matrix.csv" >> "${tmp}"
printf '\n' >> "${tmp}"

awk -F, '
function cell(value) {
    return value == "" ? "-" : value
}
NR == 1 {
    if ($0 != "scenario,loss_permille,trials,converged,setup_failed,horizon,safety_ok_count,median_ms,p95_ms,mean_ms") {
        print "error: unexpected exp3_summary.csv header: " $0 > "/dev/stderr"
        exit 2
    }
    print "## Table 3: Experiment 3 — partition/merge convergence"
    print ""
    print "| scenario | loss_permille | trials | converged | setup_failed | horizon | safety_ok_count | median_ms | p95_ms | mean_ms |"
    print "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"
    next
}
{
    print "| " $1 " | " $2 " | " $3 " | " $4 " | " $5 " | " $6 " | " $7 " | " cell($8) " | " cell($9) " | " cell($10) " |"
}
' "${results_dir}/exp3/exp3_summary.csv" >> "${tmp}"

mv "${tmp}" "${out}"
trap - EXIT
