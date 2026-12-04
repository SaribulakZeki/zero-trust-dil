#!/usr/bin/env bash
set -euo pipefail

experiment="$1"
members=5
trials=3
tmp_root="$(mktemp -d "${TMPDIR:-/tmp}/ztm-exp2-matrix.XXXXXX")"
trap 'rm -rf "${tmp_root}"' EXIT

out="${tmp_root}/out"
"${experiment}" exp2 \
    --trials "${trials}" \
    --seed 777 \
    --commit matrix-test \
    --out "${out}" \
    --members "${members}" \
    --loss-permille 0 >/dev/null

awk -F, -v trials="${trials}" -v members="${members}" '
function fail(message) {
    print message > "/dev/stderr"
    failed = 1
}
NR == 1 {
    if ($0 != "t,f,trials,attack_joined,legit_joined") {
        fail("unexpected header: " $0)
    }
    next
}
{
    if ($1 < 1 || $1 > members || $2 < 0 || $2 > members) {
        fail("cell out of range: t=" $1 " f=" $2)
    }
    if (seen[$1 "," $2]++) {
        fail("duplicate cell: t=" $1 " f=" $2)
    }
    if ($3 != trials) {
        fail("cell t=" $1 " f=" $2 " has " $3 " trials, expected " trials)
    }

    expected_attack = ($2 >= $1) ? trials : 0
    expected_legit = (members - $2 >= $1) ? trials : 0
    if ($4 != expected_attack) {
        fail("cell t=" $1 " f=" $2 " attack_joined=" $4 ", expected " expected_attack)
    }
    if ($5 != expected_legit) {
        fail("cell t=" $1 " f=" $2 " legit_joined=" $5 ", expected " expected_legit)
    }
    cells++
}
END {
    if (cells != members * (members + 1)) {
        fail("saw " cells " cells, expected " members * (members + 1))
    }
    if (failed) {
        exit 1
    }
}
' "${out}/exp2_matrix.csv"

echo "exp2 matrix ok: ${members} members, ${trials} trials, analytic boundaries hold"
