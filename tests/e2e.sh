#!/usr/bin/env bash
set -euo pipefail

PROVISION="${1:?usage: e2e.sh <ztm_provision> <ztm_node>}"
NODE="${2:?usage: e2e.sh <ztm_provision> <ztm_node>}"

TMPDIR="$(mktemp -d "${TMPDIR:-/tmp}/ztm-e2e.XXXXXX")"
PIDS=()
FAILED=0

dump_logs() {
    echo "===== diagnostic logs (${TMPDIR}) =====" >&2
    for log in "${TMPDIR}"/*.log; do
        [[ -e "${log}" ]] || continue
        echo "----- ${log} -----" >&2
        cat "${log}" >&2
    done
}

cleanup() {
    local status=$?
    for pid in ${PIDS[@]+"${PIDS[@]}"}; do
        if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
            kill "${pid}" 2>/dev/null || true
        fi
    done
    for pid in ${PIDS[@]+"${PIDS[@]}"}; do
        if [[ -n "${pid}" ]]; then
            wait "${pid}" 2>/dev/null || true
        fi
    done
    if [[ ${status} -ne 0 || ${FAILED} -ne 0 ]]; then
        dump_logs
    fi
    rm -rf "${TMPDIR}"
}
trap cleanup EXIT

fail() {
    echo "e2e failure: $*" >&2
    FAILED=1
    exit 1
}

wait_for_log() {
    local log=$1
    local marker=$2
    local limit=${3:-100}
    local waited=0
    while (( waited < limit )); do
        if [[ -f "${log}" ]] && grep -q "${marker}" "${log}"; then
            return 0
        fi
        sleep 0.1
        waited=$((waited + 1))
    done
    return 1
}

# Runs a command in the background and kills it after `limit` tenths of a
# second. Returns 124 on timeout, otherwise the command's exit status.
run_bounded() {
    local limit=$1
    shift
    "$@" &
    local pid=$!
    local waited=0
    while kill -0 "${pid}" 2>/dev/null; do
        if (( waited >= limit )); then
            kill "${pid}" 2>/dev/null || true
            wait "${pid}" 2>/dev/null || true
            return 124
        fi
        sleep 0.1
        waited=$((waited + 1))
    done
    wait "${pid}"
}

MEMBER_COUNT=5
JOINER_COUNT=3
PORT_BLOCK_SIZE=$((MEMBER_COUNT + JOINER_COUNT))
PORT_MIN=20000
PORT_MAX=30000
MAX_START_ATTEMPTS=5
BASE_PORT=0
NET="${TMPDIR}/net"

# Probe a TCP port on loopback. `nc -z` is used when present; otherwise fall
# back to bash's /dev/tcp support without adding a dependency.
port_in_use() {
    local port=$1
    if command -v nc >/dev/null 2>&1; then
        nc -z 127.0.0.1 "${port}" >/dev/null 2>&1
        return $?
    fi
    if (exec 3<>"/dev/tcp/127.0.0.1/${port}") 2>/dev/null; then
        return 0
    fi
    return 1
}

port_block_free() {
    local base=$1
    local port
    for ((port = base; port < base + PORT_BLOCK_SIZE; ++port)); do
        if port_in_use "${port}"; then
            return 1
        fi
    done
    return 0
}

choose_base_port() {
    local max_base=$((PORT_MAX - PORT_BLOCK_SIZE + 1))
    local attempt base
    for attempt in 1 2 3 4 5 6 7 8 9 10; do
        base=$((PORT_MIN + RANDOM % (max_base - PORT_MIN + 1)))
        if port_block_free "${base}"; then
            BASE_PORT=${base}
            return 0
        fi
    done
    return 1
}

provision_network() {
    rm -rf "${NET}"
    "${PROVISION}" "${NET}" "${MEMBER_COUNT}" 3 "${BASE_PORT}" "${JOINER_COUNT}" >/dev/null
    [[ -f "${NET}/network.conf" ]] || fail "network.conf missing"
}

choose_base_port || fail "could not find a free port block"
provision_network

# --- strict parsing and key-permission checks -------------------------------
if "${PROVISION}" "${TMPDIR}/bad-threshold" 5 6 "${BASE_PORT}" 1 >/dev/null 2>&1; then
    fail "provisioner accepted threshold > members"
fi

cp "${NET}/member_0.key" "${TMPDIR}/loose.key"
chmod 0644 "${TMPDIR}/loose.key"
if "${NODE}" --role member --key "${TMPDIR}/loose.key" --network "${NET}/network.conf" \
    >/dev/null 2>&1; then
    fail "node accepted a key file with 0644 permissions"
fi

cp "${NET}/member_0.key" "${TMPDIR}/bad-hex.key"
printf 'z%.0s' {1..128} > "${TMPDIR}/bad-hex.key"
chmod 0600 "${TMPDIR}/bad-hex.key"
if "${NODE}" --role member --key "${TMPDIR}/bad-hex.key" --network "${NET}/network.conf" \
    >/dev/null 2>&1; then
    fail "node accepted a key file with invalid hex"
fi

cp "${NET}/member_0.key" "${TMPDIR}/short.key"
printf '0%.0s' {1..64} > "${TMPDIR}/short.key"
chmod 0600 "${TMPDIR}/short.key"
if "${NODE}" --role member --key "${TMPDIR}/short.key" --network "${NET}/network.conf" \
    >/dev/null 2>&1; then
    fail "node accepted a key file with the wrong length"
fi

cp "${NET}/network.conf" "${TMPDIR}/bad-network.conf"
printf 'bogus 1\n' >> "${TMPDIR}/bad-network.conf"
if "${NODE}" --role member --key "${NET}/member_0.key" \
    --network "${TMPDIR}/bad-network.conf" >/dev/null 2>&1; then
    fail "node accepted an unknown network directive"
fi

# --- five members -----------------------------------------------------------
stop_members() {
    local pid
    for pid in ${PIDS[@]+"${PIDS[@]}"}; do
        if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
            kill "${pid}" 2>/dev/null || true
        fi
    done
    for pid in ${PIDS[@]+"${PIDS[@]}"}; do
        if [[ -n "${pid}" ]]; then
            wait "${pid}" 2>/dev/null || true
        fi
    done
    PIDS=()
}

start_members() {
    local i
    PIDS=()
    for i in 0 1 2 3 4; do
        "${NODE}" --role member \
            --key "${NET}/member_${i}.key" \
            --network "${NET}/network.conf" \
            >"${TMPDIR}/member_${i}.log" 2>&1 &
        PIDS+=("$!")
    done
}

# Returns 0 when all members are listening, 2 on "Address already in use", and
# 1 for any other startup failure.
wait_for_members_started() {
    local waited=0 i ready
    while (( waited < 100 )); do
        ready=1
        for i in 0 1 2 3 4; do
            if [[ ! -f "${TMPDIR}/member_${i}.log" ]] \
                || ! grep -q "listening" "${TMPDIR}/member_${i}.log"; then
                ready=0
            fi
            if [[ -n "${PIDS[$i]:-}" ]] && ! kill -0 "${PIDS[$i]}" 2>/dev/null; then
                if grep -q "Address already in use" "${TMPDIR}/member_${i}.log" 2>/dev/null; then
                    return 2
                fi
                echo "member ${i} exited during startup" >&2
                return 1
            fi
        done
        if (( ready == 1 )); then
            return 0
        fi
        sleep 0.1
        waited=$((waited + 1))
    done
    return 1
}

start_attempt=0
members_started=0
while (( start_attempt < MAX_START_ATTEMPTS )); do
    start_attempt=$((start_attempt + 1))
    if (( start_attempt > 1 )); then
        choose_base_port || fail "could not find a free port block on startup retry ${start_attempt}"
        provision_network
    fi

    start_members
    startup_status=0
    wait_for_members_started || startup_status=$?
    if (( startup_status == 0 )); then
        members_started=1
        break
    fi

    stop_members
    if (( startup_status == 2 )); then
        echo "e2e: member startup hit 'Address already in use' on attempt ${start_attempt}/${MAX_START_ATTEMPTS} (base port ${BASE_PORT})" >&2
        if (( start_attempt < MAX_START_ATTEMPTS )); then
            continue
        fi
        fail "members could not bind after ${MAX_START_ATTEMPTS} attempts (address already in use)"
    fi
    fail "member startup failed"
done
(( members_started == 1 )) || fail "member startup failed"

run_joiner() {
    local index=$1
    local expect=$2
    local timeout_ms=$3
    local max_retries=$4
    local max_timeout_ms=$5
    local log="${TMPDIR}/joiner_${index}.log"
    local status=0

    run_bounded 150 "${NODE}" --role joiner \
        --key "${NET}/joiner_${index}.key" \
        --network "${NET}/network.conf" \
        --timeout-ms "${timeout_ms}" \
        --max-retries "${max_retries}" \
        --backoff 2 \
        --max-timeout-ms "${max_timeout_ms}" \
        --jitter-seed 1 \
        >"${log}" 2>&1 || status=$?

    if [[ "${expect}" == "ok" ]]; then
        [[ ${status} -eq 0 ]] || fail "joiner ${index} expected exit 0, got ${status}"
        grep -q "^joined shares=" "${log}" || fail "joiner ${index} did not report joined"
    else
        [[ ${status} -eq 1 ]] || fail "joiner ${index} expected exit 1, got ${status}"
        grep -q "^failed retries=" "${log}" || fail "joiner ${index} did not report failed"
    fi
}

# Happy path: 5 members, t=3. Every member must record the certificate.
run_joiner 0 ok 500 4 2000
for i in 0 1 2 3 4; do
    wait_for_log "${TMPDIR}/member_${i}.log" "admitted" 100 \
        || fail "member ${i} did not log an admitted certificate"
done

# One member offline: 4 left, t=3, still succeeds.
kill "${PIDS[4]}" 2>/dev/null || true
wait "${PIDS[4]}" 2>/dev/null || true
PIDS[4]=""
run_joiner 1 ok 500 4 2000

# Two more offline: only 2 members left, t=3, must fail within the retry budget.
kill "${PIDS[2]}" 2>/dev/null || true
wait "${PIDS[2]}" 2>/dev/null || true
PIDS[2]=""
kill "${PIDS[3]}" 2>/dev/null || true
wait "${PIDS[3]}" 2>/dev/null || true
PIDS[3]=""
run_joiner 2 fail 200 2 800

echo "e2e passed"
