#!/usr/bin/env bash
# Write raw, unedited gate output to a git-ignored log. See VERIFICATION-REPORT.md.
#
# Usage: scripts/verify.sh [log-path]      (default: .verification/last-run.log)
# Exit status: 0 only if every step ran and exited 0; otherwise 1.
#
# No `set -e`: every step runs even after a failure, so the log shows all of
# them. Each step's exit code is recorded as it happened.

set -u
cd "$(dirname "$0")/.." || exit 1

LOG="${1:-.verification/last-run.log}"
mkdir -p "$(dirname "$LOG")"

# Refuse to write a log that git would track.
if ! git check-ignore -q "$LOG"; then
    echo "verify.sh: $LOG is not git-ignored; refusing to write it" >&2
    exit 1
fi

sha256() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
    else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

{
    echo "=== q-sentinel verification log ==="
    echo "timestamp_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "git_commit:    $(git rev-parse HEAD)"
    echo "git_tree:      $(git rev-parse 'HEAD^{tree}')"
    if [ -n "$(git status --porcelain)" ]; then
        echo "git_dirty:     yes (results describe the working tree, not the commit)"
        git status --porcelain | sed 's/^/  /'
    else
        echo "git_dirty:     no"
    fi
    echo "os:            $(uname -srm)"
    echo "cargo_lock:    sha256 $(sha256 Cargo.lock)"
    echo
} > "$LOG"

STEPS=()
CODES=()

run_step() {
    local name="$1"
    shift
    {
        echo "=== STEP: $name ==="
        echo "\$ $*"
    } >> "$LOG"
    local code
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "SKIPPED: $1 not found" >> "$LOG"
        code="SKIPPED"
    else
        "$@" >> "$LOG" 2>&1
        code=$?
    fi
    echo "=== EXIT: $name = $code ===" >> "$LOG"
    echo >> "$LOG"
    STEPS+=("$name")
    CODES+=("$code")
}

run_step "toolchain" bash -c 'rustc -Vv && cargo -V'
run_step "fmt"       cargo fmt --check
run_step "clippy"    cargo clippy --all-targets -- -D warnings
run_step "test"      cargo test --all-targets

overall=0
{
    echo "=== SUMMARY ==="
    for i in "${!STEPS[@]}"; do
        echo "${STEPS[$i]}: exit ${CODES[$i]}"
        [ "${CODES[$i]}" = "0" ] || overall=1
    done
    if [ "$overall" = 0 ]; then
        echo "RESULT: PASS (all steps ran and exited 0)"
    else
        echo "RESULT: FAIL (a step failed or was skipped; do not claim a pass)"
    fi
} >> "$LOG"

tail -n $(( ${#STEPS[@]} + 2 )) "$LOG"
exit "$overall"
