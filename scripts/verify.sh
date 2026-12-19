#!/usr/bin/env bash
# Write raw, unedited gate output to a git-ignored log. See VERIFICATION-REPORT.md.
#
# Usage: scripts/verify.sh [log-path]      (default: .verification/last-run.log)
# Exit status: 0 only if the header is complete and every step ran and exited
# 0 (and, on Linux, the Linux-only audit-sink test ran). Otherwise 1.
#
# No `set -e`: every step runs even after a failure, so the log shows all of
# them. Each step's exit code is recorded as it happened.

set -u
cd "$(dirname "$0")/.." || exit 1

LOG="${1:-.verification/last-run.log}"

# Fail closed before writing anything: the log must be git-ignored.
# `git check-ignore -q` exits 0 if ignored, 1 if not, 128 on error.
if ! git check-ignore -q "$LOG" 2>/dev/null; then
    echo "verify.sh: $LOG is not git-ignored (or git failed); refusing to write it" >&2
    exit 1
fi
mkdir -p "$(dirname "$LOG")" || exit 1

FAILED=0
# Record a header field; an empty value or a failing command marks the run failed.
field() {
    local name="$1" value="$2"
    if [ -z "$value" ]; then
        value="UNAVAILABLE"
        FAILED=1
    fi
    printf '%-14s %s\n' "$name:" "$value" >> "$LOG"
}

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" 2>/dev/null | cut -d' ' -f1
    elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" 2>/dev/null | cut -d' ' -f1
    fi
}

OS_KERNEL="$(uname -s 2>/dev/null)"
case "$OS_KERNEL" in
    Linux) SCOPE="linux: includes Linux-only test_unwritable_audit_sink_fails_closed (/dev/full)" ;;
    *)     SCOPE="non-linux: EXCLUDES test_unwritable_audit_sink_fails_closed (/dev/full, Linux only); not full coverage" ;;
esac

echo "=== q-sentinel verification log ===" > "$LOG"
field timestamp_utc "$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null)"
field git_commit "$(git rev-parse HEAD 2>/dev/null)"
field git_tree "$(git rev-parse 'HEAD^{tree}' 2>/dev/null)"
if PORCELAIN="$(git status --porcelain 2>/dev/null)"; then
    if [ -n "$PORCELAIN" ]; then
        field git_dirty "yes (results describe the working tree, not the commit)"
        printf '%s\n' "$PORCELAIN" | sed 's/^/  /' >> "$LOG"
    else
        field git_dirty "no"
    fi
else
    field git_dirty ""
fi
field os "$(uname -srm 2>/dev/null)"
field test_scope "$SCOPE"
LOCK_SHA="$(sha256_of Cargo.lock)"
field cargo_lock "${LOCK_SHA:+sha256 $LOCK_SHA}"
echo >> "$LOG"
HEADER_OK=$(( 1 - FAILED ))

STEPS=()
CODES=()

# run_step NAME "REQUIRED TOOLS" CMD...
run_step() {
    local name="$1" tools="$2" code tool missing=""
    shift 2
    {
        echo "=== STEP: $name ==="
        echo "\$ $*"
    } >> "$LOG"
    for tool in $tools; do
        command -v "$tool" >/dev/null 2>&1 || missing="$missing $tool"
    done
    if [ -n "$missing" ]; then
        echo "SKIPPED: not found:$missing" >> "$LOG"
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

run_step toolchain "rustc cargo" sh -c 'rustc -Vv && cargo -V'
run_step fmt       "cargo"       cargo fmt --check
run_step clippy    "cargo"       cargo clippy --all-targets -- -D warnings
run_step test      "cargo"       cargo test --all-targets

# On Linux the /dev/full test must actually have run and passed.
LINUX_TEST="test audit_fail_closed::test_unwritable_audit_sink_fails_closed ... ok"
if grep -qF "$LINUX_TEST" "$LOG"; then LINUX_RAN="ran, ok"; else LINUX_RAN="not run"; fi

{
    echo "=== SUMMARY ==="
    echo "header: $([ "$HEADER_OK" = 1 ] && echo complete || echo "INCOMPLETE (see UNAVAILABLE fields)")"
    for i in "${!STEPS[@]}"; do
        echo "${STEPS[$i]}: exit ${CODES[$i]}"
        [ "${CODES[$i]}" = "0" ] || FAILED=1
    done
    echo "linux_only_audit_sink_test: $LINUX_RAN (host: ${OS_KERNEL:-unknown})"
    if [ "$OS_KERNEL" = "Linux" ] && [ "$LINUX_RAN" != "ran, ok" ]; then
        echo "linux run without the /dev/full test counts as a failure"
        FAILED=1
    fi
    if [ "$FAILED" = 0 ]; then
        if [ "$OS_KERNEL" = "Linux" ]; then
            echo "RESULT: PASS (all steps ran and exited 0)"
        else
            echo "RESULT: PASS (all steps ran and exited 0; non-linux scope, Linux-only audit-sink test not covered)"
        fi
    else
        echo "RESULT: FAIL (a step failed or was skipped, or the header is incomplete; do not claim a pass)"
    fi
} >> "$LOG"

sed -n '/^=== SUMMARY ===$/,$p' "$LOG"
exit "$FAILED"
