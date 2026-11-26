#!/bin/bash
# CLI-level integration tests for pwman (Checkpoint 3).
#
# Covers: authentication failure paths, input-validation edge cases (via
# the real CLI, including raw bytes in argv), and the "no secret is ever
# written to the log" requirement -- checked computationally by grepping
# the actual log file for the actual secrets used in this run, not just
# asserted in a comment.
#
# Run via `make test` (which builds pwman first), or directly:
#   cd tests && ./test_cli.sh

set -u
PWMAN="$(pwd)/../pwman"
MASTER_PW="correct-horse-battery-staple"
ENTRY_PW="s3cr3t-entry-password"

PASS=0
FAIL=0

ok()   { PASS=$((PASS+1)); }
bad()  { FAIL=$((FAIL+1)); echo "FAIL: $1"; }

check_exit() {
    # check_exit <expected_rc> <actual_rc> <description>
    if [ "$2" -eq "$1" ]; then ok; else bad "$3 (expected exit $1, got $2)"; fi
}

check_contains() {
    # check_contains <haystack_file> <needle> <description>
    if grep -qF -- "$2" "$1"; then ok; else bad "$3"; fi
}

check_not_contains() {
    if grep -qF -- "$2" "$1"; then bad "$3"; else ok; fi
}

WORKDIR="$(mktemp -d)"
cleanup() { rm -rf "$WORKDIR"; }
trap cleanup EXIT

cd "$WORKDIR" || exit 1

# --- init ---
printf '%s\n%s\n' "$MASTER_PW" "$MASTER_PW" | "$PWMAN" init >init.out 2>&1
check_exit 0 $? "init succeeds with matching passwords"
[ -f vault.bin ] && ok || bad "vault.bin is created by init"

# --- add ---
printf '%s\nuser1\n%s\nwork\n' "$MASTER_PW" "$ENTRY_PW" | "$PWMAN" add github >add.out 2>&1
check_exit 0 $? "add succeeds with the correct master password"

# --- list never shows the password ---
printf '%s\n' "$MASTER_PW" | "$PWMAN" list >list.out 2>&1
check_exit 0 $? "list succeeds"
check_contains list.out "github" "list shows the entry name"
check_not_contains list.out "$ENTRY_PW" "list never prints the entry password"

# --- get shows the password (the one place it should) ---
printf '%s\n' "$MASTER_PW" | "$PWMAN" get github >get.out 2>&1
check_exit 0 $? "get succeeds"
check_contains get.out "$ENTRY_PW" "get shows the password when explicitly requested"

# --- authentication failure path: wrong master password ---
printf '%s\n' "wrong-password-entirely" | "$PWMAN" list >wrongpw.out 2>&1
rc=$?
[ "$rc" -ne 0 ] && ok || bad "wrong master password is rejected (nonzero exit)"
check_not_contains wrongpw.out "github" "a failed unlock reveals no vault contents"

# --- duplicate entry name rejected ---
printf '%s\nuser2\nanother-pw\n\n' "$MASTER_PW" | "$PWMAN" add github >dup.out 2>&1
rc=$?
[ "$rc" -ne 0 ] && ok || bad "adding a duplicate entry name is rejected"

# --- input validation: empty name rejected ---
"$PWMAN" add "" >emptyname.out 2>&1
rc=$?
[ "$rc" -ne 0 ] && ok || bad "an empty entry name is rejected"

# --- input validation: name too long rejected (PWMAN_NAME_MAX is 64) ---
LONGNAME=$(printf 'a%.0s' $(seq 1 100))
"$PWMAN" add "$LONGNAME" >longname.out 2>&1
rc=$?
[ "$rc" -ne 0 ] && ok || bad "an entry name over the length limit is rejected"

# --- input validation: control character in name rejected ---
"$PWMAN" add "$(printf 'bad\tname')" >tabname.out 2>&1
rc=$?
[ "$rc" -ne 0 ] && ok || bad "an entry name containing a raw tab byte is rejected"

# --- master password rotation ---
NEW_MASTER_PW="a-different-master-password"
printf '%s\n%s\n%s\n' "$MASTER_PW" "$NEW_MASTER_PW" "$NEW_MASTER_PW" | "$PWMAN" passwd >passwd.out 2>&1
check_exit 0 $? "passwd succeeds with the correct current password"

printf '%s\n' "$MASTER_PW" | "$PWMAN" list >oldpw.out 2>&1
rc=$?
[ "$rc" -ne 0 ] && ok || bad "the old master password is rejected after rotation"

printf '%s\n' "$NEW_MASTER_PW" | "$PWMAN" list >newpw.out 2>&1
check_exit 0 $? "the new master password works after rotation"
check_contains newpw.out "github" "entries survive a master password rotation"

# --- remove ---
printf '%s\n' "$NEW_MASTER_PW" | "$PWMAN" remove github >remove.out 2>&1
check_exit 0 $? "remove succeeds"
printf '%s\n' "$NEW_MASTER_PW" | "$PWMAN" list >afterremove.out 2>&1
check_not_contains afterremove.out "github" "a removed entry no longer appears in list"

# --- structured logging: verify no secret ever reached the log file ---
if [ -f pwman.log ]; then
    ok
    check_not_contains pwman.log "$MASTER_PW" "the original master password never appears in the log"
    check_not_contains pwman.log "$NEW_MASTER_PW" "the rotated master password never appears in the log"
    check_not_contains pwman.log "$ENTRY_PW" "the entry password never appears in the log"
    check_contains pwman.log "AUTH_SUCCESS" "successful unlocks are logged"
    check_contains pwman.log "AUTH_FAILURE" "failed unlocks are logged"
    PERMS=$(stat -c '%a' pwman.log 2>/dev/null || stat -f '%Lp' pwman.log)
    [ "$PERMS" = "600" ] && ok || bad "pwman.log has 0600 permissions (got $PERMS)"
else
    bad "pwman.log was created during this run"
fi

echo
echo "$PASS/$((PASS+FAIL)) checks passed"
[ "$FAIL" -eq 0 ]
