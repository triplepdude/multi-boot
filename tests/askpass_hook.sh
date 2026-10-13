#!/bin/sh
# Exercise boot/initramfs/oubliette-askpass against a stubbed helper.
#
# The hook is the piece that runs in someone's initramfs at a border crossing, so its
# behavior is worth testing rather than reasoning about. A stub helper stands in for
# oubliette-unlock so the logic can be driven without a vault.
#
# Properties checked:
#   1. The passphrase typed is always emitted unchanged, whatever the role.
#   2. A duress role triggers the duress action.
#   3. A normal role does not.
#   4. A missing helper or config does not break a legitimate unlock.
#   5. The passphrase never appears in the helper's argv.
#   6. A duress unlock produces no output a normal one does not.

set -eu

HOOK="${1:?usage: askpass_hook.sh <path to oubliette-askpass>}"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

fail() {
    echo "FAIL: $1" >&2
    exit 1
}
pass_count=0
ok() {
    pass_count=$((pass_count + 1))
    echo "ok - $1"
}

# A stub oubliette-unlock. Prints the role from ROLE_FOR_STUB, records how it was called.
make_stub() {
    mkdir -p "$WORK/usr/lib/oubliette"
    cat > "$WORK/usr/lib/oubliette/oubliette-unlock" <<'STUB'
#!/bin/sh
echo "ARGV: $*" >> "$STUB_LOG"
cat >> "$STUB_STDIN"
for a in "$@"; do
    if [ "$a" = "--execute-duress" ]; then
        echo "DURESS EXECUTED" >> "$STUB_LOG"
        # Noisy on both streams, deliberately. The real helper is: main.rs prints
        # "oubliette-unlock: <error>" to stderr for a missing or malformed config, a
        # missing persistence partition, a bad salt, or a vault whose slot count does
        # not divide -- and it prints that only for a duress passphrase, which is
        # exactly the tell the hook's `>/dev/null 2>&1` exists to hide.
        #
        # This stub used to exit silently here, which made check 6 vacuous: the only
        # way the two stderr captures could differ was if the *hook itself* wrote
        # something, so the redirection the check is named after was invisible to it.
        # Measured: removing `>/dev/null 2>&1` from the hook's duress invocation left
        # all seven checks passing.
        echo "duress chatter on stderr" >&2
        echo "duress chatter on stdout"
        exit 0
    fi
done
printf '%s' "${ROLE_FOR_STUB:-}"
STUB
    chmod +x "$WORK/usr/lib/oubliette/oubliette-unlock"
    mkdir -p "$WORK/etc/oubliette"
    echo 'OUBLIETTE_PAYLOAD_UUID=1A2B-3C4D' > "$WORK/etc/oubliette/boot.conf"
}

# Run the hook with paths redirected into the work dir.
run_hook() {
    _role="$1"
    _pass="$2"
    sed \
        -e "s|^OUBLIETTE_UNLOCK=.*|OUBLIETTE_UNLOCK=\"$WORK/usr/lib/oubliette/oubliette-unlock\"|" \
        -e "s|^OUBLIETTE_CONF=.*|OUBLIETTE_CONF=\"$WORK/etc/oubliette/boot.conf\"|" \
        -e "s|^DIVERTED_ASKPASS=.*|DIVERTED_ASKPASS=\"$WORK/real-askpass\"|" \
        "$HOOK" > "$WORK/hook"
    chmod +x "$WORK/hook"
    printf '#!/bin/sh\nprintf %%s "%s"\n' "$_pass" > "$WORK/real-askpass"
    chmod +x "$WORK/real-askpass"
    : > "$WORK/log"
    : > "$WORK/stdin"
    ROLE_FOR_STUB="$_role" STUB_LOG="$WORK/log" STUB_STDIN="$WORK/stdin" \
        "$WORK/hook" "Passphrase: " 2> "$WORK/stderr"
}

make_stub

# 1 + 3: a normal role passes the passphrase through and does not fire duress.
out=$(run_hook normal "correct horse")
[ "$out" = "correct horse" ] || fail "normal: passphrase was altered: '$out'"
grep -q "DURESS EXECUTED" "$WORK/log" && fail "normal role executed duress"
ok "a normal role passes the passphrase through and does not fire duress"

# 2: a duress role fires the duress action, and still emits the passphrase.
out=$(run_hook duress "panic phrase")
[ "$out" = "panic phrase" ] || fail "duress: passphrase was altered: '$out'"
grep -q "DURESS EXECUTED" "$WORK/log" || fail "duress role did not execute duress"
ok "a duress role executes the duress action"

# 6: and says nothing a normal unlock would not.
duress_err=$(cat "$WORK/stderr")
out=$(run_hook normal "panic phrase")
normal_err=$(cat "$WORK/stderr")
[ "$duress_err" = "$normal_err" ] || fail "duress stderr differs from normal: '$duress_err' vs '$normal_err'"
ok "a duress unlock produces no output a normal one does not"

# 5: the passphrase goes on stdin, never argv.
run_hook duress "secret-sauce" > /dev/null
grep -q "secret-sauce" "$WORK/log" && fail "passphrase leaked into the helper's argv"
grep -q "secret-sauce" "$WORK/stdin" || fail "passphrase did not reach the helper's stdin"
ok "the passphrase reaches the helper on stdin and never in argv"

# 4: a missing helper must not break a legitimate unlock.
mv "$WORK/usr/lib/oubliette/oubliette-unlock" "$WORK/helper-moved-aside"
out=$(run_hook normal "still works")
[ "$out" = "still works" ] || fail "a missing helper broke the unlock: '$out'"
ok "a missing helper does not break a legitimate unlock"
mv "$WORK/helper-moved-aside" "$WORK/usr/lib/oubliette/oubliette-unlock"

# 4b: and so must a missing config.
mv "$WORK/etc/oubliette/boot.conf" "$WORK/conf-moved-aside"
out=$(run_hook normal "also works")
[ "$out" = "also works" ] || fail "a missing config broke the unlock: '$out'"
ok "a missing config does not break a legitimate unlock"
mv "$WORK/conf-moved-aside" "$WORK/etc/oubliette/boot.conf"

# A no-match (empty role) behaves like normal.
out=$(run_hook "" "wrong one")
[ "$out" = "wrong one" ] || fail "no-match altered the passphrase: '$out'"
grep -q "DURESS EXECUTED" "$WORK/log" && fail "a non-matching passphrase executed duress"
ok "a non-matching passphrase passes through and fires nothing"

echo
echo "$pass_count checks passed"
