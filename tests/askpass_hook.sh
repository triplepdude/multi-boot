#!/bin/sh
# Exercise boot/initramfs/oubliette-askpass against a stubbed helper.
#
# The hook is the piece that runs in someone's initramfs at a border crossing, so its
# behavior is worth testing rather than reasoning about. A stub helper stands in for
# oubliette-unlock so the logic can be driven without a vault.
#
# Properties checked:
#   1. The passphrase typed is always emitted unchanged, whatever the role.
#   2. The helper is invoked exactly once per passphrase, and with the same arguments,
#      whether the role is duress, normal or nothing at all -- so the time the prompt
#      takes says nothing about the role.
#   3. That one invocation is `--execute-duress`, which scrubs for a duress role and is
#      a no-op otherwise; the hook never asks for the role and never branches on it.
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

# A stub oubliette-unlock. Records how it was called, and behaves as the real helper
# does for the role in ROLE_FOR_STUB: on `--execute-duress` it scrubs -- here, writes
# SCRUBBED to the log -- only for a duress role, exits 0 silently for any other role
# that matched, and exits 1 silently when nothing matched (an empty ROLE_FOR_STUB),
# which is what main.rs does when probe_all finds no slot.
make_stub() {
    mkdir -p "$WORK/usr/lib/oubliette"
    cat > "$WORK/usr/lib/oubliette/oubliette-unlock" <<'STUB'
#!/bin/sh
echo "ARGV: $*" >> "$STUB_LOG"
cat >> "$STUB_STDIN"
for a in "$@"; do
    if [ "$a" = "--execute-duress" ]; then
        [ -n "${ROLE_FOR_STUB:-}" ] || exit 1
        if [ "$ROLE_FOR_STUB" = "duress" ]; then
            echo "SCRUBBED" >> "$STUB_LOG"
            # Noisy on both streams, deliberately. The real helper is: main.rs prints
            # "oubliette-unlock: <error>" to stderr for a missing or malformed config,
            # a missing persistence partition, a bad salt, or a vault whose slot count
            # does not divide -- and a stub that exited silently here made check 6
            # vacuous, because the only way the two stderr captures could then differ
            # was if the *hook itself* wrote something, so the redirection the check is
            # named after was invisible to it. Measured: removing `>/dev/null 2>&1`
            # from the hook's invocation left every check passing.
            echo "duress chatter on stderr" >&2
            echo "duress chatter on stdout"
        fi
        exit 0
    fi
    if [ "$a" = "--print-role" ]; then
        printf '%s' "${ROLE_FOR_STUB:-}"
        exit 0
    fi
done
exit 2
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

# How many times the last run invoked the helper, and with what. One line per call.
calls() { grep -c '^ARGV: ' "$WORK/log" || true; }
argv_of_last_run() { grep '^ARGV: ' "$WORK/log"; }

make_stub

# 1 + 3: a normal role passes the passphrase through, and the helper is told to apply
# the policy -- which for this role is nothing -- rather than asked what the role is.
out=$(run_hook normal "correct horse")
[ "$out" = "correct horse" ] || fail "normal: passphrase was altered: '$out'"
grep -q "SCRUBBED" "$WORK/log" && fail "a normal role was scrubbed"
grep -q -- '--print-role' "$WORK/log" &&
    fail "the hook asked the helper for the role, which is a second derivation it \
then pays for only on some roles: $(argv_of_last_run)"
grep -q -- '--execute-duress' "$WORK/log" ||
    fail "the hook did not hand the passphrase to --execute-duress: $(argv_of_last_run)"
ok "a normal role passes the passphrase through and is handed to --execute-duress"
normal_argv=$(argv_of_last_run)

# 2: a duress role scrubs -- the helper's decision, made inside the one call -- and
# still emits the passphrase.
out=$(run_hook duress "panic phrase")
[ "$out" = "panic phrase" ] || fail "duress: passphrase was altered: '$out'"
grep -q "SCRUBBED" "$WORK/log" || fail "duress role did not reach the scrub"
ok "a duress role reaches the scrub, through the same call"
duress_argv=$(argv_of_last_run)

# THE check for the timing tell. Every helper call is a full Argon2id derivation at the
# vault's cost, so a hook that called the helper twice for a duress passphrase and once
# for anything else took measurably longer to come back for exactly the passphrase it
# must not single out. Exactly one call, for both, and the same call.
[ "$(calls)" = "1" ] ||
    fail "duress: the helper was invoked $(calls) times, expected exactly 1 -- a second \
derivation for one role is a timing tell:
$(argv_of_last_run)"
run_hook normal "panic phrase" > /dev/null
[ "$(calls)" = "1" ] ||
    fail "normal: the helper was invoked $(calls) times, expected exactly 1:
$(argv_of_last_run)"
[ "$duress_argv" = "$normal_argv" ] ||
    fail "the helper is invoked differently for a duress passphrase than for a normal one:
duress: $duress_argv
normal: $normal_argv"
ok "the helper is invoked exactly once per passphrase, identically for every role"

# 6: and says nothing a normal unlock would not.
run_hook duress "panic phrase" > /dev/null
duress_err=$(cat "$WORK/stderr")
run_hook normal "panic phrase" > /dev/null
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

# A no-match (empty role) behaves like normal: the helper exits non-zero in silence,
# the hook passes the passphrase on, and whatever asked for it fails to unlock with it
# in its own words. Still exactly one call, so a wrong passphrase costs the same time.
out=$(run_hook "" "wrong one")
[ "$out" = "wrong one" ] || fail "no-match altered the passphrase: '$out'"
grep -q "SCRUBBED" "$WORK/log" && fail "a non-matching passphrase was scrubbed"
[ "$(calls)" = "1" ] || fail "no-match: the helper was invoked $(calls) times, expected 1"
[ "$(argv_of_last_run)" = "$normal_argv" ] ||
    fail "a non-matching passphrase invoked the helper differently: $(argv_of_last_run)"
ok "a non-matching passphrase passes through, fires nothing, and costs the same one call"

echo
echo "$pass_count checks passed"
