#!/bin/sh
#
# Regression tests for pam_split_token.
#
# The tests build the module, a few helper PAM modules and a harness in a
# temporary directory, then drive real PAM transactions through
# pam_start_confdir(). Run with SANITIZE=address for ASan/LSan.
#
set -eu

top_srcdir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
builddir=$(mktemp -d "${TMPDIR:-/tmp}/pam_split_token_test.XXXXXX")
cleanup() {
    rm -rf "$builddir"
}
trap cleanup 0 1 2 3 15

CC=${CC:-cc}
CFLAGS=${CFLAGS:--O2 -Wall -Wextra -Werror -g -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fstack-clash-protection}
HARDEN_LDFLAGS=${HARDEN_LDFLAGS:--Wl,-z,relro,-z,now,-z,noexecstack}
SANITIZE=${SANITIZE:-}
PAM_CFLAGS=${PAM_CFLAGS:-}
PAM_LIBS=${PAM_LIBS:-}

if [ -z "$PAM_CFLAGS" ] || [ -z "$PAM_LIBS" ]; then
    if command -v pkg-config >/dev/null 2>&1 && pkg-config --exists pam; then
        [ -n "$PAM_CFLAGS" ] || PAM_CFLAGS=$(pkg-config --cflags pam)
        [ -n "$PAM_LIBS" ] || PAM_LIBS=$(pkg-config --libs pam)
    fi
fi
[ -n "$PAM_LIBS" ] || PAM_LIBS="-lpam"

if ! printf '#include <security/pam_appl.h>\n' |
        $CC $PAM_CFLAGS -E - >/dev/null 2>&1; then
    echo "PAM development headers not found." >&2
    echo "Install libpam0g-dev (Debian/Ubuntu) or set PAM_CFLAGS/PAM_LIBS." >&2
    exit 1
fi

SAN_FLAGS=
if [ -n "$SANITIZE" ]; then
    SAN_FLAGS="-fsanitize=$SANITIZE -fno-omit-frame-pointer"
    if [ "$SANITIZE" = "address" ]; then
        ASAN_OPTIONS=${ASAN_OPTIONS:-detect_leaks=1}
        export ASAN_OPTIONS
    fi
fi

module="$builddir/pam_split_token.so"
setter="$builddir/pam_test_setauthtok.so"
setter_once="$builddir/pam_test_setauthtok_once.so"
checker="$builddir/pam_test_checkauthtok.so"
checkenv="$builddir/pam_test_checkenv.so"
dump="$builddir/pam_test_dumpauthtok.so"
harness="$builddir/test_pam_split_token"

build_shared() {
    output=$1
    source=$2
    $CC $CFLAGS $SAN_FLAGS $PAM_CFLAGS -fPIC -shared \
        $HARDEN_LDFLAGS -o "$output" "$source"
}

build_shared "$module" "$top_srcdir/pam_split_token.c"
build_shared "$setter" "$top_srcdir/tests/pam_test_setauthtok.c"
build_shared "$setter_once" "$top_srcdir/tests/pam_test_setauthtok_once.c"
build_shared "$checker" "$top_srcdir/tests/pam_test_checkauthtok.c"
build_shared "$checkenv" "$top_srcdir/tests/pam_test_checkenv.c"
build_shared "$dump" "$top_srcdir/tests/pam_test_dumpauthtok.c"

$CC $CFLAGS $SAN_FLAGS $PAM_CFLAGS -o "$harness" \
    "$top_srcdir/tests/test_pam_split_token.c" $PAM_LIBS $SAN_FLAGS

confdir="$builddir/pam.d"
mkdir -p "$confdir"

write_service() {
    name=$1
    shift
    : > "$confdir/$name"
    for line in "$@"; do
        printf 'auth required %s\n' "$line" >> "$confdir/$name"
    done
}

write_service prompt "$module query_missing_token" "$checker" "$dump"
write_service prompt-only "$module query_missing_token" "$dump"
write_service prompt-checkenv "$module query_missing_token" "$checkenv" "$checker" "$dump"
write_service prompt-arg-order "$module forward_pass query_missing_token" "$checker" "$dump"
write_service prompt-duplicate "$module query_missing_token query_missing_token" "$checker" "$dump"
write_service preset "$setter" "$module" "$checker" "$dump"
write_service preset-only "$setter" "$module" "$dump"
write_service preset-forward "$setter" "$module forward_pass" "$checker" "$dump"
write_service preset-both "$setter" "$module query_missing_token forward_pass" "$checker" "$dump"
write_service preset-query "$setter" "$module query_missing_token" "$checker" "$dump"
write_service preset-unknown "$setter" "$module query_missing_token bogus" "$dump"
write_service preset-clear "$setter" "$module" "$dump"
write_service preset-clear-query "$setter" "$module query_missing_token" "$checker" "$dump"
write_service setter-empty-query "$setter" "$module query_missing_token" "$checker" "$dump"
write_service missing "$module" "$dump"
write_service missing-forward "$module forward_pass" "$dump"
write_service unknown "$module query_missing_token bogus" "$dump"
write_service retry "$module query_missing_token" "$dump"
write_service retry-no-query "$setter_once" "$module" "$dump"
write_service setcred "$module query_missing_token" "$checker" "$dump"

total=0
failures=0

run_test() {
    name=$1
    service=$2
    shift 2
    total=$((total + 1))

    if output=$(env "$@" "$harness" "$confdir" "$service" 2>&1); then
        printf 'ok %d - %s\n' "$total" "$name"
    else
        printf 'not ok %d - %s\n' "$total" "$name"
        printf '%s\n' "$output" | while IFS= read -r line; do
            printf '    %s\n' "$line"
        done
        failures=$((failures + 1))
    fi
}

run_prompt_success() {
    name=$1
    response=$2
    password=$3
    token=$4

    run_test "$name" prompt \
        TEST_CONV_RESPONSE="$response" \
        TEST_EXPECT_RC=0 \
        TEST_EXPECT_TOKEN="$token" \
        TEST_EXPECT_AUTHTOK="$password" \
        PAM_TEST_EXPECTED_AUTHTOK="$password"
}

run_preset_success() {
    name=$1
    authtok=$2
    password=$3
    token=$4

    run_test "$name" preset \
        PAM_TEST_AUTHTOK="$authtok" \
        TEST_EXPECT_RC=0 \
        TEST_EXPECT_TOKEN="$token" \
        TEST_EXPECT_AUTHTOK="$password" \
        PAM_TEST_EXPECTED_AUTHTOK="$password"
}

run_prompt_failure() {
    name=$1
    response=$2

    run_test "$name" prompt-only \
        TEST_CONV_RESPONSE="$response" \
        TEST_EXPECT_RC=7 \
        TEST_EXPECT_TOKEN='<unset>' \
        TEST_EXPECT_AUTHTOK='<unset>'
}

run_preset_failure() {
    name=$1
    authtok=$2

    run_test "$name" preset-only \
        PAM_TEST_AUTHTOK="$authtok" \
        TEST_EXPECT_RC=7 \
        TEST_EXPECT_TOKEN='<unset>' \
        TEST_EXPECT_AUTHTOK="$authtok"
}

echo "# successful splits"

run_prompt_success "prompt-basic" 'correcthorse+654321' 'correcthorse' '654321'
run_preset_success "preset-basic" 'correcthorse+654321' 'correcthorse' '654321'

run_test "prompt-checkenv" prompt-checkenv \
    TEST_CONV_RESPONSE='correcthorse+654321' \
    TEST_EXPECT_RC=0 TEST_EXPECT_TOKEN=654321 TEST_EXPECT_AUTHTOK=correcthorse \
    PAM_TEST_EXPECTED_AUTHTOK=correcthorse PAM_TEST_EXPECTED_TOKEN=654321

run_test "preset-forward-pass" preset-forward \
    PAM_TEST_AUTHTOK='correcthorse+654321' \
    TEST_EXPECT_RC=0 TEST_EXPECT_TOKEN=654321 TEST_EXPECT_AUTHTOK=correcthorse \
    PAM_TEST_EXPECTED_AUTHTOK=correcthorse

run_test "preset-both-args" preset-both \
    PAM_TEST_AUTHTOK='correcthorse+654321' \
    TEST_EXPECT_RC=0 TEST_EXPECT_TOKEN=654321 TEST_EXPECT_AUTHTOK=correcthorse \
    PAM_TEST_EXPECTED_AUTHTOK=correcthorse

run_test "preset-query-no-prompt" preset-query \
    PAM_TEST_AUTHTOK='correcthorse+654321' TEST_CONV_FAIL=1 \
    TEST_EXPECT_RC=0 TEST_EXPECT_TOKEN=654321 TEST_EXPECT_AUTHTOK=correcthorse \
    PAM_TEST_EXPECTED_AUTHTOK=correcthorse

run_test "prompt-arg-order" prompt-arg-order \
    TEST_CONV_RESPONSE='correcthorse+654321' \
    TEST_EXPECT_RC=0 TEST_EXPECT_TOKEN=654321 TEST_EXPECT_AUTHTOK=correcthorse \
    PAM_TEST_EXPECTED_AUTHTOK=correcthorse

run_test "prompt-duplicate-query" prompt-duplicate \
    TEST_CONV_RESPONSE='correcthorse+654321' \
    TEST_EXPECT_RC=0 TEST_EXPECT_TOKEN=654321 TEST_EXPECT_AUTHTOK=correcthorse \
    PAM_TEST_EXPECTED_AUTHTOK=correcthorse

echo "# splitting edge cases"

run_prompt_success "password-with-plus" 'cor+rect+654321' 'cor+rect' '654321'
run_prompt_success "token-with-plus" 'correcthorse+12+34' 'correcthorse+12' '34'
run_prompt_success "one-char-components" 'a+1' 'a' '1'
run_prompt_success "password-with-spaces" '  pass word  +123456' '  pass word  ' '123456'
run_prompt_success "token-with-equals" 'correcthorse+12=34' 'correcthorse' '12=34'
run_prompt_success "token-with-percent" 'correcthorse+%s%n' 'correcthorse' '%s%n'
run_prompt_success "password-with-percent" '%s%n+123456' '%s%n' '123456'
run_prompt_success "utf8" 'påsswörd+123456' 'påsswörd' '123456'

token400=$(printf '%*s' 400 '' | tr ' ' 't')
pass512=$(printf '%*s' 505 '' | tr ' ' 'a')
auth512="${pass512}+bbbbbb"
pass513=$(printf '%*s' 506 '' | tr ' ' 'a')
auth513="${pass513}+bbbbbb"

run_prompt_success "long-token-400" "p+$token400" 'p' "$token400"
run_preset_success "max-length-512" "$auth512" "$pass512" 'bbbbbb'

echo "# environment and state handling"

run_test "preset-stale-env" preset \
    PAM_TEST_AUTHTOK='correcthorse+654321' PAM_TEST_STALE_TOKEN='stale-token' \
    TEST_EXPECT_RC=0 TEST_EXPECT_TOKEN=654321 TEST_EXPECT_AUTHTOK=correcthorse \
    PAM_TEST_EXPECTED_AUTHTOK=correcthorse

run_test "preset-empty-stale-env" preset \
    PAM_TEST_AUTHTOK='correcthorse+654321' PAM_TEST_STALE_TOKEN= \
    TEST_EXPECT_RC=0 TEST_EXPECT_TOKEN=654321 TEST_EXPECT_AUTHTOK=correcthorse \
    PAM_TEST_EXPECTED_AUTHTOK=correcthorse

run_test "preset-query-stale-env" preset-query \
    PAM_TEST_AUTHTOK='correcthorse+654321' PAM_TEST_STALE_TOKEN='stale' \
    TEST_CONV_FAIL=1 \
    TEST_EXPECT_RC=0 TEST_EXPECT_TOKEN=654321 TEST_EXPECT_AUTHTOK=correcthorse \
    PAM_TEST_EXPECTED_AUTHTOK=correcthorse

run_test "empty-authtok-with-query" setter-empty-query \
    PAM_TEST_AUTHTOK='' TEST_CONV_RESPONSE='correcthorse+654321' \
    TEST_EXPECT_RC=0 TEST_EXPECT_TOKEN=654321 TEST_EXPECT_AUTHTOK=correcthorse \
    PAM_TEST_EXPECTED_AUTHTOK=correcthorse

run_test "disallow-null-valid" prompt \
    TEST_CONV_RESPONSE='correcthorse+654321' TEST_DISALLOW_NULL=1 \
    TEST_EXPECT_RC=0 TEST_EXPECT_TOKEN=654321 TEST_EXPECT_AUTHTOK=correcthorse \
    PAM_TEST_EXPECTED_AUTHTOK=correcthorse

run_test "setcred-after-auth" setcred \
    TEST_CONV_RESPONSE='correcthorse+654321' TEST_RUN_SETCRED=1 \
    TEST_EXPECT_RC=0 TEST_EXPECT_TOKEN=654321 TEST_EXPECT_AUTHTOK=correcthorse \
    PAM_TEST_EXPECTED_AUTHTOK=correcthorse

run_test "setcred-preset" preset \
    PAM_TEST_AUTHTOK='correcthorse+654321' TEST_RUN_SETCRED=1 \
    TEST_EXPECT_RC=0 TEST_EXPECT_TOKEN=654321 TEST_EXPECT_AUTHTOK=correcthorse \
    PAM_TEST_EXPECTED_AUTHTOK=correcthorse

run_test "repeat-prompt-50" prompt \
    TEST_CONV_RESPONSE='correcthorse+654321' TEST_REPEAT=50 \
    TEST_EXPECT_RC=0 TEST_EXPECT_TOKEN=654321 TEST_EXPECT_AUTHTOK=correcthorse \
    PAM_TEST_EXPECTED_AUTHTOK=correcthorse

run_test "repeat-preset-50" preset \
    PAM_TEST_AUTHTOK='correcthorse+654321' TEST_REPEAT=50 \
    TEST_EXPECT_RC=0 TEST_EXPECT_TOKEN=654321 TEST_EXPECT_AUTHTOK=correcthorse \
    PAM_TEST_EXPECTED_AUTHTOK=correcthorse

echo "# failure paths"

run_prompt_failure "empty-password-prompt" '+654321'
run_preset_failure "empty-password-preset" '+654321'

run_test "empty-password-with-flag" prompt-only \
    TEST_CONV_RESPONSE='+654321' TEST_DISALLOW_NULL=1 \
    TEST_EXPECT_RC=7 TEST_EXPECT_TOKEN='<unset>' TEST_EXPECT_AUTHTOK='<unset>'

run_prompt_failure "empty-token-prompt" 'correcthorse+'
run_preset_failure "empty-token-preset" 'correcthorse+'
run_prompt_failure "no-plus-prompt" 'correcthorse'
run_preset_failure "no-plus-preset" 'correcthorse'
run_prompt_failure "plus-only-prompt" '+'
run_preset_failure "plus-only-preset" '+'
run_prompt_failure "empty-response-prompt" ''

run_test "missing-authtok-no-query" missing \
    TEST_EXPECT_RC=7 TEST_EXPECT_TOKEN='<unset>' TEST_EXPECT_AUTHTOK='<unset>'

run_test "missing-authtok-forward-pass" missing-forward \
    TEST_EXPECT_RC=7 TEST_EXPECT_TOKEN='<unset>' TEST_EXPECT_AUTHTOK='<unset>'

run_test "too-long-preset-513" preset-only \
    PAM_TEST_AUTHTOK="$auth513" \
    TEST_EXPECT_RC=7 TEST_EXPECT_TOKEN='<unset>' TEST_EXPECT_AUTHTOK="$auth513"

run_test "too-long-prompt-513" prompt-only \
    TEST_CONV_RESPONSE="$auth513" \
    TEST_EXPECT_RC=7 TEST_EXPECT_TOKEN='<unset>' TEST_EXPECT_AUTHTOK='<unset>'

run_test "prompt-conversation-failure" prompt-only \
    TEST_CONV_FAIL=1 \
    TEST_EXPECT_RC=7 TEST_EXPECT_TOKEN='<unset>' TEST_EXPECT_AUTHTOK='<unset>'

run_test "prompt-conversation-null" prompt-only \
    TEST_CONV_NULL=1 \
    TEST_EXPECT_RC=7 TEST_EXPECT_TOKEN='<unset>' TEST_EXPECT_AUTHTOK='<unset>'

run_test "unknown-argument" unknown \
    TEST_EXPECT_RC=4 TEST_EXPECT_TOKEN='<unset>' TEST_EXPECT_AUTHTOK='<unset>'

run_test "unknown-argument-with-authtok" preset-unknown \
    PAM_TEST_AUTHTOK='correcthorse+654321' \
    TEST_EXPECT_RC=4 TEST_EXPECT_TOKEN='<unset>' TEST_EXPECT_AUTHTOK='correcthorse+654321'

run_test "stale-token-cleared-on-failure" preset-only \
    PAM_TEST_AUTHTOK='correcthorse' PAM_TEST_STALE_TOKEN='stale' \
    TEST_EXPECT_RC=7 TEST_EXPECT_TOKEN='<unset>' TEST_EXPECT_AUTHTOK='correcthorse'

run_test "stale-token-cleared-on-config-error" preset-unknown \
    PAM_TEST_AUTHTOK='correcthorse+654321' PAM_TEST_STALE_TOKEN='stale' \
    TEST_EXPECT_RC=4 TEST_EXPECT_TOKEN='<unset>' TEST_EXPECT_AUTHTOK='correcthorse+654321'

run_test "retry-with-query-prompts-again" retry \
    TEST_CONV_RESPONSE='correcthorse+654321' TEST_RUN_TWICE=1 \
    TEST_EXPECT_RC=0 TEST_EXPECT_TOKEN=654321 TEST_EXPECT_AUTHTOK=correcthorse \
    TEST_EXPECT_RC2=0 TEST_EXPECT_TOKEN2=654321 TEST_EXPECT_AUTHTOK2=correcthorse

run_test "retry-without-query-fails" retry-no-query \
    TEST_RUN_TWICE=1 \
    TEST_EXPECT_RC=0 TEST_EXPECT_TOKEN=654321 TEST_EXPECT_AUTHTOK=correcthorse \
    TEST_EXPECT_RC2=7 TEST_EXPECT_TOKEN2='<unset>' TEST_EXPECT_AUTHTOK2='<unset>'

run_test "clear-authtok-no-query" preset-clear \
    PAM_TEST_CLEAR_AUTHTOK=1 \
    TEST_EXPECT_RC=7 TEST_EXPECT_TOKEN='<unset>' TEST_EXPECT_AUTHTOK='<unset>'

run_test "clear-authtok-with-query" preset-clear-query \
    PAM_TEST_CLEAR_AUTHTOK=1 TEST_CONV_RESPONSE='correcthorse+654321' \
    TEST_EXPECT_RC=0 TEST_EXPECT_TOKEN=654321 TEST_EXPECT_AUTHTOK=correcthorse \
    PAM_TEST_EXPECTED_AUTHTOK=correcthorse

echo
if [ "$failures" -ne 0 ]; then
    printf '%d of %d tests failed\n' "$failures" "$total" >&2
    exit 1
fi

printf 'All %d tests passed.\n' "$total"
