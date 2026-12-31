#!/bin/sh
# Copyright 2026 TectroLabs L.L.C.
#
# Licensed under the Apache License, Version 2.0 (the "License").
# You may obtain a copy of the License in the file LICENSE or at
# http://www.apache.org/licenses/LICENSE-2.0
# Test of -q and -o /dev/stdout of tsigner (no device needed): the data on standard output is exactly the data, in a
# redirected file and in a pipe, the messages go to standard error (or nowhere with -q), and the error text is not in the data.
# Usage: sh test_quiet.sh <tsigner_quiet_test> <tsigner>
set -e
Q=$1
TS=$2
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
fail=0
check() { if [ "$2" = ok ]; then echo "PASS $1"; else echo "FAIL $1"; fail=1; fi; }
"$Q" expect > "$T/expected"
"$Q" n > "$T/f1" 2> "$T/e1"
cmp -s "$T/expected" "$T/f1" && check "data to a file, no message text inside" ok || check "data to a file, no message text inside" bad
grep -q "message one" "$T/e1" && grep -q "message three" "$T/e1" && check "messages went to standard error" ok || check "messages went to standard error" bad
"$Q" n 2> /dev/null | cmp -s - "$T/f1" && check "data to a pipe is the same" ok || check "data to a pipe is the same" bad
"$Q" q > "$T/f2" 2> "$T/e2"
cmp -s "$T/f1" "$T/f2" && check "quiet: the same standard output" ok || check "quiet: the same standard output" bad
grep -q "message" "$T/e2" && check "quiet: no message text anywhere" bad || check "quiet: no message text anywhere" ok
grep -q "error text" "$T/e2" && check "quiet: errors still on standard error" ok || check "quiet: errors still on standard error" bad
"$TS" -q -l > "$T/o3" 2> /dev/null && check "-q -l is refused" bad || check "-q -l is refused" ok
exit $fail
