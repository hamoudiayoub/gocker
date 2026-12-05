#!/usr/bin/env bash
# Turn the failures of a `go test` log into GitHub Actions error annotations:
# one per failing test (its name and first messages), per failing package and
# per panic. Annotations are readable through the public API and the run page,
# unlike job logs.
#
# Usage: scripts/ci-annotate.sh test.log
set -u
log="${1:?usage: ci-annotate.sh test.log}"
[ -f "$log" ] || exit 0

awk '
function flush() {
	if (msg != "") {
		gsub(/%/, "%25", msg); gsub(/\r/, "%0D", msg); gsub(/\n/, "%0A", msg)
		if (count < 45) print "::error title=" title "::" msg
		count++
	}
	msg = ""; title = ""; lines = 0
}
/^--- FAIL: / || /^    --- FAIL: / {
	flush(); title = $3; msg = $0; capture = 1; next
}
/^panic: / { flush(); title = "panic"; msg = $0; capture = 1; next }
/^FAIL\t/ { flush(); title = "package"; msg = $0; flush(); capture = 0; next }
capture && lines < 12 && /^\s+/ { msg = msg "\n" $0; lines++; next }
capture && !/^\s+/ { flush(); capture = 0 }
END { flush() }
' "$log"
exit 0
