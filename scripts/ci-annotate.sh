#!/usr/bin/env bash
# Turn the failures of a `go test -v` log into GitHub Actions error
# annotations: one per failing test with the messages it logged (with -v
# they come between its "=== RUN" and "--- FAIL" lines), one per failing
# package and per panic. Annotations are readable through the public API and
# on the run page, unlike job logs.
#
# Usage: scripts/ci-annotate.sh test.log
set -u
log="${1:?usage: ci-annotate.sh test.log}"
[ -f "$log" ] || exit 0

awk '
function emit(title, msg) {
	gsub(/%/, "%25", msg); gsub(/\r/, "%0D", msg); gsub(/\n/, "%0A", msg)
	if (count < 45) print "::error title=" title "::" msg
	count++
}
/^=== (RUN|CONT|NAME) / { cur = $3; if ($2 == "RUN") { buf[cur] = ""; n[cur] = 0 }; next }
/^ *--- FAIL: / {
	name = $3
	emit(name, $0 (buf[name] != "" ? "\n" buf[name] : ""))
	next
}
/^panic: / { inpanic = 1; pmsg = $0; plines = 0; next }
inpanic && plines < 15 { pmsg = pmsg "\n" $0; plines++; if (plines == 15) { emit("panic", pmsg); inpanic = 0 }; next }
/^FAIL\t/ { if (inpanic) { emit("panic", pmsg); inpanic = 0 }; emit("package", $0); next }
/^    / && cur != "" && n[cur] < 15 { buf[cur] = buf[cur] (buf[cur] == "" ? "" : "\n") $0; n[cur]++ }
END { if (inpanic) emit("panic", pmsg) }
' "$log"
exit 0
