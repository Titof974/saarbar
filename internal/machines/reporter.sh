#!/bin/sh
# Reports the packages installed on this machine to saarbar, which checks them for known
# vulnerabilities.  It reads /etc/os-release and the package database, dpkg's or apk's, and
# needs no root: the daily job runs it as nobody.
#
# Where to send the report, and the machine's token, it reads as curl's configuration on its
# descriptor 3, so that the token is never on a command line, where any user reads it with ps.
set -eu

if ! { true <&3; } 2>/dev/null; then
	echo 'saarbar: the reporter reads where to report, and the token, on its descriptor 3' >&2
	exit 2
fi

report() {
	echo '# saarbar machine report 1'
	echo "hostname: $(uname -n)"
	echo '[os-release]'
	if [ -r /etc/os-release ]; then cat /etc/os-release; else cat /usr/lib/os-release; fi
	echo
	if command -v dpkg-query >/dev/null 2>&1; then
		echo '[dpkg]'
		dpkg-query -W -f '${db:Status-Abbrev}\t${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\n'
	fi
	if [ -r /lib/apk/db/installed ]; then
		echo '[apk]'
		grep -E '^([PVAo]:|$)' /lib/apk/db/installed
	fi
}

body=$(mktemp)
answer=$(mktemp)
trap 'rm -f "$body" "$answer"' EXIT
report >"$body"
# -q leaves out the curlrc of whoever runs it: the configuration is the one on descriptor 3.
if ! status=$(curl -q -sS -K - -o "$answer" -w '%{http_code}' -X POST \
	-H 'Content-Type: text/plain' -H 'Accept: text/plain' --data-binary @"$body" <&3); then
	echo 'saarbar: cannot reach the server' >&2
	exit 1
fi
cat "$answer"
case $status in
2*) ;;
*) exit 1 ;;
esac
