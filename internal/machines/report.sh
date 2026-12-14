#!/bin/sh
# Reports the packages installed on this machine to saarbar, which checks them for known
# vulnerabilities as the machine {{.Machine}}: {{.Page}}
#
# It reads /etc/os-release and the package database, dpkg's or apk's, sends them, and
# needs no root.  Run as root with "daily", it also installs a job that reports every day.
set -eu

url={{quote .ReportURL}}
token={{quote .Token}}
job={{quote .Job}}
daily={{quote .Daily}}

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

if [ "${1:-}" = daily ]; then
	if [ "$(id -u)" != 0 ]; then
		echo 'saarbar: "daily" installs a job for cron, which takes root: run the command with sudo' >&2
		exit 1
	fi
	if [ -d /etc/cron.daily ]; then
		dir=/etc/cron.daily
	elif [ -d /etc/periodic/daily ]; then
		dir=/etc/periodic/daily
	else
		echo 'saarbar: this machine has no /etc/cron.daily or /etc/periodic/daily: run the command without "daily" from its own scheduler' >&2
		exit 1
	fi
	# The job holds the token: only root reads it.
	umask 077
	printf '#!/bin/sh\n# Reports this machine to saarbar every day.  Delete this file to stop.\n%s\n' "$daily" >"$dir/$job"
	chmod 700 "$dir/$job"
	echo "saarbar: $dir/$job reports this machine every day"
fi

answer=$(mktemp)
trap 'rm -f "$answer"' EXIT
if ! status=$(report | curl -sS -o "$answer" -w '%{http_code}' -X POST \
	-H "Authorization: Bearer $token" -H 'Content-Type: text/plain' -H 'Accept: text/plain' \
	--data-binary @- "$url"); then
	echo "saarbar: cannot reach $url" >&2
	exit 1
fi
cat "$answer"
case $status in
2*) ;;
*) exit 1 ;;
esac
