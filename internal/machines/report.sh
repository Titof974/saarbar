#!/bin/sh
# Reports the packages installed on this machine to saarbar, which checks them for known
# vulnerabilities as the machine {{.Machine}}: {{.Page}}
#
# Run as any user, it runs the reporter below once: it reads /etc/os-release and the package
# database, dpkg's, apk's or rpm's, and sends them.  Run as root with "daily", it installs the
# reporter instead, with a job that runs it every day as nobody.  The job runs only what is
# installed here: it never reads a script from the server again.
#
# Nothing runs until the last line is read: a download cut short runs nothing.
set -eu

job={{quote .Job}}
# curl's configuration: where the report goes, and the token it is sent with.  It reaches
# curl on a descriptor, never on its command line, where any user reads it with ps.
config={{quote .Config}}

# SAARBAR_ROOT is where the tests have the files written; on a machine it is empty.
root=${SAARBAR_ROOT:-}
reporter=$root/usr/local/lib/saarbar/$job
secret=$root/etc/saarbar/$job

# The reporter, quoted as the configuration is.  A here-document inside $( ) would do, but
# the bash 3.2 that is macOS's sh reads one for parentheses, and the reporter's case
# patterns, whose ")" opens nothing, would end the substitution there.
code={{quote .Code}}

# cron finds where the daily jobs are: Debian's, Ubuntu's and RHEL's /etc/cron.daily, or
# Alpine's /etc/periodic/daily.
cron() {
	if [ -d "$root/etc/cron.daily" ]; then
		echo "$root/etc/cron.daily"
	elif [ -d "$root/etc/periodic/daily" ]; then
		echo "$root/etc/periodic/daily"
	fi
}

# install writes the reporter, its configuration, which root alone reads, and the job that
# opens the configuration as root and runs the reporter as nobody.  The token is the
# reporter's for the time it runs, never the machine's other users'.
install() {
	dir=$1
	umask 022
	mkdir -p "${reporter%/*}"
	printf '%s\n' "$code" >"$reporter.new"
	chmod 755 "$reporter.new"
	mv -f "$reporter.new" "$reporter"
	umask 077
	mkdir -p "${secret%/*}"
	printf '%s\n' "$config" >"$secret.new"
	mv -f "$secret.new" "$secret"
	umask 022
	printf '%s\n' '#!/bin/sh' \
		"# Reports this machine to saarbar every day, as nobody, with $reporter" \
		"# and, read by root alone, the address and token in $secret." \
		'# Delete the three files to stop.' \
		'cd /' \
		"exec su -s /bin/sh -c '$reporter' nobody 3<'$secret'" >"$dir/$job.new"
	chmod 755 "$dir/$job.new"
	mv -f "$dir/$job.new" "$dir/$job"
}

main() {
	if [ "${1:-}" = daily ]; then
		if [ "$(id -u)" != 0 ]; then
			echo 'saarbar: "daily" installs a job for cron, which takes root: run the command with sudo' >&2
			exit 1
		fi
		dir=$(cron)
		if [ -z "$dir" ]; then
			echo 'saarbar: this machine has no /etc/cron.daily or /etc/periodic/daily: run the command without "daily" from its own scheduler' >&2
			exit 1
		fi
		if ! id nobody >/dev/null 2>&1; then
			echo 'saarbar: this machine has no user nobody, which the daily job runs the reporter as: run the command without "daily" from its own scheduler' >&2
			exit 1
		fi
		install "$dir"
		echo "saarbar: $dir/$job reports this machine every day, as nobody"
		# The first report is the job's own, so that it is seen to work.
		exec sh "$dir/$job"
	fi
	# A job installed before read this script from the server every day, and ran it as root.
	# Run so, it installs the reporter in its place.
	dir=$(cron)
	if [ "$(id -u)" = 0 ] && [ -n "$dir" ] && [ -f "$dir/$job" ] && grep -q '| *sh' "$dir/$job"; then
		install "$dir"
		echo "saarbar: $dir/$job no longer reads its script from the server: it runs $reporter as nobody"
		exec sh "$dir/$job"
	fi
	sh -c "$code" saarbar-reporter </dev/null 3<<SAARBAR_CONFIG
$config
SAARBAR_CONFIG
}

main "$@"
