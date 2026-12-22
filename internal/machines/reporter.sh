#!/bin/sh
# Reports the packages installed on this machine to saarbar, which checks them for known
# vulnerabilities.  It reads /etc/os-release, the package database, dpkg's, apk's or rpm's,
# and the names of the kernel's modules, and needs no root: the daily job runs it as nobody.
#
# Where to send the report, and the machine's token, it reads as curl's configuration on its
# descriptor 3, so that the token is never on a command line, where any user reads it with ps.
set -eu

if ! { true <&3; } 2>/dev/null; then
	echo 'saarbar: the reporter reads where to report, and the token, on its descriptor 3' >&2
	exit 2
fi

# SAARBAR_ROOT is where the tests have the kernel's files read; on a machine it is empty.
root=${SAARBAR_ROOT:-}

# modules names the modules of the kernel that runs: those loaded, those it can load, those
# built in it, and those modprobe is told never to load.  Of modprobe's configuration nothing
# else is sent: an "install" line may hold any command.
modules() {
	if [ -r "$root/proc/modules" ]; then
		echo '[modules]'
		cut -d ' ' -f 1 "$root/proc/modules"
	fi
	for list in dep builtin; do
		file=$root/lib/modules/$(uname -r)/modules.$list
		if [ -r "$file" ]; then
			echo "[modules-$list]"
			sed -e 's/:.*//' -e 's,.*/,,' -e 's/\.ko.*//' "$file"
		fi
	done
	# modprobe is root's to run, and out of the path of nobody, who may read what it is told.
	PATH=$PATH:/usr/sbin:/sbin
	if command -v modprobe >/dev/null 2>&1; then
		echo '[modules-blocked]'
		modprobe --showconfig 2>/dev/null |
			grep -E '^install +[^ ]+ +(/usr)?/bin/(true|false)( |$)' | tr -s ' ' | cut -d ' ' -f 2
	fi
}

report() {
	echo '# saarbar machine report 1'
	echo "hostname: $(uname -n)"
	echo '[os-release]'
	if [ -r /etc/os-release ]; then cat /etc/os-release; else cat /usr/lib/os-release; fi
	echo
	# The kernel that runs, which is the one installed last only once the machine is rebooted.
	echo '[kernel]'
	uname -r
	modules
	if command -v dpkg-query >/dev/null 2>&1; then
		echo '[dpkg]'
		dpkg-query -W -f '${db:Status-Abbrev}\t${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\n'
	fi
	if [ -r /lib/apk/db/installed ]; then
		echo '[apk]'
		grep -E '^([PVAo]:|$)' /lib/apk/db/installed
	fi
	if command -v rpm >/dev/null 2>&1; then
		echo '[rpm]'
		rpm -qa --qf '%{NAME}\t%|EPOCH?{%{EPOCH}}:{}|\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n'
		# The scanner matches no RPM package an SBOM names: it reads rpm's own database, as
		# it would in an image, which the server builds of it.  It is sent compressed where
		# gzip is installed, as it is but in the smallest container images.
		for db in /var/lib/rpm/rpmdb.sqlite /var/lib/rpm/Packages /var/lib/rpm/Packages.db \
			/usr/lib/sysimage/rpm/rpmdb.sqlite /usr/lib/sysimage/rpm/Packages.db; do
			if [ -f "$db" ] && [ -r "$db" ]; then
				if command -v gzip >/dev/null 2>&1; then
					echo "[rpmdb $db]"
					gzip -c "$db" | base64
				else
					echo "[rpmdb $db plain]"
					base64 <"$db"
				fi
				break
			fi
		done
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
