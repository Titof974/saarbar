#!/bin/sh
# Starts the server the browser tests read: built from this checkout, on an empty database of
# its own, with the stand-in scanner and every watch that reaches the network turned off.
# The tests' setup then gives it what it shows.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
run="$here/.run"
port=${E2E_PORT:-8097}

rm -rf "$run"
mkdir -p "$run/checkouts"
chmod +x "$here/osv-scanner.mjs"
(cd "$here/.." && go build -trimpath -o "$run/saarbar" ./cmd/saarbar)

# Without auth, a server on a loopback address lets whoever reaches it in as its owner.
cat > "$run/config.yaml" <<EOF
listen: 127.0.0.1:$port
database: $run/saarbar.db
workdir: $run/checkouts
timezone: UTC
scanner_path: $here/osv-scanner.mjs
scanner_licenses: false
request_wait: 1m
advisories:
  disabled: true
exploitation:
  disabled: true
# Rebuilt as often as the server allows, so that the branch the setup checks reaches the
# graph within a minute.
graph:
  period: 1m
EOF

# A secret key made for the run, so that the settings that keep a secret, a registry's
# login among them, take one.  None is kept: the database goes with the run.
SAARBAR_SECRET_KEY=$(head -c 32 /dev/urandom | base64)
export SAARBAR_SECRET_KEY

# What the server writes as it runs stays in a file, and is printed only if it stops on an
# error, so that a run's report shows the tests rather than every request.
"$run/saarbar" -config "$run/config.yaml" 2>"$run/stderr.log" || {
  status=$?
  cat "$run/stderr.log" >&2
  exit $status
}
