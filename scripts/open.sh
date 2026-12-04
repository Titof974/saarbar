#!/bin/sh
# Opens the local server's dashboard in the default browser, signed in with the token in
# the repository's .env.  Requires open on macOS and xdg-open elsewhere.
set -eu

cd "$(dirname "$0")/.."
token=$(sed -n 's/^SAARBAR_TOKEN=//p' .env)
[ -n "$token" ] || { echo 'error: .env holds no SAARBAR_TOKEN' >&2; exit 1; }
url="http://localhost:8080/dashboard?token=$token"

# By the system and not by which command exists: Debian's open is another program.
case $(uname -s) in
  Darwin) open "$url" ;;
  *) xdg-open "$url" ;;
esac
