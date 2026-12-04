#!/bin/sh
# Ask a saarbar server to check a branch at a commit, and fail when it reports anything.
#
# The server performs the scan itself, so a check asked for here is comparable with the
# ones it makes on a period: the same scanner, the same options, the same suppressions.
set -eu

usage () {
  cat <<'EOF'
Usage: saarbar-check.sh <server-url>

Asks a saarbar server to check a branch at a commit, waits for the result and prints it.

Arguments:
  server-url            the saarbar server to ask

Environment:
  SAARBAR_TOKEN         the token the server accepts for a request.  Required.
  SAARBAR_REPOSITORY    the repository, defaulting to origin's address
  SAARBAR_BRANCH        the branch, defaulting to the checked-out one
  SAARBAR_COMMIT        the commit, defaulting to HEAD
  SAARBAR_PULL_REQUEST  the address of the merge request that asked for the check,
                        shown against it in the dashboard.  Optional.
  SAARBAR_FAIL_ON       the severities that fail this script: any, critical, high,
                        medium, low, or none.  Defaults to high.

Requires curl, and git for what the repository, branch and commit default to.

Exit status:
  0  nothing at or above SAARBAR_FAIL_ON, or the check is still running
  1  vulnerabilities at or above it
  2  the request could not be made
EOF
}

case ${1:-} in
  -h|--help) usage; exit 0 ;;
  -*) echo "error: no such option: $1" >&2; exit 2 ;;
esac

server=${1:-}
[ -n "$server" ] || { echo 'error: name the server to ask' >&2; exit 2; }
[ -n "${SAARBAR_TOKEN:-}" ] || { echo 'error: SAARBAR_TOKEN is not set' >&2; exit 2; }

repository=${SAARBAR_REPOSITORY:-$(git remote get-url origin)}
branch=${SAARBAR_BRANCH:-$(git rev-parse --abbrev-ref HEAD)}
commit=${SAARBAR_COMMIT:-$(git rev-parse HEAD)}
fail_on=${SAARBAR_FAIL_ON:-high}
pull_request=${SAARBAR_PULL_REQUEST:-}

printf 'asking %s to check %s at %s of %s\n' "$server" "$branch" "$commit" "$repository" >&2

if [ -n "$pull_request" ]; then
  body=$(printf '{"repository":"%s","branch":"%s","commit":"%s","pull_request_url":"%s"}' \
      "$repository" "$branch" "$commit" "$pull_request")
else
  body=$(printf '{"repository":"%s","branch":"%s","commit":"%s"}' "$repository" "$branch" "$commit")
fi
status=$(mktemp)
trap 'rm -f "$status"' EXIT

answer=$(curl -sS --fail-with-body -X POST "$server/v1/checks" \
    -H "Authorization: Bearer $SAARBAR_TOKEN" \
    -H 'Content-Type: application/json' \
    -w '%{http_code}' -o "$status" -d "$body") || {
  printf 'error: the server refused the request (%s):\n' "$answer" >&2
  cat "$status" >&2
  exit 2
}

cat "$status"
echo

case $answer in
  202) printf 'the check is still running; read it from the server\n'; exit 0 ;;
  200) ;;
  *)   printf 'error: unexpected answer %s\n' "$answer" >&2; exit 2 ;;
esac

# The counts the server reports are of what it is answerable for: a finding the checkout's
# own configuration suppresses is counted apart and does not fail the job.
count () { sed -n 's/.*"'"$1"'"[[:space:]]*:[[:space:]]*\([0-9]*\).*/\1/p' "$status" | head -1; }
critical=$(count critical); high=$(count high); medium=$(count medium); low=$(count low)
: "${critical:=0}" "${high:=0}" "${medium:=0}" "${low:=0}"

case $fail_on in
  none)     exit 0 ;;
  any)      total=$((critical + high + medium + low)) ;;
  low)      total=$((critical + high + medium + low)) ;;
  medium)   total=$((critical + high + medium)) ;;
  high)     total=$((critical + high)) ;;
  critical) total=$critical ;;
  *) printf 'error: SAARBAR_FAIL_ON is %s, which is not a severity\n' "$fail_on" >&2; exit 2 ;;
esac

if [ "$total" -gt 0 ]; then
  printf '%s vulnerabilities at %s or above\n' "$total" "$fail_on"
  exit 1
fi
