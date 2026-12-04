#!/bin/sh
# The GitHub token comes from gh on each run rather than from .env, so it stays in gh's
# credential store and a recreated container never runs without it.
set -eu

usage () {
  cat <<'EOF'
Usage: restart-container.sh [--dev]

Starts the local saarbar container, or recreates it when it runs, with the GitHub token
of the account gh is logged in to.  The other variables come from .env.

Options:
  --dev      build the image with -watch and run it from docker-compose.dev.yml: saarbar
             reads the web assets of this repository from disk
  -h, --help print this help and exit

Requires gh and docker compose, and git with --dev.

Exit status:
  0      the container runs
  other  gh holds no token, or docker compose failed
EOF
}

dev=
case ${1:-} in
  -h|--help) usage; exit 0 ;;
  --dev) dev=1 ;;
  '') ;;
  *) echo "error: no such argument: $1" >&2; exit 1 ;;
esac

token=$(gh auth token) || { echo 'error: gh holds no token; run gh auth login' >&2; exit 1; }

cd "$(dirname "$0")/.."
if [ -z "$dev" ]; then
  SAARBAR_GITHUB_TOKEN=$token docker compose up -d --force-recreate
  exit
fi

# Given -f, compose no longer reads the override on its own.
set -- -f docker-compose.yml
[ -f docker-compose.override.yml ] && set -- "$@" -f docker-compose.override.yml
set -- "$@" -f docker-compose.dev.yml
SAARBAR_VERSION=$(git describe --tags --always --dirty) docker compose "$@" build
SAARBAR_GITHUB_TOKEN=$token docker compose "$@" up -d --force-recreate
