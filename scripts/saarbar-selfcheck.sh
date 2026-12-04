#!/bin/sh
# The two checks are in one script: a new osv-scanner release is usually what clears the
# vulnerabilities reported against the binary in the image, and those vulnerabilities are
# the reason to upgrade the binary.
#
# The image is scanned with the pinned scanner rather than whatever is installed: the
# findings depend on the scanner version, and the pinned one is what the server runs.
set -eu

usage () {
  cat <<'EOF'
Usage: saarbar-selfcheck.sh [--image-only] <image>

Checks the pinned osv-scanner release against the latest published one, and scans
the image for vulnerabilities.  The scan uses the pinned scanner, the same one
the server runs.

Options:
  --image-only      Only scan the image.  A pipeline gating on the image uses it:
                    a scanner release is news to act on, not a defect of the change
                    under test.

Arguments:
  image             The image to scan, which has to be on this host

Environment:
  SAARBAR_IMAGE     The image to scan, when it is not given as the argument
  SAARBAR_SCANNER   An image whose entrypoint is osv-scanner, defaulting to
                    the pinned one

Requires docker and curl.

Exit status:
  0  the pin is current and the image has no known vulnerabilities
  1  a newer release exists, or the image has known vulnerabilities
  2  the check could not be made
EOF
}

release=1
case ${1:-} in
  -h|--help) usage; exit 0 ;;
  --image-only) release=0; shift ;;
  -*) echo "error: no such option: $1" >&2; exit 2 ;;
esac

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
image=${1:-${SAARBAR_IMAGE:-}}
[ -n "$image" ] || { echo 'error: name the image to scan' >&2; exit 2; }
releases=https://api.github.com/repos/google/osv-scanner/releases/latest

command -v docker >/dev/null 2>&1 || { echo 'error: docker is not on the path' >&2; exit 2; }
command -v curl >/dev/null 2>&1 || { echo 'error: curl is not on the path' >&2; exit 2; }

pinned=$(sed -n 's|^ARG OSV_SCANNER_VERSION=\(.*\)|\1|p' "$root/Dockerfile" | head -1)
[ -n "$pinned" ] || { echo 'error: the Dockerfile pins no scanner' >&2; exit 2; }
scanner=${SAARBAR_SCANNER:-ghcr.io/google/osv-scanner:$pinned}

attention=0

# The latest release, which the pin is compared against.  Unauthenticated requests are rate
# limited, a limit this check's cadence does not reach; a rejected request exits 2 rather
# than counting as a current pin.
if [ "$release" = 1 ]; then
  printf '== scanner release\n'
  answer=$(curl -sS --fail "$releases" 2>&1) || {
    printf 'error: cannot read the releases: %s\n' "$answer" >&2
    exit 2
  }
  latest=$(printf '%s' "$answer" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)
  [ -n "$latest" ] || { echo 'error: the releases carry no tag' >&2; exit 2; }

  if [ "$pinned" = "$latest" ]; then
    printf 'pinned %s, which is the current release\n' "$pinned"
  else
    printf 'pinned %s, released %s: update the Dockerfile\n' "$pinned" "$latest"
    attention=1
  fi
fi

# The image is read from an archive: given a tag, `scan image` shells out to the docker
# CLI to fetch it, and the upstream scanner image carries no such binary.
# SAARBAR_SCANNER selects the image that runs the scan, defaulting to the upstream one at
# the pinned version.  Its entrypoint has to be osv-scanner, which rules out the saarbar
# image: that one carries the same scanner binary, but its entrypoint is the server.
printf '\n== %s\n' "$image"
docker image inspect "$image" >/dev/null 2>&1 || {
  printf 'error: no such image; build it first\n' >&2
  exit 2
}

# A template with X's, which both GNU's and BSD's mktemp read the same way.
archive=$(mktemp "${TMPDIR:-/tmp}/saarbar-image.XXXXXX")
trap 'rm -f "$archive"' EXIT INT TERM
docker save "$image" -o "$archive" || { echo 'error: cannot save the image' >&2; exit 2; }

# What the scan accepts, each entry with its reason and expiry.
set +e
docker run --rm -v "$archive:/image.tar:ro" -v "$root/scripts/image-scan.toml:/image-scan.toml:ro" \
  "$scanner" scan image --archive /image.tar --config /image-scan.toml --format table
status=$?
set -e

case $status in
  0) printf 'no known vulnerabilities in this image\n' ;;
  1) printf '\nthe image has known vulnerabilities\n'; attention=1 ;;
  *) printf 'error: the scan failed with status %s\n' "$status" >&2; exit 2 ;;
esac

exit $attention
