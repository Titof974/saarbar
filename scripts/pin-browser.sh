#!/bin/sh
# Makes browser/requirements.txt from browser/requirements.in: every package the browser image
# installs, at one version, with the hashes pip holds it to.  It runs in the image's own base,
# so that what is chosen is what that Python takes.  Run it after changing requirements.in, or
# to take the fixes of the packages it brings.  It needs docker and the network.
set -eu
cd "$(dirname "$0")/../browser"
base=$(sed -n 's/^FROM //p' Dockerfile)
made=$(mktemp)
trap 'rm -f "$made"' EXIT
docker run --rm -i "$base" sh -c '
  cd /tmp && cat > requirements.in
  pip install -q --root-user-action=ignore pip-tools==7.5.2 >&2
  CUSTOM_COMPILE_COMMAND=scripts/pin-browser.sh \
    pip-compile -q --generate-hashes --strip-extras --no-emit-index-url -o requirements.txt requirements.in >&2
  cat requirements.txt' < requirements.in > "$made"
grep -q 'sha256:' "$made"
cat "$made" > requirements.txt
