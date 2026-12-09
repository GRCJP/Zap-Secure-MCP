#!/usr/bin/env bash
# Build a release (sdist + wheel), write SHA256SUMS, and sign it.
#   scripts/release.sh                  # build + checksums; signing step is skipped
#   SIGN=gpg GPG_KEY=<key id> scripts/release.sh       # detached ASCII-armoured signature
#   SIGN=sigstore scripts/release.sh    # keyless Sigstore bundle (OIDC identity, Rekor log)
# Run from a clean checkout of a tagged commit in the controlled repository (C-3).
set -euo pipefail
cd "$(dirname "$0")/.."
if [ -d .git ] && [ -n "$(git status --porcelain)" ]; then
  echo "Refusing to release from a dirty tree." >&2; exit 1
fi
rm -rf dist && python -m build --sdist --wheel --outdir dist . >/dev/null
cp requirements.lock dist/
( cd dist && sha256sum ./* > SHA256SUMS )
case "${SIGN:-none}" in
  gpg)      gpg --batch --yes --local-user "${GPG_KEY:?set GPG_KEY}" --armor \
              --detach-sign --output dist/SHA256SUMS.asc dist/SHA256SUMS ;;
  sigstore) python -m sigstore sign --bundle dist/SHA256SUMS.sigstore.json dist/SHA256SUMS ;;
  none)     echo "NOTE: not signed (set SIGN=gpg or SIGN=sigstore)." >&2 ;;
  *)        echo "Unknown SIGN=$SIGN" >&2; exit 1 ;;
esac
cat dist/SHA256SUMS
