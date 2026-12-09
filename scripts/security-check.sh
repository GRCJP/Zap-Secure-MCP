#!/usr/bin/env bash
# Security gate for every change (Linux/macOS/CI). Exit code 0 = clean.
#   scripts/security-check.sh [output-dir]
# Needs on PATH (or in $SECTOOLS/bin): pytest ruff mypy bandit gitleaks pip-audit cyclonedx-py.
# Install: pip install --require-hashes -r requirements-dev.lock (a venv built only from the
# locks); gitleaks from its releases (check the SHA-256, see ci/). Round 5b (Sentinel R5-M2):
# semgrep runs from its OWN venv (requirements-semgrep.lock; it pins mcp 1.29.0); point
# $SEMGREP at it, e.g. SEMGREP=/tmp/venv-semgrep/bin/semgrep. Keep tool venvs outside the
# repository (round 6g, Sentinel R6f-L3); venv folders at the repository root are excluded
# from semgrep and gitleaks anyway, so a local .venv never fails the check. Round 6g3
# (Sentinel I-6g2-1, I-6g2-8): the excludes are anchored to the root ('/venv*'), so a source
# folder such as src/venv_helpers/ is still scanned. Round 6g4 (Sentinel I-6g3-3): semgrep's
# skip list is the root-anchored .semgrepignore (tested in tests/test_round6g4.py); no
# exclude arguments here, so there is one list.
set -uo pipefail
cd "$(dirname "$0")/.."
OUT="${1:-security-out}"
mkdir -p "$OUT"
[ -n "${SECTOOLS:-}" ] && export PATH="$SECTOOLS/bin:$PATH"
PY="${PYTHON:-python}"
fail=0
step() {  # step <name> <command...>
  local name="$1"; shift
  printf '\n== %s ==\n$ %s\n' "$name" "$*" | tee -a "$OUT/summary.txt"
  if "$@" >"$OUT/$name.log" 2>&1; then
    echo "PASS $name" | tee -a "$OUT/summary.txt"
  else
    echo "FAIL $name (see $OUT/$name.log)" | tee -a "$OUT/summary.txt"; fail=1
  fi
  tail -n 5 "$OUT/$name.log" | sed 's/^/    /' | tee -a "$OUT/summary.txt"
}
: > "$OUT/summary.txt"
# Exported so the .semgrepignore tests in the pytest step run against this semgrep.
export SEMGREP="${SEMGREP:-semgrep}"
step terms      "$PY" tools/public_terms.py . --counts
step locks      "$PY" tools/lock_agree.py --installed
step pip-check  "$PY" -m pip check
step pytest     "$PY" -m pytest -q -p no:cacheprovider
step ruff       ruff check .
step mypy       mypy zap_mcp
step bandit     bandit -q -r zap_mcp tools scripts -c pyproject.toml
step semgrep    "$SEMGREP" scan --error --metrics=off --disable-version-check \
                  --config p/python --config p/secrets --config p/owasp-top-ten .
step gitleaks   gitleaks dir . --no-banner --redact --config .gitleaks.toml
step pip-audit  pip-audit --require-hashes --disable-pip --strict -r requirements.lock
step pip-audit-dev pip-audit --require-hashes --disable-pip --strict -r requirements-dev.lock
# The semgrep tool venv never ships and only scans this repository. semgrep 1.188.0 (latest)
# pins mcp==1.29.0 and wcmatch~=8.3, so these advisories cannot be fixed there; they are
# accepted for the tool venv only (R5-M2). Any NEW advisory still fails.
step pip-audit-semgrep pip-audit --require-hashes --disable-pip --strict \
                  -r requirements-semgrep.lock --ignore-vuln GHSA-84m7-p3x7-pcfv \
                  --ignore-vuln GHSA-w4fh-qvv9-3v23 --ignore-vuln GHSA-5h93-6whr-6q8j \
                  --ignore-vuln GHSA-rwrf-2pqf-9j8j --ignore-vuln GHSA-qx49-fqc8-xw99 \
                  --ignore-vuln GHSA-53pm-wgxf-c6qf
step sbom       cyclonedx-py requirements requirements.lock --of JSON -o "$OUT/sbom.cdx.json"
step sbom-zap   "$PY" tools/zap_sbom.py --sbom "$OUT/sbom.cdx.json" --zap-version "$(cat ZAP_VERSION)" \
                  -o "$OUT/sbom.cdx.json"
step docs       "$PY" scripts/check_docs.py
echo
if [ "$fail" = 0 ]; then echo "SECURITY CHECK: CLEAN" | tee -a "$OUT/summary.txt";
else echo "SECURITY CHECK: FAILED" | tee -a "$OUT/summary.txt"; fi
exit "$fail"
