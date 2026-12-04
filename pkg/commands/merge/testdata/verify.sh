#!/usr/bin/env bash
#
# Manual verification for the `trivy merge` acceptance fixtures.
#
# For each of the 3 projects it:
#   1. counts the findings in the two input reports (config scan + image scan)
#   2. runs `trivy merge` on them
#   3. asserts that the merged report contains the manually expected number of
#      unique findings and that every duplicated rule is counted once with two
#      sources and image-side layer evidence retained
#
# Usage:
#   verify.sh [path-to-trivy-binary]
#
# Example:
#   ./verify.sh ../../../../.gotmp/trivy
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TRIVY_BIN="${1:-trivy}"

projects=(billing-api auth-service web-frontend)

# Manually verified expectations, identical for every project:
EXPECTED_MISCONFS=4   # 3 + 3 input misconfigs, 2 shared -> 4 unique
EXPECTED_TOTAL=6      # 4 misconfigs + 1 vulnerability + 1 secret
SHARED_RULES=(AVD-DS-0001 AVD-DS-0002)

failures=0

for project in "${projects[@]}"; do
  dir="$SCRIPT_DIR/projects/$project"
  config_report="$dir/config-$project.json"
  image_report="$dir/image-$project.json"
  merged_report="$(mktemp)"
  trap 'rm -f "$merged_report"' EXIT

  echo "== Checking $project =="

  "$TRIVY_BIN" merge --format json --output "$merged_report" \
    "$config_report" "$image_report" >/dev/null

  read -r misconf_count total_count <<EOF
$(python3 - "$merged_report" <<'PY'
import json, sys
report = json.load(open(sys.argv[1]))
misconfs = total = 0
for result in report["Results"]:
    misconfs += len(result.get("Misconfigurations", []))
    total += sum(len(result.get(field, [])) for field in (
        "Misconfigurations", "Vulnerabilities", "Secrets", "Licenses", "CryptoFindings"))
print(misconfs, total)
PY
)
EOF

  if [[ "$misconf_count" -ne "$EXPECTED_MISCONFS" ]]; then
    echo "  FAIL: expected $EXPECTED_MISCONFS misconfigs, got $misconf_count"
    failures=$((failures + 1))
  else
    echo "  OK: misconfigurations counted once ($misconf_count)"
  fi

  if [[ "$total_count" -ne "$EXPECTED_TOTAL" ]]; then
    echo "  FAIL: expected $EXPECTED_TOTAL total findings, got $total_count"
    failures=$((failures + 1))
  else
    echo "  OK: total findings ($total_count)"
  fi

  for rule in "${SHARED_RULES[@]}"; do
    python3 - "$merged_report" "$rule" <<'PY' || failures=$((failures + 1))
import json, sys
report, rule = json.load(open(sys.argv[1])), sys.argv[2]
matches = [
    m for result in report["Results"]
    for m in result.get("Misconfigurations", [])
    if m["ID"] == rule
]
assert len(matches) == 1, f"{rule} counted {len(matches)} times"
assert len(matches[0].get("Sources", [])) == 2, f"{rule} missing both sources"
assert matches[0].get("Layer", {}).get("Digest"), f"{rule} lost image evidence"
print(f"  OK: {rule} counted once with both sources and layer evidence")
PY
  done
done

if [[ "$failures" -gt 0 ]]; then
  echo "$failures check(s) failed"
  exit 1
fi
echo
echo "All 3 projects match the manually verified expectations."
