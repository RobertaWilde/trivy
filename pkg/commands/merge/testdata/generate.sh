#!/usr/bin/env bash
#
# Generates the acceptance-test fixtures for `trivy merge`.
#
# For every project it creates two Trivy JSON reports:
#   - config-<project>.json : output of `trivy config` (filesystem artifact)
#   - image-<project>.json  : output of `trivy image`  (container image artifact)
#
# The reports deliberately contain overlapping findings, simulating the case
# where the same issue is reported by both scans and must be counted once.
#
# Each project follows the same overlap pattern so that manual verification is
# straightforward:
#   - 2 misconfigurations appear in BOTH reports (duplicates, image side adds
#     layer evidence and an extra occurrence)
#   - 1 misconfiguration appears only in the config report
#   - 1 misconfiguration appears only in the image report
#   - 1 vulnerability appears in both reports
#   - 1 secret appears only in the image report
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

projects=(billing-api auth-service web-frontend)
images=("billing:1.4.0" "auth:2.0.1" "web:3.2.7")

for index in "${!projects[@]}"; do
  project="${projects[$index]}"
  image="${images[$index]}"
  dir="$SCRIPT_DIR/projects/$project"

  cat > "$dir/config-$project.json" <<EOF
{
  "SchemaVersion": 2,
  "ArtifactName": "$project",
  "ArtifactType": "filesystem",
  "Results": [
    {
      "Target": "Dockerfile",
      "Class": "config",
      "Type": "dockerfile",
      "MisconfSummary": {"Successes": 0, "Failures": 3},
      "Misconfigurations": [
        {
          "Type": "dockerfile",
          "ID": "AVD-DS-0001",
          "Title": "No HEALTHCHECK instruction",
          "Severity": "MEDIUM",
          "Status": "FAIL",
          "Message": "Add a HEALTHCHECK instruction",
          "CauseMetadata": {
            "Resource": "Dockerfile.",
            "StartLine": 1,
            "EndLine": 12
          }
        },
        {
          "Type": "dockerfile",
          "ID": "AVD-DS-0002",
          "Title": "No USER instruction",
          "Severity": "HIGH",
          "Status": "FAIL",
          "Message": "Add a USER instruction",
          "CauseMetadata": {
            "Resource": "Dockerfile.",
            "StartLine": 1,
            "EndLine": 12
          }
        },
        {
          "Type": "dockerfile",
          "ID": "AVD-DS-0010",
          "Title": "Config-only issue ($project)",
          "Severity": "LOW",
          "Status": "FAIL",
          "Message": "This issue is only found by the config scan",
          "CauseMetadata": {
            "Resource": "Dockerfile.",
            "StartLine": 13,
            "EndLine": 14
          }
        }
      ]
    }
  ]
}
EOF

  cat > "$dir/image-$project.json" <<EOF
{
  "SchemaVersion": 2,
  "ArtifactName": "$image",
  "ArtifactType": "container_image",
  "Results": [
    {
      "Target": "./Dockerfile",
      "Class": "config",
      "Type": "dockerfile",
      "MisconfSummary": {"Successes": 0, "Failures": 3},
      "Misconfigurations": [
        {
          "Type": "dockerfile",
          "ID": "AVD-DS-0001",
          "Title": "No HEALTHCHECK instruction",
          "Severity": "MEDIUM",
          "Status": "FAIL",
          "Message": "Add a HEALTHCHECK instruction",
          "Layer": {"Digest": "sha256:img-layer-$project-1"},
          "CauseMetadata": {
            "Resource": "Dockerfile.",
            "StartLine": 1,
            "EndLine": 12,
            "Occurrences": [
              {
                "Resource": "Dockerfile.",
                "Filename": "build/context/Dockerfile",
                "Location": {"StartLine": 1, "EndLine": 12}
              }
            ]
          }
        },
        {
          "Type": "dockerfile",
          "ID": "AVD-DS-0002",
          "Title": "No USER instruction",
          "Severity": "HIGH",
          "Status": "FAIL",
          "Message": "Add a USER instruction",
          "Layer": {"Digest": "sha256:img-layer-$project-1"},
          "CauseMetadata": {
            "Resource": "Dockerfile.",
            "StartLine": 1,
            "EndLine": 12
          }
        },
        {
          "Type": "dockerfile",
          "ID": "AVD-DS-0020",
          "Title": "Image-only issue ($project)",
          "Severity": "CRITICAL",
          "Status": "FAIL",
          "Message": "This issue is only found by the image scan",
          "CauseMetadata": {
            "Resource": "Dockerfile.",
            "StartLine": 15,
            "EndLine": 16
          }
        }
      ]
    },
    {
      "Target": "package-lock.json",
      "Class": "lang-pkgs",
      "Vulnerabilities": [
        {
          "VulnerabilityID": "CVE-2024-9999",
          "PkgID": "lodash@4.17.20",
          "PkgName": "lodash",
          "InstalledVersion": "4.17.20",
          "FixedVersion": "4.17.21",
          "Severity": "HIGH",
          "Layer": {"Digest": "sha256:img-layer-$project-2"}
        }
      ]
    },
    {
      "Target": "secrets.env",
      "Class": "secret",
      "Secrets": [
        {
          "RuleID": "aws-access-key-id",
          "Category": "AWS",
          "Severity": "CRITICAL",
          "Title": "AWS Access Key ID",
          "StartLine": 2,
          "EndLine": 2,
          "Match": "AKIAIOSFODNN7EXAMPLE"
        }
      ]
    }
  ]
}
EOF
done

echo "Generated fixtures for ${#projects[@]} projects in $SCRIPT_DIR/projects"
