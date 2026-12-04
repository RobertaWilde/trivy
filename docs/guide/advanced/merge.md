# Merging and Deduplicating Reports

When a project is scanned more than once - for example with both
`trivy config` and `trivy image` - the same issue can appear in both reports.
Counting the findings of the two reports separately therefore double-counts
the issue.

The `trivy merge` command combines several Trivy JSON reports into one report.
Findings are merged and deduplicated by the affected resource and the rule
that fired, so each issue is counted exactly once. Every scan that
contributed a finding is recorded in the finding's `Sources` field, retaining
the evidence from both reports.

## Quick Start

```bash
# 1. Generate JSON reports with the scans you want to combine
trivy config --format json --output config.json ./
trivy image --format json --output image.json myapp:latest

# 2. Merge them into a single deduplicated report
trivy merge --format json --output merged.json config.json image.json
```

At least two input report files must be provided. The merged report uses the
header (artifact name, type and metadata) of the first input report.

## How Deduplication Works

Findings are grouped by scan target (`Target`, `Class` and `Type`) after
normalizing the file path (for example `./Dockerfile` and `Dockerfile` are
treated as the same target). Within a group, findings are deduplicated by a
key built from the affected resource and the rule:

| Finding type | Deduplication key |
| --- | --- |
| Misconfigurations | File, resource, rule ID, line range and status |
| Vulnerabilities | Target, vulnerability ID, package ID/name, version and path |
| Secrets | Target, rule ID, matched value and line range |
| Licenses | License name and the package or file carrying it |

When two findings share a key, one is kept and the other is merged into it:

- every contributing scan is appended to `Sources`;
- image-side evidence such as the layer digest and extra occurrences is
  preserved;
- missing details (for example a fixed version) are filled in when available.

The `MisconfSummary` is rebuilt from the deduplicated findings, so the
reported failure counts match the number of unique issues.

## Source Attribution

Each merged finding carries a `Sources` array. Findings discovered by a
single scan have one entry; findings discovered by several scans have one
entry per scan:

```json
{
  "ID": "AVD-DS-0001",
  "Status": "FAIL",
  "Layer": { "Digest": "sha256:..." },
  "Sources": [
    { "ArtifactName": "my-project", "ArtifactType": "filesystem", "Target": "Dockerfile" },
    { "ArtifactName": "myapp:latest", "ArtifactType": "container_image", "Target": "./Dockerfile" }
  ]
}
```

The `Sources` field is only populated by `trivy merge` and is omitted from
ordinary single-scan reports, so existing report consumers are unaffected.

## Output Formats

`trivy merge` accepts the same report flags as the scan commands and can
render the merged report in any supported format:

```bash
trivy merge --format table config.json image.json
trivy merge --format sarif --output merged.sarif config.json image.json
```

!!! note
    CycloneDX and SPDX SBOM outputs require the in-memory bill of materials,
    which is not stored in JSON reports. As with `trivy convert`, use the
    JSON, table, SARIF, GitHub or template formats when merging report files.
