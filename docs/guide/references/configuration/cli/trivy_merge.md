## trivy merge

Merge multiple Trivy JSON reports and deduplicate findings

### Synopsis

Merge multiple Trivy JSON reports into a single report.

It is intended for workflows where the same project is scanned by more than
one scan type (for example 'trivy config' and 'trivy image'). Findings are
merged and deduplicated by resource and rule, so each issue is counted once.
Every contributing scan is recorded in the 'Sources' field of the merged
findings, retaining the evidence from both reports.

```
trivy merge [flags] RESULT_JSON [RESULT_JSON...]
```

### Examples

```
  # Merge a configuration scan and an image scan of the same project
  $ trivy config --format json --output config.json ./
  $ trivy image --format json --output image.json myapp:latest
  $ trivy merge --format json --output merged.json config.json image.json
```

### Options

```
      --compliance string              compliance report to generate
      --dependency-tree[=true|false]   [EXPERIMENTAL] show dependency origin tree of vulnerable packages
      --exit-code int                  specify exit code when any security issues are found
      --exit-on-eol int                exit with the specified code when the OS reaches end of service/life
  -f, --format string                  format
                                       Allowed values:
                                         - table
                                         - json
                                         - template
                                         - sarif
                                         - cyclonedx
                                         - spdx
                                         - spdx-json
                                         - github
                                         - cosign-vuln
                                        (default "table")
  -h, --help[=true|false]              help for merge
      --ignore-policy string           specify the Rego file path to evaluate each vulnerability
      --ignorefile string              specify .trivyignore file (empty string disables loading) (default ".trivyignore")
      --list-all-pkgs[=true|false]     output all packages in the JSON report regardless of vulnerability (default true)
  -o, --output string                  output file name
      --output-plugin-arg string       [EXPERIMENTAL] output plugin arguments
      --report string                  specify a report format for the output (allowed values: all,summary) (default "all")
  -s, --severity strings               severities of security issues to be displayed
                                       Allowed values:
                                         - UNKNOWN
                                         - LOW
                                         - MEDIUM
                                         - HIGH
                                         - CRITICAL
                                        (default [UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL])
      --show-suppressed[=true|false]   [EXPERIMENTAL] show suppressed vulnerabilities
      --table-mode strings             [EXPERIMENTAL] tables that will be displayed in 'table' format (allowed values: summary,detailed) (default [summary,detailed])
  -t, --template string                output template (file path must have .tpl extension)
```

### Options inherited from parent commands

```
      --cacert string                          Path to PEM-encoded CA certificate file
      --cache-dir string                       cache directory (default "/path/to/cache")
  -c, --config string                          config path (empty string disables loading) (default "trivy.yaml")
  -d, --debug[=true|false]                     debug mode
      --generate-default-config[=true|false]   write the default config to trivy-default.yaml
      --insecure[=true|false]                  allow insecure server connections
  -q, --quiet[=true|false]                     suppress progress bar and log output
      --timeout duration                       timeout (default 5m0s)
  -v, --version[=true|false]                   show version
```

### SEE ALSO

* [trivy](trivy.md)	 - Unified security scanner

