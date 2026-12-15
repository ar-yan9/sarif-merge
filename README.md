# sarif-merge

Merge SARIF logs from several scanners into one report, collapse the findings they agree on,
and fail a build only on findings that are new since the last run.

A CI job usually runs several scanners (CodeQL, a secrets scanner, a linter, a dependency audit).
Each writes its own SARIF file, each file has its own rule table, and the same problem shows up
two or three times with different rule ids and different paths. `sarif-merge` turns that pile into
one SARIF 2.1.0 log plus a short summary, and it can tell you what is new compared to yesterday.

## What it does

- Reads any number of SARIF 2.1.0 logs.
- Normalises result locations: `file://` URLs, Windows backslashes and `./` prefixes become one
  comparable path, and `--strip-root` drops the CI checkout prefix.
- Resolves rule references, including results that carry only a `ruleIndex` and results that carry
  only a `ruleId` while the tags live in the rule table.
- De-duplicates findings across tools. Two results collapse when they describe the same weakness at
  the same place: same CWE (from `properties.tags`, or from a rule id like `CWE-798`) or same rule
  id, same path, same line and column, same message. The surviving finding lists every scanner that
  reported it.
- Diffs against a baseline log and reports new, unchanged and fixed findings.
- Writes one merged SARIF log with a combined rule table and per-result provenance.
- Gates a build with an exit code.

## Requirements

- .NET 8 SDK or later (built and tested with 8.0.428).

## Build and run from nothing

```bash
git clone https://github.com/ar-yan9/sarif-merge.git
cd sarif-merge
dotnet build --configuration Release
dotnet test --configuration Release
```

Run it against the two example logs in `examples/`:

```bash
dotnet run --project src/SarifMerge -- \
  examples/codeql.sarif examples/secrets.sarif \
  --strip-root /home/runner/work/shop/shop \
  --fail-on warning \
  -o merged.sarif
```

Install it as a global tool if you want `sarif-merge` on your PATH:

```bash
dotnet pack src/SarifMerge -c Release -o ./nupkg
dotnet tool install --global --add-source ./nupkg SarifMerge
```

## Output

Real output from the command above:

```
sarif-merge 1.0.0

inputs
  examples/codeql.sarif             codeql 2.19.3             2 result(s)
  examples/secrets.sarif            secret-scanner 0.9.2      2 result(s)

findings
  raw results             4
  duplicates collapsed    1
  after merge             3

by severity
  error                   3
  warning                 0
  note                    0
  none                    0

top rules
     1  error    CWE-798                       secret-scanner
     1  error    js/hardcoded-credentials      codeql, secret-scanner
     1  error    js/sql-injection              codeql

gate: fail-on warning, all findings
result: FAIL, 3 finding(s) trip the gate (exit 1)
```

The `codeql, secret-scanner` line is the point: CodeQL calls it `js/hardcoded-credentials` and the
secrets scanner calls it `CWE-798`, but both carry the CWE-798 tag, so the two results collapse into
one finding that names both scanners.

## Baseline mode

Pass yesterday's log as `--baseline` and only new findings can fail the build:

```bash
dotnet run --project src/SarifMerge -- \
  examples/secrets.sarif examples/codeql.sarif \
  --baseline examples/codeql.sarif \
  --strip-root /home/runner/work/shop/shop
```

```
findings
  raw results             4
  duplicates collapsed    1
  after merge             3

baseline (examples/codeql.sarif)
  new                     1
  unchanged               2
  fixed                   0

gate: fail-on error, new findings only
result: FAIL, 1 finding(s) trip the gate (exit 1)
```

## Options

| Option | Meaning |
| --- | --- |
| `-o`, `--output <path>` | Write the merged SARIF 2.1.0 log to `<path>`. |
| `--baseline <path>` | Compare against an earlier SARIF log and report new and fixed findings. |
| `--fail-on <level>` | Exit 1 when findings at or above `none`, `note`, `warning` or `error` remain. Default `error`; `none` turns the gate off. |
| `--format <format>` | Console summary as `text` (default) or `json`. |
| `--strip-root <path>` | Drop this prefix from every result location. |
| `--include-suppressed` | Keep results the scanners suppressed. Suppressed findings never trip the gate. |
| `-h`, `--help` | Usage. |
| `--version` | Version. |

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Clean, or nothing at or above the `--fail-on` level. |
| 1 | The gate tripped. |
| 2 | Bad command line. |
| 3 | An input could not be read, is not JSON, or is not SARIF 2.1.0. |

## In CI

```yaml
- name: Security scan
  run: |
    codeql database analyze ... --format=sarif-latest --output=codeql.sarif
    secret-scanner --sarif secrets.sarif .

- name: Merge and gate
  run: |
    dotnet tool install --global --add-source ./nupkg SarifMerge
    sarif-merge codeql.sarif secrets.sarif \
      --baseline baseline.sarif \
      --strip-root "$GITHUB_WORKSPACE" \
      --fail-on warning \
      -o merged.sarif
```

Upload `merged.sarif` as the artifact: it is one valid SARIF log, so the GitHub code scanning
uploader or any SARIF viewer reads it directly.

## How de-duplication decides

A finding is identified by:

1. **weakness**: the CWE set from the rule's `properties.tags` (for example `external/cwe/cwe-798`),
   falling back to a CWE in the rule id, falling back to the rule id itself;
2. **place**: normalised path, start line, start column;
3. **message**: whitespace-collapsed text.

All three must match for two results to collapse. When they do, the merged finding keeps the most
severe level of the group and lists every scanner that reported it. The same rule id at a different
line stays a separate finding, and two different rules on the same line stay separate too.

## What it deliberately does not do

- **It does not rewrite or vendor your SARIF.** The merged log keeps the fields this tool models:
  rule id, level, message, first physical location, rule tags, suppressions. Code flows, fixes,
  related locations, taxonomies, invocations and metrics from the input logs are dropped, so the
  merged file is a summary log, not a full replacement for the originals. Keep the raw logs as
  artifacts if you need everything.
- **It matches on structure, not scanner fingerprints.** `partialFingerprints` are read and ignored
  for matching. Two tools that shift a line number will look like one fixed finding and one new one.
- **It does not translate between formats.** Input must already be SARIF 2.1.0. There is no JUnit,
  Checkstyle or CSV reader, and no converter.
- **It does not decide whether a finding is a true positive.** No triage, no scoring, no severity
  guessing beyond what the scanners already declared.
- **It does not upload anything.** It writes files and exit codes; pushing to code scanning,
  DefectDojo or a dashboard is your CI's job.
- **It does not merge rule metadata deeply.** The merged rule table carries ids only; descriptions,
  help URIs and taxonomies stay in the original logs.
- **It has no opinion on Windows path case.** Paths compare case-sensitively after normalisation.

## Layout

```
src/SarifMerge/
  Cli/       argument parsing, exit codes, the console entry point
  Core/      Finding, Merger, BaselineComparer, Pipeline, MergeOutcome
  Sarif/     SARIF 2.1.0 models, reader, URI normalisation, finding extraction
  Report/    text summary, JSON summary, merged SARIF writer
tests/SarifMerge.Tests/   57 xUnit tests over parsing, merging, baselines and the CLI
examples/                 two small SARIF logs that overlap on one finding
```

The pipeline is pure: `Pipeline.Execute` reads files and returns a `MergeOutcome`; the CLI writes
the report and the exit code. That is what makes the CLI testable without spawning a process.

## License

MIT. See `LICENSE`.
