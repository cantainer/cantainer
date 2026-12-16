---
description: >-
  Reference for cant scan's scanner definitions: the scanner, its arguments and placeholders, finished exit codes, converters, and the report record.
---

# Scanner definitions

A scanner definition tells [`cant scan`](../guides/scan-a-can.md) how to run one scanner. It is
a TOML file, `NAME.toml`, in `~/.config/cantainer/scanners/` or else
`/etc/cantainer/scanners/`, used as `cant scan CAN NAME`. A name is letters, digits, `_`, `.`
and `-`; a path is refused, because a definition decides what a scanner may see, and cants
can't write either directory.

```toml
run = "ghcr.io/cantainer/gitleaks"
args = ["dir", "{root}", "--report-format", "sarif", "--report-path", "{out}", "--exit-code", "0"]
ok_exit = [0]

[convert]                      # only for a scanner that doesn't write SARIF
run = "jq"
args = ["-f", "{here}/to-sarif.jq"]
```

## Fields

| Field | Default | Meaning |
|---|---|---|
| `run` | required | The scanner: a cant's name, a manifest's path, a can directory or a registry reference, as `cant run` takes it. Its manifest is its label: network, caches, environment. |
| `args` | `[]` | Its arguments, with placeholders. |
| `ok_exit` | `[0]` | Exit codes that mean the scan finished, whatever it found. Any other code, or a signal, is a failed scan. |
| `convert.run` | none | A cant that reads the scanner's output on standard input and writes SARIF on standard output, exiting 0. |
| `convert.args` | `[]` | Its arguments; the only placeholder allowed is `{here}`. |

Any other key is an error.

## Placeholders

A placeholder is a word in braces. Each one used becomes a `--grant` on the scanner's run, with
exactly the access below, and nothing else is added.

| Placeholder | Stands for | Granted |
|---|---|---|
| `{root}` | the can's installed files, `~/.local/share/cantainer/cans/DIGEST/root` | read |
| `{sbom}` | the can's SBOM, `…/cans/DIGEST/sbom.json` (CycloneDX 1.6) | read |
| `{out}` | `report.sarif` in a fresh private directory; the report is read from it instead of standard output | read-write, that directory only |
| `{here}` | the directory the definition is in, for rule files and converter scripts | read |

Braces that aren't a lowercase word (`{a: .b}`) stay as they are; an unknown word (`{rot}`) is
an error. Text that needs a word in braces belongs in a file under `{here}`.

## What counts as a report

The scanner's output (or the converter's) must be a SARIF 2.1.0 log: JSON, `"version":
"2.1.0"`, at least one run, each with `tool.driver.name`, results (if any) in an array with known
levels. At most 64 MiB is read. Anything else is a failed scan, and nothing is stored.

Results are counted by level (`error`, `warning`, `note`, `none`: a result's own level, else its
rule's default, else `warning`) and, where the result or its rule has GitHub's
`security-severity` property, by band: critical (9.0 and up), high (7.0), medium (4.0), low.

## The record

Next to each stored `TIME-NAME.sarif`, `TIME-NAME.json` records the scan (`record_version` 1):

| Key | What |
|---|---|
| `can` | the reference given, the can's name, version and digest |
| `definition` | `name`, `file` and `sha256` of the definition; for `cant scan CAN -- …`, `name` is null and `command` the command |
| `scanner` | `tool` (`run`, `name`, `version`, `digest`, `network`), the expanded `args`, the `grants`, the `exit` code |
| `converter` | `tool` and `args` likewise, or null |
| `started`, `finished` | UTC times |
| `tools` | each SARIF run's tool, as the report names it |
| `results`, `levels`, `security_severity` | the counts above |

The reports are in the store, `~/.local/share/cantainer/cans/DIGEST/reports/`, which no cant can
write; they go when the can does.

A report pulled with its can (spec/can-format.md §7.1) also has `from`: `signer`, `issuer`,
`logged` (when the transparency log recorded it) and `bundle` (its referrer's digest, so a
second pull doesn't store it again). Reports scanned here have none. `cant scan --predicate
CAN` prints `{"record": …, "sarif": …}` for each report scanned here, the predicate to attest.

`cant scan --list --json CAN` prints the readable records, newest first, as a JSON array: each
record as above, plus `record_file` and `sarif_file` (null when the SARIF file is gone). Records
it can't use are named on standard error.
