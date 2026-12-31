---
description: >-
  Run any security scanner on a can's exact files with cant scan: the scanner is sandboxed too, and its SARIF report is kept with the can.
---

# Scanning a can

`cant scan` runs a scanner on the files of a can, the same bytes `cant run` would start, and
keeps the scanner's report with the can. Any scanner works that writes
[SARIF](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html), the format GitHub
code scanning reads (gitleaks, osv-scanner, grype, trivy, opengrep, semgrep and many more), and
any other through a converter.

> **Status: experimental** (`cant` 0.0.41; reports in `cant inspect` and from the publisher
> since 0.0.42). Requiring reports before a can runs comes next
> ([the plan](https://github.com/cantainer/cantainer/blob/main/design/PLAN-MCP-CANS.md), Phase 7).

## The scanner is sandboxed too

A scanner reads code nobody has vetted yet, so it runs as a cant like any other:

- it sees **the can's files, read-only**, and the paths its arguments name through the
  placeholders below, nothing else of yours;
- everything else is **its own manifest's**: a scanner with no network in its label has none,
  one that fetches a vulnerability database names that host in its allow list, and a scanner
  from a registry is [signed, checked and approved](using-cans.md) like any can.

`cant` ships no scanner and no rules. It runs the one you choose, keeps what it reports, and
refuses anything that isn't a finished SARIF report: a scan that failed never reads as clean.

## Quickstart

```console
$ mkdir -p ~/.config/cantainer/scanners
$ curl -fsSLo ~/.config/cantainer/scanners/gitleaks.toml \
    https://raw.githubusercontent.com/cantainer/cans/main/scanners/gitleaks.toml
$ cant scan ghcr.io/cantainer/server-memory gitleaks
server-memory 2.2.1 (sha256:bd0690…), scanned with gitleaks 8.30.1: no results
report: ~/.local/share/cantainer/cans/bd0690…/reports/20261215T184044Z-gitleaks.sarif
```

`gitleaks` here is a **scanner definition**, a small file that says how to run the scanner;
[cantainer/cans](https://github.com/cantainer/cans/tree/main/scanners) has one for gitleaks
(secrets shipped by mistake), whose scanner is published as a can,
`ghcr.io/cantainer/gitleaks`. The first scan with a scanner from a registry asks you to approve
it, as any can's first run does.

The can is named as for `cant run` or `canx`: a registry reference, a short name such as
`server-memory`, or a can directory (`./x.can`). A cant that runs this system's own programs
(`cant scan grep`) is refused: it has no fixed contents a report could be about.

## Any scanner, without a definition

After `--`, give the scanner (a cant or a can) and its arguments:

```console
$ cant scan server-memory -- ghcr.io/cantainer/gitleaks dir {root} \
    --report-format sarif --report-path {out} --exit-code 0
```

| Placeholder | Stands for | The scanner may |
|---|---|---|
| `{root}` | the can's installed files | read |
| `{sbom}` | the can's SBOM (CycloneDX JSON) | read |
| `{out}` | a file in a fresh directory, to write the report to | write that directory |
| `{here}` | the definition's directory, for rules and converters (definitions only) | read |

Without `{out}`, the report is what the scanner writes to standard output. A scan finished when
the scanner exits 0; a scanner that exits 1 when it finds something needs `--ok-exit 1`.

## Writing a definition

A definition lives in `~/.config/cantainer/scanners/NAME.toml` (or
`/etc/cantainer/scanners/NAME.toml` for every user) and is named, never given as a path:
cants can't write there, so a program can't change how its own scans run.

```toml
# ~/.config/cantainer/scanners/trivy.toml
run = "trivy"                  # a cant you wrote (trivy.toml), or a can reference
args = ["fs", "--format", "sarif", "--output", "{out}", "{root}"]
ok_exit = [0]
```

A scanner that doesn't write SARIF gets a **converter**: another cant that reads the scanner's
output on standard input and writes SARIF. GuardDog (malicious code in npm and PyPI packages)
writes JSON, so a definition for it passes that through the built-in `jq`, with a filter kept
beside the definition (here GuardDog is a can you built yourself):

```toml
# ~/.config/cantainer/scanners/guarddog.toml
run = "/opt/scanners/guarddog.can"
args = ["npm", "scan", "{root}", "--output-format", "json"]

[convert]
run = "jq"
args = ["-f", "{here}/guarddog-to-sarif.jq"]
```

Every field is in the [scanner definition reference](../reference/scanners.md).

## The report

Each scan stores two files in the can's directory, under `reports/`:

- `TIME-NAME.sarif`: the scanner's report, as it wrote it (after the converter, if any);
- `TIME-NAME.json`: the record: the can (name, version, digest), the definition (and its
  SHA-256), the scanner and converter (name, version, digest, network), the arguments and grants
  they ran with, the exit code, the times, and the results counted by level and by
  `security-severity`.

A report is about one digest: a new version of the can starts with none, and the reports go
when `cant gc` removes the can. `cant scan` exits 1 when the scan failed and stores nothing; it
exits 0 when the report was stored, whatever it found.

**Incomplete reports** (`cant` 0.0.68). A scanner can say that it didn't cover everything: a
SARIF run whose invocation has `executionSuccessful: false`. For example, an advisory service
didn't answer, or a package couldn't be looked up. Such a report is kept with its reasons (the
invocation's notifications, up to five) and shown as **incomplete** wherever it appears, never as
clean: `incomplete (OMG didn't answer): no results`. No approval policy accepts it. Reports
stored by an older `cant` are read the same way, from their SARIF.

## Reports from the publisher

A report can also travel with the can, signed by whoever made it. The publisher scans the can,
then attests each report with cosign:

```console
$ cant scan --predicate ./server-memory.can > reports.json       # the reports scanned here
$ jq -c '.[]' reports.json | while read -r p; do
    printf '%s' "$p" > report.json
    cosign attest --yes --type https://cantainer.github.io/cantainer/spec/report/v1 \
      --predicate report.json ghcr.io/you/server-memory@sha256:…
  done
```

When you pull the can, `cant pull` fetches the reports attached to it and keeps those signed by
the signer your [trust policy](using-cans.md#trust-policy) requires for the can itself, about
your platform's build:

```console
$ cant pull ghcr.io/cantainer/server-memory
…
signature: signed by https://github.com/cantainer/cans/.github/workflows/build.yml@refs/heads/main …
reports: 2 signed by https://github.com/cantainer/cans/.github/workflows/build.yml@refs/heads/main (cant inspect ghcr.io/cantainer/server-memory)
```

A report signed by anyone else is left out, and `cant pull` says so. With `signature = "none"`
in the trust policy, no report is kept from the registry: only your own scans count. The
SARIF of a pulled report is checked as a local one's is.

## Reading the reports

`cant inspect` shows the newest report of each scanner, under the can's contents, and where it
comes from: `scanned here`, or `signed by` its signer:

```console
$ cant inspect ghcr.io/cantainer/server-memory
…
reports:  guarddog: 11 results: 3 warning, 8 note (guarddog 3.2.0, converted by jq 0.1.0, 2026-12-15 21:25:35 UTC, 0 days ago; scanned here)
          gitleaks: no results (gitleaks 8.30.1, 2026-12-15 21:25:34 UTC, 0 days ago; signed by https://github.com/cantainer/cans/.github/workflows/build.yml@refs/heads/main)
          2 older: cant scan --list ghcr.io/cantainer/server-memory
```

`cant scan --list CAN` lists every report stored for the can, newest first, with its SARIF
file; `cant scan --list --json CAN` prints the records as a JSON array, for tools. Neither
downloads anything: a can from a registry must have been pulled. A record that can't be read
(another can's, one from a newer `cant`, not JSON) is shown as such, never left out, and so is
a record whose SARIF file is gone.

## Requiring reports

An approval policy for `--approve-if-within` ([Using cans](using-cans.md)) can require
reports before a can runs without asking: each `[[require.report]]` names a scanner, and the
newest report of it for this can and platform must exist and stay within the limits given.

```toml
# ~/.config/cantainer/approve/agent.toml
[allow]
network = ["api.github.com"]

[[require.report]]
scanner      = "gitleaks"
from         = "publisher"
max_age_days = 30
max_level    = "warning"
```

```console
$ canx --approve-if-within agent github-mcp-server
canx: ghcr.io/cantainer/github-mcp-server:latest has a report from gitleaks with 1 error (at most warning allowed) (not within policy agent, ~/.config/cantainer/approve/agent.toml)
```

- `max_severity` counts results by their `security-severity` (GitHub's convention: low,
  medium, high, critical); a result without one isn't counted. `max_level` counts SARIF levels.
- Only the newest report of the scanner counts: a newer clean scan replaces an older one.
- An **incomplete** report never meets a requirement, whatever its counts (`cant` 0.0.68): the
  can is refused with the report's reason, because a scan that didn't cover everything can't
  show that nothing is there.
- `from = "publisher"` takes only reports pulled with the can and signed by its own signer. For
  an agent that is the safer choice: a report scanned here is trusted as much as the person who
  ran `cant scan`.
- A can you approved yourself (`cant approve`, or the prompt) isn't checked against these
  requirements: they belong to the policy, and approval stays your decision.

`cant lint` keeps its findings in the same place, as the report `lint`: what the sandbox
refused during a run and what the label grants that the run never used
([Checking a label](lint-a-label.md)).
