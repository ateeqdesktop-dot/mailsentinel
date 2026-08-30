# MailSentinel

**Local, deterministic DMARC aggregate-report gates for domain owners.**

DMARC aggregate reports show which systems send mail claiming a domain and whether SPF/DKIM authentication succeeds, but they arrive as XML and are difficult to turn into an actionable release-style decision. MailSentinel parses one report locally, summarizes message volume and pass rate, detects sources outside an explicit allowlist, and fails a CI or scheduled job when the authentication posture crosses a configured threshold.

> MailSentinel is an analysis and alerting aid, not a replacement for DNS administration, mail-provider investigation, or security advice.

## Why it exists

`parsedmarc` is a mature Python module and CLI that supports aggregate and forensic reports, inbox ingestion, compressed files, dashboards, and many storage integrations. `dmarc-cat` is a focused Go utility for decoding and displaying DMARC XML. MailSentinel deliberately occupies a smaller boundary: **a dependency-free, offline, deterministic policy gate for one report or a directory of reports**, with no IMAP credentials, dashboard, database, DNS resolution, or network call.

## Features

| Capability | Behavior |
|---|---|
| Parsing | bounded DMARC aggregate XML using Go `encoding/xml` |
| Summary | domain, published policy, records, messages, source count, pass rate |
| Detection | unauthorized source, dual SPF/DKIM failure, minimum pass-rate breach |
| Policy | repeatable source allowlist and minimum pass-rate threshold |
| Output | human-readable Markdown or stable JSON |
| Safety | 10 MiB input bound, no network, no credential access, no DNS resolution |
| Integration | non-zero exit code when findings exist |

## Quick start

```bash
go build -o mailsentinel ./cmd/mailsentinel
./mailsentinel --format markdown --min-pass-rate 0.95 report.xml
./mailsentinel --format json --allow-source 192.0.2.10 report.xml
```

The default behavior is intentionally conservative: any finding exits non-zero. Use the JSON output as an input to a scheduled job, an email-security review, or a repository-owned policy wrapper.

## Architecture

```text
DMARC aggregate XML
        |
 bounded reader + XML decoder
        |
 canonical Report / Record model
        |
 deterministic analyzer
   |        |         |
 summary  allowlist  pass-rate gate
        |
 Markdown / JSON + exit status
```

No report content is uploaded or resolved against external services. Findings contain source IPs and domain-level context because those are the evidence needed to investigate; do not publish reports containing private domain data without review.

## Development

```bash
gofmt -w cmd/mailsentinel/main.go internal/dmarc/*.go
go test ./...
go vet ./...
```

New rules need a stable code, deterministic fingerprint, fixture coverage, and an explanation of false-positive tradeoffs. Keep parsers bounded and avoid network access in the core.

## Roadmap

Future releases can add compressed-report readers, RFC 7489/9990 schema variants, aggregate directories, policy files, SPF/DKIM alignment detail, privacy-preserving source grouping, SARIF-style output, and optional Prometheus metrics. IMAP and DNS integrations should remain explicit adapters rather than hidden defaults.

## License

Apache-2.0. See [LICENSE](LICENSE).
