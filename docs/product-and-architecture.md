# MailSentinel: Product and Architecture

## Product vision

MailSentinel turns opaque DMARC aggregate XML into a small, reviewable authentication-posture decision. It is designed for domain owners and operators who want a local gate rather than a hosted dashboard or an inbox integration.

## Problem statement

DMARC reports contain useful evidence about senders, authentication, and policy disposition, but XML reports are hard to inspect manually. Existing analyzers are powerful and often integrate with IMAP, Elasticsearch, dashboards, and DNS resolution. A smaller offline boundary is useful for air-gapped review, scheduled scripts, and repository-owned policy.

## Target users and use cases

Mail administrators can inspect one report, security engineers can allowlist approved senders and detect new sources, and platform teams can fail a scheduled job when the aggregate pass rate falls below a threshold. The tool is not an MTA and does not change DNS or mail policy.

## MVP

The MVP safely reads one bounded aggregate XML report, validates required metadata, normalizes records, counts messages and sources, computes a pass rate when DKIM or SPF passes, detects non-allowlisted sources, detects dual authentication failures, and reports a configurable minimum pass-rate breach.

## Component architecture

```text
CLI flags and file path
          |
          v
bounded io.Reader (10 MiB)
          |
          v
encoding/xml parser
          |
          v
Report + Record domain model
          |
          v
pure deterministic analyzer
      |        |        |
 summary  allowlist  threshold
          |
          v
 Markdown / JSON reporter + exit contract
```

The core package has no filesystem writes, DNS resolver, IMAP client, HTTP client, or secret store. The CLI owns file opening and output formatting. This keeps policy semantics testable and allows future integrations to be explicit adapters.

## Security model

Input XML is untrusted. The parser uses `io.LimitReader`, rejects oversized documents, uses `encoding/xml` rather than dynamic evaluation, validates required report metadata, and avoids network or credential access. Findings include source IPs and domains because they are operational evidence; operators should treat reports as sensitive.

## Error flow

Unreadable files and invalid XML exit with usage/error status 2. Valid reports with policy findings render their complete report and exit 1. Valid reports with no findings exit 0. This distinction supports both human review and automation.

## Performance and scalability

The parser is linear in input size and uses a bounded read. Analysis is linear in record count with a bounded in-memory source set. Future directory processing can aggregate summaries without changing the single-report model.

## Roadmap

Planned extensions include compressed report readers, RFC 7489/9990 schema variants, directory aggregation, richer SPF/DKIM alignment detail, policy files, privacy-preserving source grouping, SARIF-style output, and optional Prometheus metrics. IMAP and DNS integrations remain explicit opt-in adapters.
