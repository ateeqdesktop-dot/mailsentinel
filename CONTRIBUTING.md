# Contributing

Keep parsers bounded, deterministic, and explicit about uncertainty. Every new rule needs a stable code, fixture coverage, deterministic output tests, and documentation of false-positive tradeoffs.

Run `gofmt -w ./cmd ./internal`, `go test ./...`, and `go vet ./...` before opening a pull request. Do not add hidden DNS, IMAP, HTTP, or credential access to the core analyzer.
