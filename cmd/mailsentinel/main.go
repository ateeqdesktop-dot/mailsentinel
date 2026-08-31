package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/ateeqdesktop-dot/mailsentinel/internal/dmarc"
)

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(value string) error {
	if strings.TrimSpace(value) == "" {
		return errors.New("allow-source cannot be empty")
	}
	*s = append(*s, strings.TrimSpace(value))
	return nil
}

func merge(reports []dmarc.Report) (dmarc.Report, error) {
	if len(reports) == 0 {
		return dmarc.Report{}, errors.New("at least one report is required")
	}
	merged := reports[0]
	for _, report := range reports[1:] {
		if report.Policy.Domain != merged.Policy.Domain {
			return dmarc.Report{}, fmt.Errorf("reports contain different domains: %q and %q", merged.Policy.Domain, report.Policy.Domain)
		}
		merged.Records = append(merged.Records, report.Records...)
	}
	return merged, nil
}

func writeMarkdown(w io.Writer, result dmarc.Result) error {
	if _, err := fmt.Fprintf(w, "# MailSentinel report\n\n- Domain: `%s`\n- Policy: `%s`\n- Messages: `%d`\n- Sources: `%d`\n- Pass rate: `%.2f`\n- Findings: `%d`\n\n", result.Summary.Domain, result.Summary.Policy, result.Summary.Messages, result.Summary.Sources, result.Summary.PassRate, len(result.Findings)); err != nil {
		return err
	}
	for _, finding := range result.Findings {
		if _, err := fmt.Fprintf(w, "- **%s** `%s` `%s`: %s\n", strings.ToUpper(finding.Severity), finding.Code, finding.SourceIP, finding.Message); err != nil {
			return err
		}
	}
	return nil
}

func main() {
	format := flag.String("format", "markdown", "output format: markdown, json, or sarif")
	minPassRate := flag.Float64("min-pass-rate", 0.95, "minimum weighted authentication pass rate")
	var allowSources stringList
	flag.Var(&allowSources, "allow-source", "allowed source IP; repeatable")
	flag.Parse()
	if flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: mailsentinel [flags] report.xml [report2.xml ...]")
		os.Exit(2)
	}
	if *minPassRate < 0 || *minPassRate > 1 {
		fmt.Fprintln(os.Stderr, "min-pass-rate must be between 0 and 1")
		os.Exit(2)
	}
	reports := make([]dmarc.Report, 0, flag.NArg())
	for _, path := range flag.Args() {
		file, err := os.Open(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "open %s: %v\n", path, err)
			os.Exit(2)
		}
		report, parseErr := dmarc.Parse(file)
		file.Close()
		if parseErr != nil {
			fmt.Fprintf(os.Stderr, "parse %s: %v\n", path, parseErr)
			os.Exit(2)
		}
		reports = append(reports, report)
	}
	merged, err := merge(reports)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	allowed := make(map[string]bool, len(allowSources))
	for _, source := range allowSources {
		allowed[source] = true
	}
	result := dmarc.Analyze(merged, allowed, *minPassRate)
	switch *format {
	case "json":
		err = json.NewEncoder(os.Stdout).Encode(result)
	case "sarif":
		err = json.NewEncoder(os.Stdout).Encode(dmarc.ToSARIF(result))
	case "markdown":
		err = writeMarkdown(os.Stdout, result)
	default:
		fmt.Fprintln(os.Stderr, "format must be markdown, json, or sarif")
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if len(result.Findings) > 0 {
		os.Exit(1)
	}
}
