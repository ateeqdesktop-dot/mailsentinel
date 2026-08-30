package dmarc

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"sort"
	"strings"
)

const MaxBytes int64 = 10 * 1024 * 1024

type Report struct {
	XMLName  xml.Name `xml:"feedback"`
	Metadata struct {
		OrgName  string `xml:"org_name"`
		Email    string `xml:"email"`
		ReportID string `xml:"report_id"`
	} `xml:"report_metadata"`
	Policy struct {
		Domain string `xml:"domain"`
		P      string `xml:"p"`
		Pct    int    `xml:"pct"`
	} `xml:"policy_published"`
	Records []Record `xml:"record"`
}

type Record struct {
	Row struct {
		SourceIP string `xml:"source_ip"`
		Count    int    `xml:"count"`
		Policy   struct {
			Disposition string `xml:"disposition"`
			DKIM        string `xml:"dkim"`
			SPF         string `xml:"spf"`
		} `xml:"policy_evaluated"`
	} `xml:"row"`
	Identifiers struct {
		HeaderFrom   string `xml:"header_from"`
		EnvelopeFrom string `xml:"envelope_from"`
	} `xml:"identifiers"`
}

type Finding struct {
	Code        string `json:"code"`
	Severity    string `json:"severity"`
	SourceIP    string `json:"source_ip"`
	Message     string `json:"message"`
	Fingerprint string `json:"fingerprint"`
}

type Summary struct {
	Domain   string  `json:"domain"`
	Policy   string  `json:"policy"`
	Records  int     `json:"records"`
	Messages int     `json:"messages"`
	PassRate float64 `json:"pass_rate"`
	Sources  int     `json:"sources"`
}

type Result struct {
	SchemaVersion int       `json:"schema_version"`
	Summary       Summary   `json:"summary"`
	Findings      []Finding `json:"findings"`
}

func Parse(r io.Reader) (Report, error) {
	var report Report
	limited := io.LimitReader(r, MaxBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return report, fmt.Errorf("read report: %w", err)
	}
	if int64(len(data)) > MaxBytes {
		return report, fmt.Errorf("report exceeds %d bytes", MaxBytes)
	}
	if err := xml.Unmarshal(data, &report); err != nil {
		return report, fmt.Errorf("invalid DMARC XML: %w", err)
	}
	if report.Metadata.ReportID == "" || report.Policy.Domain == "" {
		return report, fmt.Errorf("missing required report metadata or policy domain")
	}
	return report, nil
}

func fingerprint(code, source, msg string) string {
	h := sha256.Sum256([]byte(code + "|" + source + "|" + msg))
	return hex.EncodeToString(h[:])[:16]
}

func Analyze(report Report, allowedSources map[string]bool, minPassRate float64) Result {
	messages, passed := 0, 0
	sources := map[string]bool{}
	findings := []Finding{}
	for _, rec := range report.Records {
		count := rec.Row.Count
		if count < 0 {
			count = 0
		}
		messages += count
		sources[rec.Row.SourceIP] = true
		if rec.Row.Policy.DKIM == "pass" || rec.Row.Policy.SPF == "pass" {
			passed += count
		}
		if len(allowedSources) > 0 && !allowedSources[rec.Row.SourceIP] {
			msg := "source is not present in the configured allowlist"
			findings = append(findings, Finding{"MS001", "high", rec.Row.SourceIP, msg, fingerprint("MS001", rec.Row.SourceIP, msg)})
		}
		if rec.Row.Policy.DKIM != "pass" && rec.Row.Policy.SPF != "pass" {
			msg := "both DKIM and SPF failed for this aggregate record"
			findings = append(findings, Finding{"MS002", "medium", rec.Row.SourceIP, msg, fingerprint("MS002", rec.Row.SourceIP, msg)})
		}
	}
	rate := 1.0
	if messages > 0 {
		rate = float64(passed) / float64(messages)
	}
	if messages > 0 && rate < minPassRate {
		msg := fmt.Sprintf("pass rate %.2f is below configured threshold %.2f", rate, minPassRate)
		findings = append(findings, Finding{"MS003", "high", report.Policy.Domain, msg, fingerprint("MS003", report.Policy.Domain, msg)})
	}
	sort.Slice(findings, func(i, j int) bool {
		return strings.Join([]string{findings[i].Code, findings[i].SourceIP}, "|") < strings.Join([]string{findings[j].Code, findings[j].SourceIP}, "|")
	})
	return Result{1, Summary{report.Policy.Domain, report.Policy.P, len(report.Records), messages, rate, len(sources)}, findings}
}
