package dmarc

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestParseAnalyze(t *testing.T) {
	data, err := os.ReadFile("../../testdata/report.xml")
	if err != nil {
		t.Fatal(err)
	}
	report, err := Parse(strings.NewReader(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(report, map[string]bool{"192.0.2.10": true}, 0.95)
	if result.Summary.Messages != 100 || result.Summary.PassRate != 0.9 {
		t.Fatalf("unexpected summary: %+v", result.Summary)
	}
	if len(result.Findings) != 3 {
		t.Fatalf("expected 3 findings, got %d", len(result.Findings))
	}
	if result.Findings[0].Fingerprint == "" {
		t.Fatal("missing fingerprint")
	}
}

func TestDeterministic(t *testing.T) {
	x := Report{}
	x.Metadata.ReportID = "r"
	x.Policy.Domain = "example.com"
	x.Records = []Record{{}}
	if !reflect.DeepEqual(Analyze(x, nil, 0), Analyze(x, nil, 0)) {
		t.Fatal("analysis is not deterministic")
	}
}

func TestSARIFContract(t *testing.T) {
	report := Report{}
	report.Metadata.ReportID = "r"
	report.Policy.Domain = "example.com"
	report.Records = []Record{{}}
	sarif := ToSARIF(Analyze(report, nil, 0))
	if sarif["version"] != "2.1.0" {
		t.Fatalf("unexpected SARIF version: %#v", sarif["version"])
	}
}

func TestRejectOversize(t *testing.T) {
	_, err := Parse(strings.NewReader(strings.Repeat("x", int(MaxBytes)+1)))
	if err == nil {
		t.Fatal("expected size error")
	}
}
