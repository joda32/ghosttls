package report

import (
	"bytes"
	"strings"
	"testing"
)

func sampleResult() *Result {
	return &Result{
		TargetHost: "example.com",
		IP:         "93.184.216.34",
		Port:       "443",
		Findings: []Finding{
			{ID: "SSLv3", Severity: SevInfo, Finding: "not offered"},
			{ID: "heartbleed", Severity: SevHigh, Finding: "VULNERABLE", CVE: "CVE-2014-0160", CWE: "CWE-119"},
		},
	}
}

func TestCSVHeaderAndOrder(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteCSV(&buf, []*Result{sampleResult()}, ExportOpts{}, true); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	wantHeader := `"id","fqdn/ip","port","severity","finding","cve","cwe"`
	if lines[0] != wantHeader {
		t.Errorf("header = %s\nwant    %s", lines[0], wantHeader)
	}
	// id, fqdn/ip, port, severity, finding, cve, cwe
	wantRow := `"heartbleed","example.com/93.184.216.34","443","HIGH","VULNERABLE","CVE-2014-0160","CWE-119"`
	if lines[2] != wantRow {
		t.Errorf("row = %s\nwant  %s", lines[2], wantRow)
	}
}

func TestFlatJSONFieldOrder(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFlatJSON(&buf, []*Result{sampleResult()}, ExportOpts{}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	// Field order must be id, ip, port, severity, cve, cwe, finding.
	order := []string{`"id"`, `"ip"`, `"port"`, `"severity"`, `"cve"`, `"cwe"`, `"finding"`}
	last := -1
	for _, f := range order {
		idx := strings.Index(out, f)
		if idx < 0 {
			t.Fatalf("missing field %s", f)
		}
		if idx < last {
			t.Errorf("field %s out of order", f)
		}
		last = idx
	}
	if !strings.Contains(out, `"ip": "example.com/93.184.216.34"`) {
		t.Error("ip field should be fqdn/ip composite")
	}
}

func TestPrettyJSONStructure(t *testing.T) {
	var buf bytes.Buffer
	banner := PrettyBanner{Invocation: "ghosttls", Version: "ghosttls 0.1.0", StartTime: "0"}
	if err := WritePrettyJSON(&buf, banner, []*Result{sampleResult()}, ExportOpts{}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	// Per-target object carries ip/port; findings carry id/severity/cve/cwe/finding
	// and must NOT repeat ip/port (testssl's --json-pretty shape).
	for _, want := range []string{`"targetHost"`, `"ip": "93.184.216.34"`, `"port": "443"`, `"scanResult"`} {
		if !strings.Contains(out, want) {
			t.Errorf("pretty JSON missing %s", want)
		}
	}
	// A finding's severity is the string label, not a number.
	if !strings.Contains(out, `"severity": "HIGH"`) {
		t.Errorf("pretty JSON finding severity should be the label HIGH")
	}
	// Field order within a finding: id, severity, cve, cwe, finding.
	order := []string{`"id": "heartbleed"`, `"severity": "HIGH"`, `"cve": "CVE-2014-0160"`, `"cwe": "CWE-119"`, `"finding": "VULNERABLE"`}
	last := -1
	for _, f := range order {
		idx := strings.Index(out, f)
		if idx < 0 {
			t.Fatalf("pretty JSON missing %s", f)
		}
		if idx < last {
			t.Errorf("pretty JSON field %s out of order", f)
		}
		last = idx
	}
}

func TestSeverityFilter(t *testing.T) {
	if ShouldShow(SevOK, SevLow) {
		t.Error("OK should be hidden at LOW threshold")
	}
	if !ShouldShow(SevHigh, SevLow) {
		t.Error("HIGH should show at LOW threshold")
	}
	if !ShouldShow(SevWarn, SevCritical) {
		t.Error("WARN should always show")
	}
}
