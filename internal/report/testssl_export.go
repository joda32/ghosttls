package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// This file implements the testssl.sh-compatible exporters: flat JSON
// (--json), pretty JSON (--json-pretty) and CSV (--csv). Field order and
// column order are reproduced verbatim so existing testssl parsers accept the
// output (testssl.sh fileout_json_finding L1297, fileout_csv_finding L1421).

// WithHints controls whether the optional "hint" field/column is emitted,
// mirroring testssl's --hints.
type ExportOpts struct {
	WithHints bool
}

// --- Flat JSON (--json) -------------------------------------------------------

// flatRecord is one object in the top-level JSON array. The struct field order
// and json tags reproduce testssl's flat finding:
// id, ip(="NODE/NODEIP"), port, severity, cve, cwe, [hint], finding.
type flatRecord struct {
	ID       string `json:"id"`
	IP       string `json:"ip"`
	Port     string `json:"port"`
	Severity string `json:"severity"`
	CVE      string `json:"cve"`
	CWE      string `json:"cwe"`
	Hint     string `json:"hint,omitempty"`
	Finding  string `json:"finding"`
}

// WriteFlatJSON emits one or more results as a single testssl-style flat JSON
// array (wrapped in [...]).
func WriteFlatJSON(w io.Writer, results []*Result, opts ExportOpts) error {
	var recs []flatRecord
	for _, r := range results {
		ipField := r.TargetHost + "/" + r.IP
		for i := range r.Findings {
			f := r.Findings[i]
			rec := flatRecord{
				ID:       f.ID,
				IP:       ipField,
				Port:     r.Port,
				Severity: f.Severity.String(),
				CVE:      f.CVE,
				CWE:      f.CWE,
				Finding:  f.Finding,
			}
			if opts.WithHints {
				rec.Hint = f.Hint
			}
			recs = append(recs, rec)
		}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(recs)
}

// --- Pretty JSON (--json-pretty) ---------------------------------------------

type prettyFinding struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	CVE      string `json:"cve,omitempty"`
	CWE      string `json:"cwe,omitempty"`
	Hint     string `json:"hint,omitempty"`
	Finding  string `json:"finding"`
}

type prettyService struct {
	TargetHost string          `json:"targetHost"`
	IP         string          `json:"ip"`
	Port       string          `json:"port"`
	RDNS       string          `json:"rDNS"`
	Service    string          `json:"service"`
	Findings   []prettyFinding `json:"findings"`
}

// PrettyBanner is the top-level object of a --json-pretty file
// (fileout_pretty_json_banner L1347).
type PrettyBanner struct {
	Invocation string          `json:"Invocation"`
	At         string          `json:"at"`
	Version    string          `json:"version"`
	OpenSSL    string          `json:"openssl"`
	StartTime  string          `json:"startTime"`
	ScanResult []prettyService `json:"scanResult"`
}

// WritePrettyJSON emits the structured --json-pretty document.
func WritePrettyJSON(w io.Writer, banner PrettyBanner, results []*Result, opts ExportOpts) error {
	for _, r := range results {
		svc := prettyService{
			TargetHost: r.TargetHost,
			IP:         r.IP,
			Port:       r.Port,
			RDNS:       r.RDNS,
			Service:    r.Service,
		}
		for i := range r.Findings {
			f := r.Findings[i]
			pf := prettyFinding{
				ID:       f.ID,
				Severity: f.Severity.String(),
				CVE:      f.CVE,
				CWE:      f.CWE,
				Finding:  f.Finding,
			}
			if opts.WithHints {
				pf.Hint = f.Hint
			}
			svc.Findings = append(svc.Findings, pf)
		}
		banner.ScanResult = append(banner.ScanResult, svc)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "     ")
	enc.SetEscapeHTML(false)
	return enc.Encode(banner)
}

// --- CSV (--csv) --------------------------------------------------------------

// csvQuote wraps a field in double quotes, doubling any embedded quotes, to
// match testssl's quoted CSV fields.
func csvQuote(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}

// WriteCSV emits testssl-style CSV. Column order:
// id, fqdn/ip, port, severity, finding, cve, cwe [,hint]  (L1427).
func WriteCSV(w io.Writer, results []*Result, opts ExportOpts, header bool) error {
	if header {
		cols := []string{"id", "fqdn/ip", "port", "severity", "finding", "cve", "cwe"}
		if opts.WithHints {
			cols = append(cols, "hint")
		}
		quoted := make([]string, len(cols))
		for i, c := range cols {
			quoted[i] = csvQuote(c)
		}
		if _, err := fmt.Fprintln(w, strings.Join(quoted, ",")); err != nil {
			return err
		}
	}
	for _, r := range results {
		fqdnIP := r.TargetHost + "/" + r.IP
		for i := range r.Findings {
			f := r.Findings[i]
			fields := []string{
				csvQuote(f.ID),
				csvQuote(fqdnIP),
				csvQuote(r.Port),
				csvQuote(f.Severity.String()),
				csvQuote(f.Finding),
				csvQuote(f.CVE),
				csvQuote(f.CWE),
			}
			if opts.WithHints {
				fields = append(fields, csvQuote(f.Hint))
			}
			if _, err := fmt.Fprintln(w, strings.Join(fields, ",")); err != nil {
				return err
			}
		}
	}
	return nil
}
