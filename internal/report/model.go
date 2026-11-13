// Package report defines the Go-native findings model and renderers/exporters.
//
// The severity scale mirrors testssl.sh's numeric levels (testssl.sh L542-548):
//
//	INFO=0 OK=0 LOW=1 MEDIUM=2 HIGH=3 CRITICAL=4
//
// plus the unranked string-only levels WARN, FATAL and DEBUG.
package report

import (
	"strings"
	"sync"
)

// Severity is the ranked severity of a finding.
type Severity int

const (
	// SevInfo and SevOK both rank 0 in testssl; we keep them distinct for
	// display (OK = good/pass, INFO = neutral note) but equal for filtering.
	SevInfo Severity = iota
	SevOK
	SevLow
	SevMedium
	SevHigh
	SevCritical
	// Unranked levels. They always render regardless of the --severity filter.
	SevWarn
	SevFatal
	SevDebug
)

// rank returns the numeric level testssl uses for --severity filtering.
// INFO and OK are both 0; the unranked levels sort above CRITICAL so a
// threshold filter never hides a warning or error.
func (s Severity) rank() int {
	switch s {
	case SevInfo, SevOK:
		return 0
	case SevLow:
		return 1
	case SevMedium:
		return 2
	case SevHigh:
		return 3
	case SevCritical:
		return 4
	default: // WARN, FATAL, DEBUG
		return 99
	}
}

// String returns the testssl-compatible severity token used in JSON/CSV output.
func (s Severity) String() string {
	switch s {
	case SevInfo:
		return "INFO"
	case SevOK:
		return "OK"
	case SevLow:
		return "LOW"
	case SevMedium:
		return "MEDIUM"
	case SevHigh:
		return "HIGH"
	case SevCritical:
		return "CRITICAL"
	case SevWarn:
		return "WARN"
	case SevFatal:
		return "FATAL"
	case SevDebug:
		return "DEBUG"
	default:
		return "INFO"
	}
}

// ParseSeverity maps a testssl severity token (case-insensitive) to a Severity.
// Unknown tokens map to SevInfo. Used by the --severity threshold flag.
func ParseSeverity(s string) Severity {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "INFO":
		return SevInfo
	case "OK":
		return SevOK
	case "LOW":
		return SevLow
	case "MEDIUM":
		return SevMedium
	case "HIGH":
		return SevHigh
	case "CRITICAL":
		return SevCritical
	case "WARN":
		return SevWarn
	case "FATAL":
		return SevFatal
	case "DEBUG":
		return SevDebug
	default:
		return SevInfo
	}
}

// Finding is a single scan result, mirroring the record passed to testssl's
// fileout(): an id, a severity, the human-readable finding text, and optional
// CVE/CWE/hint metadata.
type Finding struct {
	ID       string   `json:"id"`
	Severity Severity `json:"severity"`
	Finding  string   `json:"finding"`
	CVE      string   `json:"cve,omitempty"`
	CWE      string   `json:"cwe,omitempty"`
	Hint     string   `json:"hint,omitempty"`
}

// Result collects all findings for one scanned target (one host:port/service),
// carrying the identity fields testssl emits on the per-target object in
// --json-pretty output.
type Result struct {
	TargetHost string // the name/URI as supplied on the command line (NODE)
	IP         string // resolved IP (NODEIP)
	Port       string
	RDNS       string // reverse DNS of IP
	Service    string // detected application service (HTTP, SMTP, ...)
	StartTime  int64  // unix seconds
	Findings   []Finding

	mu sync.Mutex // guards Findings for concurrent checks
}

// Add appends a finding to the result. It is the single entry point checks use,
// analogous to testssl's fileout() dispatcher, and is safe for concurrent use
// so a host's checks can run in parallel.
func (r *Result) Add(f Finding) {
	r.mu.Lock()
	r.Findings = append(r.Findings, f)
	r.mu.Unlock()
}

// ShouldShow reports whether a finding at the given severity passes a
// --severity threshold (finding shows if its rank >= threshold rank), matching
// testssl's show_finding() gate (L568-580).
func ShouldShow(f Severity, threshold Severity) bool {
	return f.rank() >= threshold.rank()
}
