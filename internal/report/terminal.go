package report

import (
	"fmt"
	"io"
)

// ColorMode controls ANSI coloring of terminal output, mirroring testssl's
// --color 0|1|2|3.
type ColorMode int

const (
	ColorNone  ColorMode = iota // 0: no escape codes
	ColorBW                     // 1: b/w escape codes (bold/underline only)
	ColorFull                   // 2: color (default)
	ColorExtra                  // 3: color all ciphers
)

// ansi returns the SGR escape for a severity under the given color mode, and a
// reset suffix. For ColorNone/ColorBW no color is applied.
func (s Severity) ansi(mode ColorMode) (prefix, suffix string) {
	if mode < ColorFull {
		return "", ""
	}
	const reset = "\033[0m"
	switch s {
	case SevOK:
		return "\033[1;32m", reset // bright green
	case SevInfo:
		return "", ""
	case SevLow:
		return "\033[33m", reset // yellow/brown
	case SevMedium:
		return "\033[1;33m", reset // bright yellow
	case SevHigh:
		return "\033[1;31m", reset // bright red
	case SevCritical:
		return "\033[7;31m", reset // reverse red
	case SevWarn:
		return "\033[35m", reset // magenta
	case SevFatal:
		return "\033[1;35m", reset
	default:
		return "", ""
	}
}

// TerminalRenderer writes human-readable, optionally colorized findings.
type TerminalRenderer struct {
	W     io.Writer
	Color ColorMode
	// Threshold hides findings below this severity rank (--severity).
	Threshold Severity
}

// Render writes all visible findings for a result in native (non-testssl) form.
func (t *TerminalRenderer) Render(r *Result) {
	for i := range r.Findings {
		f := r.Findings[i]
		if !ShouldShow(f.Severity, t.Threshold) {
			continue
		}
		pfx, sfx := f.Severity.ansi(t.Color)
		// id (left-padded column) then colorized finding text.
		fmt.Fprintf(t.W, "%-34s %s%s%s\n", f.ID, pfx, f.Finding, sfx)
	}
}
