package report

import (
	"fmt"
	"io"
)

// Banner prints the ghosttls wordmark: a little sheet-ghost with a keyhole for a
// face (the TLS/encryption motif), glowing in a cool "secure blue" from a pale
// crown down to a deep indigo hem. Each art row has the same visible width, so
// the text column to its right stays aligned on every row regardless of color.
//
// Color is gated on mode: at ColorFull or above the ghost is drawn with 24-bit
// truecolor; otherwise the same art prints plain so piped/CI output stays clean.
// Intended for the terminal (stderr) ahead of a native-format scan only — never
// for json/csv, which must stay machine-parseable.
func Banner(w io.Writer, mode ColorMode, version string) {
	colorOn := mode >= ColorFull

	tc := func(r, g, b int) string {
		if !colorOn {
			return ""
		}
		return fmt.Sprintf("\x1b[38;2;%d;%d;%dm", r, g, b)
	}
	bold, dim, reset := "", "", ""
	if colorOn {
		bold, dim, reset = "\x1b[1m", "\x1b[2m", "\x1b[0m"
	}

	// The ghost. Dome head, body with a carved keyhole (negative space, so it is
	// width-safe), and a tattered hem. All glyphs are single-width blocks.
	rows := []string{
		"      ▄███▄      ",
		"   ▄█████████▄   ",
		" ▄█████████████▄ ",
		" ███████████████ ",
		" ███████ ███████ ", // keyhole top
		" ██████   ██████ ", // keyhole flare
		" ███████████████ ",
		" ███▀▀██▀▀██▀▀██ ", // hem
	}
	// Top-to-bottom glow: pale cyan crown fading to deep indigo hem.
	ramp := [8][3]int{
		{196, 240, 255},
		{156, 220, 253},
		{116, 198, 250},
		{86, 174, 244},
		{72, 158, 236},
		{60, 140, 226},
		{46, 120, 210},
		{32, 100, 190},
	}

	name := tc(130, 224, 255) // bright cyan wordmark, sits with the ghost
	gray := tc(140, 150, 160) // muted tagline text

	// Right-hand column, keyed by art row.
	text := map[int]string{
		1: fmt.Sprintf("%s%sghosttls%s   %s%s%s", bold, name, reset, dim+gray, version, reset),
		2: fmt.Sprintf("%spure-Go TLS/SSL server scanner%s", dim+gray, reset),
		4: fmt.Sprintf("%sno openssl · zero dependencies%s", dim+gray, reset),
		6: fmt.Sprintf("%spart of the ghostfoundry toolset%s", dim+gray, reset),
	}

	fmt.Fprintln(w)
	for i, row := range rows {
		art := tc(ramp[i][0], ramp[i][1], ramp[i][2]) + row + reset
		fmt.Fprintf(w, "  %s    %s\n", art, text[i])
	}
	fmt.Fprintln(w)
}
