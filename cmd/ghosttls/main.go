// Command ghosttls is a pure-Go TLS/SSL scanner, a reimplementation of
// testssl.sh. This entrypoint wires the checks (protocols, ciphers, certificate,
// vulnerabilities, HTTP headers, client simulation, rating) to one or many
// targets and the renderers.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"ghosttls/internal/checks"
	"ghosttls/internal/report"
	"ghosttls/internal/tlsx"
)

// scanOpts carries the enabled/disabled checks for a scan.
type scanOpts struct {
	starttls string
	sni      string
	timeout  time.Duration
	noCipher bool
	noCert   bool
	noVuln   bool
	noHTTP   bool
	noALPN   bool
	noSim    bool
	noRating bool
}

func main() {
	var (
		starttls    = flag.String("starttls", "", "STARTTLS protocol (smtp|imap|pop3|ftp|nntp|lmtp)")
		sni         = flag.String("sni", "", "SNI server name (default: target host)")
		severityStr = flag.String("severity", "INFO", "minimum severity to show (INFO|OK|LOW|MEDIUM|HIGH|CRITICAL)")
		colorMode   = flag.Int("color", 2, "color output: 0 none, 1 b/w, 2 color, 3 extra")
		timeout     = flag.Duration("timeout", 6*time.Second, "connect/read timeout")
		format      = flag.String("format", "native", "output format: native|json|json-pretty|csv")
		file        = flag.String("file", "", "scan every host[:port] listed in this file (mass testing)")
		parallel    = flag.Int("parallel", 10, "max concurrent hosts in -file mode")
		noCipher    = flag.Bool("no-ciphers", false, "skip per-protocol cipher enumeration")
		noCert      = flag.Bool("no-cert", false, "skip certificate analysis")
		noVuln      = flag.Bool("no-vuln", false, "skip vulnerability checks")
		noHTTP      = flag.Bool("no-http", false, "skip HTTP header checks (HSTS, security headers, cookies)")
		noALPN      = flag.Bool("no-alpn", false, "skip ALPN/NPN detection")
		noSim       = flag.Bool("no-clientsim", false, "skip client simulation")
		noRating    = flag.Bool("no-rating", false, "skip the SSL-Labs rating/grade")
	)
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: ghosttls [flags] <host[:port]>\n       ghosttls [flags] -file targets.txt\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	opts := scanOpts{
		starttls: *starttls, sni: *sni, timeout: *timeout,
		noCipher: *noCipher, noCert: *noCert, noVuln: *noVuln,
		noHTTP: *noHTTP, noALPN: *noALPN, noSim: *noSim, noRating: *noRating,
	}
	threshold := report.ParseSeverity(*severityStr)

	var targets []string
	switch {
	case *file != "":
		t, err := readTargets(*file)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ghosttls: %v\n", err)
			os.Exit(1)
		}
		targets = t
	case flag.NArg() == 1:
		targets = []string{flag.Arg(0)}
	default:
		flag.Usage()
		os.Exit(2)
	}

	results := scanAll(targets, opts, *parallel)

	if err := renderAll(os.Stdout, *format, report.ColorMode(*colorMode), threshold, results); err != nil {
		fmt.Fprintf(os.Stderr, "ghosttls: render: %v\n", err)
		os.Exit(1)
	}
}

// scanAll scans every target, concurrently when more than one, preserving input
// order in the returned slice.
func scanAll(targets []string, opts scanOpts, parallel int) []*report.Result {
	if len(targets) == 1 {
		return []*report.Result{scanOne(targets[0], opts)}
	}
	if parallel < 1 {
		parallel = 1
	}
	results := make([]*report.Result, len(targets))
	sem := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, t string) {
			defer wg.Done()
			defer func() { <-sem }()
			results[i] = scanOne(t, opts)
		}(i, t)
	}
	wg.Wait()
	return results
}

// scanOne runs the enabled checks against a single target and returns its
// result. Failures to build the scanner are surfaced as a WARN finding so mass
// scans never abort on one bad host.
func scanOne(arg string, opts scanOpts) *report.Result {
	host, port := splitTarget(arg, opts.starttls)
	serverName := opts.sni
	if serverName == "" {
		serverName = host
	}
	ip := host
	if addrs, err := net.LookupHost(host); err == nil && len(addrs) > 0 {
		ip = addrs[0]
	}
	target := tlsx.Target{
		Addr:       net.JoinHostPort(host, port),
		ServerName: serverName,
		Timeout:    opts.timeout,
		StartTLS:   opts.starttls,
	}
	result := &report.Result{
		TargetHost: host,
		IP:         ip,
		Port:       port,
		Service:    serviceName(opts.starttls),
		StartTime:  time.Now().Unix(),
	}
	scanner, err := checks.New(target)
	if err != nil {
		result.Add(report.Finding{ID: "scan", Severity: report.SevFatal, Finding: "could not start scan: " + err.Error()})
		return result
	}

	scanner.Protocols(result)
	if !opts.noCipher {
		scanner.Ciphers(result)
		scanner.Cipherlists(result)
		scanner.ServerPreference(result)
	}
	if !opts.noCert {
		scanner.Certificate(result)
	}
	if !opts.noVuln {
		scanner.Vulnerabilities(result)
	}
	if !opts.noHTTP {
		scanner.HTTP(result)
	}
	if !opts.noALPN {
		scanner.ALPN(result)
	}
	if !opts.noSim {
		scanner.ClientSimulation(result)
	}
	// Rating runs last: it folds protocols, ciphers, cert, vuln findings and the
	// HTTP header caps/warnings into a grade. Like testssl's set_rating_state, a
	// meaningful grade requires the cipher checks.
	if !opts.noRating && !opts.noCipher {
		scanner.Rating(result)
	}
	return result
}

// readTargets reads host[:port] entries from a file, one per line, ignoring
// blank lines and # comments.
func readTargets(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, strings.Fields(line)[0])
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no targets found in %s", path)
	}
	return out, nil
}

// splitTarget splits "host" or "host:port" into host and port, defaulting the
// port by the STARTTLS protocol (or 443 for direct TLS).
func splitTarget(arg, starttls string) (host, port string) {
	if h, p, err := net.SplitHostPort(arg); err == nil {
		return h, p
	}
	return arg, defaultPort(starttls)
}

func defaultPort(starttls string) string {
	switch strings.ToLower(starttls) {
	case "smtp", "lmtp":
		return "25"
	case "imap":
		return "143"
	case "pop3":
		return "110"
	case "ftp":
		return "21"
	case "nntp":
		return "119"
	default:
		return "443"
	}
}

func serviceName(starttls string) string {
	if starttls == "" {
		return "HTTP"
	}
	return strings.ToUpper(starttls)
}

// renderAll renders every result in the requested format.
func renderAll(w *os.File, format string, color report.ColorMode, threshold report.Severity, results []*report.Result) error {
	switch format {
	case "json":
		return report.WriteFlatJSON(w, results, report.ExportOpts{})
	case "json-pretty":
		banner := report.PrettyBanner{
			Invocation: strings.Join(os.Args, " "),
			Version:    "ghosttls 0.1.0",
			StartTime:  fmt.Sprintf("%d", time.Now().Unix()),
		}
		return report.WritePrettyJSON(w, banner, results, report.ExportOpts{})
	case "csv":
		return report.WriteCSV(w, results, report.ExportOpts{}, true)
	default:
		tr := &report.TerminalRenderer{W: w, Color: color, Threshold: threshold}
		for _, r := range results {
			fmt.Fprintf(w, "\nghosttls scan of %s (%s:%s)\n\n", r.TargetHost, r.IP, r.Port)
			tr.Render(r)
		}
		return nil
	}
}
