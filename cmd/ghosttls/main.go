// Command ghosttls is a pure-Go TLS/SSL scanner, a reimplementation of
// testssl.sh. This entrypoint wires the checks (protocols, ciphers, certificate,
// vulnerabilities, HTTP headers, client simulation, rating) to one or many
// targets and the renderers.
package main

import (
	"bufio"
	"crypto/tls"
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
	starttls   string
	sni        string
	timeout    time.Duration
	proxy      string
	grease     bool
	clientCert *tls.Certificate
	serial     bool // run a host's checks sequentially (no intra-host concurrency)
	noCipher   bool
	noCert     bool
	noVuln     bool
	noHTTP     bool
	noALPN     bool
	noSim      bool
	noCurves   bool
	noGREASE   bool
	noInject   bool
	noRating   bool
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
		noCurves    = flag.Bool("no-curves", false, "skip elliptic-curve enumeration")
		noGREASE    = flag.Bool("no-grease", false, "skip the GREASE (RFC 8701) tolerance check")
		noInject    = flag.Bool("no-starttls-inject", false, "skip the STARTTLS command-injection check")
		noRating    = flag.Bool("no-rating", false, "skip the SSL-Labs rating/grade")
		proxy       = flag.String("proxy", "", "HTTP proxy host:port to tunnel probes through (CONNECT)")
		grease      = flag.Bool("grease", false, "send RFC 8701 GREASE values in every probe (not just the GREASE check)")
		clientCert  = flag.String("cert", "", "client certificate PEM file for mutual TLS (needs -key)")
		clientKey   = flag.String("key", "", "client private-key PEM file for mutual TLS (needs -cert)")
		serial      = flag.Bool("serial", false, "run each host's checks sequentially instead of concurrently")
	)
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: ghosttls [flags] <host[:port]>\n       ghosttls [flags] -file targets.txt\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	opts := scanOpts{
		starttls: *starttls, sni: *sni, timeout: *timeout,
		proxy: *proxy, grease: *grease, serial: *serial,
		noCipher: *noCipher, noCert: *noCert, noVuln: *noVuln,
		noHTTP: *noHTTP, noALPN: *noALPN, noSim: *noSim,
		noCurves: *noCurves, noGREASE: *noGREASE, noInject: *noInject, noRating: *noRating,
	}
	if *clientCert != "" || *clientKey != "" {
		if *clientCert == "" || *clientKey == "" {
			fmt.Fprintln(os.Stderr, "ghosttls: -cert and -key must be given together")
			os.Exit(2)
		}
		cert, err := tls.LoadX509KeyPair(*clientCert, *clientKey)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ghosttls: load client certificate: %v\n", err)
			os.Exit(1)
		}
		opts.clientCert = &cert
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
		Proxy:      opts.proxy,
		GREASE:     opts.grease,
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
	if opts.clientCert != nil {
		scanner.UseClientCert(opts.clientCert)
	}

	// Phase A: protocol support must come first (fills the version cache).
	scanner.Protocols(result)

	// Phase B: the two cache-filling prerequisites — cipher enumeration
	// (s.offered) and certificate retrieval (s.cert) — which later checks read.
	runGroup(opts.serial,
		cond(!opts.noCipher, func() { scanner.Ciphers(result) }),
		cond(!opts.noCert, func() { scanner.Certificate(result) }),
	)

	// Phase C: every check that only reads the caches now runs concurrently.
	// ROBOT (in Vulnerabilities) reads s.cert, so Certificate (phase B) precedes it.
	runGroup(opts.serial,
		cond(!opts.noCipher, func() { scanner.Cipherlists(result); scanner.ServerPreference(result) }),
		cond(!opts.noCipher && !opts.noCurves, func() { scanner.Curves(result) }),
		cond(!opts.noVuln, func() { scanner.Vulnerabilities(result) }),
		cond(!opts.noHTTP, func() { scanner.HTTP(result) }),
		cond(!opts.noALPN, func() { scanner.ALPN(result) }),
		cond(!opts.noSim, func() { scanner.ClientSimulation(result) }),
		cond(!opts.noGREASE, func() { scanner.GREASE(result) }),
		cond(!opts.noInject, func() { scanner.StartTLSInjection(result) }),
	)

	// Phase D: rating runs last — it folds protocols, ciphers, cert, vuln
	// findings and the HTTP caps/warnings into a grade. Like testssl's
	// set_rating_state, a meaningful grade requires the cipher checks.
	if !opts.noRating && !opts.noCipher {
		scanner.Rating(result)
	}
	return result
}

// cond returns fn when enabled, else nil (skipped by runGroup).
func cond(enabled bool, fn func()) func() {
	if !enabled {
		return nil
	}
	return fn
}

// runGroup runs the given check functions. When serial is false they run
// concurrently (one goroutine each) and the call returns once all finish; nil
// entries are skipped. Findings go through report.Result.Add, which is
// mutex-guarded, and the scanner's shared slices through locked helpers.
func runGroup(serial bool, fns ...func()) {
	if serial {
		for _, fn := range fns {
			if fn != nil {
				fn()
			}
		}
		return
	}
	var wg sync.WaitGroup
	for _, fn := range fns {
		if fn == nil {
			continue
		}
		wg.Add(1)
		go func(f func()) {
			defer wg.Done()
			f()
		}(fn)
	}
	wg.Wait()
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
