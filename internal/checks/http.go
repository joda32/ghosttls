package checks

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"ghosttls/internal/report"
)

// hstsMinSeconds is testssl's HSTS_MIN (180 days), the recommended minimum
// Strict-Transport-Security max-age.
const hstsMinSeconds = 180 * 86400

// HTTP implements the HTTP-layer checks (run_http_header, run_hsts, run_hpkp,
// run_security_headers, run_cookie_flags). It fetches the response once and
// shares it. Applicable only to the HTTP service (not STARTTLS mail, etc.).
func (s *Scanner) HTTP(r *report.Result) {
	if s.Target.StartTLS != "" {
		return
	}
	s.fetchHTTP()
	if !s.http.ok {
		add(r, "HTTP_status_code", report.SevWarn, "could not retrieve HTTP response", "", "")
		return
	}
	add(r, "HTTP_status_code", report.SevInfo, "HTTP status: "+strconv.Itoa(s.http.status), "", "")
	if srv := s.http.header.Get("Server"); srv != "" {
		add(r, "HTTP_headerServer", report.SevInfo, "Server: "+srv, "", "")
	}
	if app := appBanner(s.http.header); app != "" {
		add(r, "HTTP_headerApp", report.SevInfo, "Application: "+app, "", "")
	}
	s.hsts(r)
	s.hpkp(r)
	s.securityHeaders(r)
	s.cookies(r)
	s.breach(r)
}

// appBanner joins the application-framework disclosure headers testssl reports
// as the "Application banner" (ASP.NET, PHP, Rails, etc.).
func appBanner(h http.Header) string {
	var parts []string
	for _, name := range []string{"X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Runtime", "X-Generator", "X-Drupal-Dynamic-Cache"} {
		if v := h.Get(name); v != "" {
			parts = append(parts, name+": "+v)
		}
	}
	return strings.Join(parts, ", ")
}

// breach implements run_breach (CVE-2013-3587): it requests the root path
// advertising every HTTP content-encoding and reports whether the server
// compresses the response (a prerequisite for BREACH). HTTP service only.
func (s *Scanner) breach(r *report.Result) {
	const cve, cwe = "CVE-2013-3587", "CWE-310"
	timeout := s.Target.Timeout
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	tr := &http.Transport{
		TLSClientConfig:     s.httpTLSConfig(),
		DialContext:         (&net.Dialer{Timeout: timeout}).DialContext,
		TLSHandshakeTimeout: timeout,
		DisableKeepAlives:   true,
		DisableCompression:  true, // keep Content-Encoding visible instead of auto-decoding
		Proxy:               s.httpProxy(),
	}
	client := &http.Client{
		Transport:     tr,
		Timeout:       timeout + 4*time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequest(http.MethodGet, "https://"+s.Target.Addr+"/", nil)
	if err != nil {
		return
	}
	req.Host = s.Target.ServerName
	req.Header.Set("User-Agent", "ghosttls")
	req.Header.Set("Accept-Encoding", "gzip, deflate, compress, br")
	req.Header.Set("Accept", "*/*")
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	ce := strings.TrimSpace(strings.ToLower(resp.Header.Get("Content-Encoding")))
	if ce != "" && ce != "identity" {
		add(r, "BREACH", report.SevMedium,
			"potentially VULNERABLE -- HTTP compression ("+ce+") detected (ignore for static pages / no secrets)", cve, cwe)
	} else {
		add(r, "BREACH", report.SevOK, "no gzip/deflate/compress/br HTTP compression (only / tested)", cve, cwe)
	}
}

// fetchHTTP performs a single GET over TLS and caches the response headers.
func (s *Scanner) fetchHTTP() {
	if s.http.fetched {
		return
	}
	s.http.fetched = true
	timeout := s.Target.Timeout
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	tr := &http.Transport{
		TLSClientConfig:     s.httpTLSConfig(),
		DialContext:         (&net.Dialer{Timeout: timeout}).DialContext,
		TLSHandshakeTimeout: timeout,
		DisableKeepAlives:   true,
		Proxy:               s.httpProxy(),
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   timeout + 4*time.Second,
		// Do not follow redirects: we assess the headers served at this URL.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequest(http.MethodGet, "https://"+s.Target.Addr+"/", nil)
	if err != nil {
		return
	}
	req.Host = s.Target.ServerName
	req.Header.Set("User-Agent", "ghosttls")
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	s.http.ok = true
	s.http.status = resp.StatusCode
	s.http.header = resp.Header
}

// hsts implements run_hsts.
func (s *Scanner) hsts(r *report.Result) {
	v := s.http.header.Get("Strict-Transport-Security")
	if v == "" {
		add(r, "HSTS", report.SevLow, "not offered", "", "")
		return
	}
	maxAge, ok := parseMaxAge(v)
	switch {
	case !ok:
		add(r, "HSTS_time", report.SevMedium, "misconfiguration: max-age is not a valid number", "", "")
		s.addWarning("HSTS max-age is misconfigured")
	case maxAge == 0:
		add(r, "HSTS_time", report.SevLow, "HSTS max-age is set to 0 (HSTS disabled)", "", "")
		s.addWarning("HSTS is disabled")
	case maxAge >= hstsMinSeconds:
		add(r, "HSTS_time", report.SevOK,
			strconv.Itoa(maxAge/86400)+" days (="+strconv.Itoa(maxAge)+" s), HSTS offered", "", "")
	default:
		add(r, "HSTS_time", report.SevMedium,
			strconv.Itoa(maxAge)+" s = "+strconv.Itoa(maxAge/86400)+" days is too short (>= "+strconv.Itoa(hstsMinSeconds)+" s recommended)", "", "")
		s.addWarning("HSTS max-age is too short")
	}
	lv := strings.ToLower(v)
	if strings.Contains(lv, "includesubdomains") {
		add(r, "HSTS_subdomains", report.SevOK, "includes subdomains", "", "")
	} else {
		add(r, "HSTS_subdomains", report.SevInfo, "only for this domain", "", "")
	}
	if strings.Contains(lv, "preload") {
		add(r, "HSTS_preload", report.SevOK, "domain IS marked for preloading", "", "")
	} else {
		add(r, "HSTS_preload", report.SevInfo, "domain is NOT marked for preloading", "", "")
	}
}

// hpkp implements a lightweight run_hpkp: HPKP is deprecated and removed from
// browsers, so we report its presence informationally rather than grading it.
func (s *Scanner) hpkp(r *report.Result) {
	switch {
	case s.http.header.Get("Public-Key-Pins") != "":
		add(r, "HPKP", report.SevInfo, "Public-Key-Pins header present (HPKP is deprecated)", "", "")
	case s.http.header.Get("Public-Key-Pins-Report-Only") != "":
		add(r, "HPKP", report.SevInfo, "Public-Key-Pins-Report-Only header present (HPKP is deprecated)", "", "")
	default:
		add(r, "HPKP", report.SevInfo, "No support for HTTP Public Key Pinning (deprecated)", "", "")
	}
}

// securityHeader is one entry in the run_security_headers list.
type securityHeader struct {
	name string
	sev  report.Severity
}

var securityHeaderList = []securityHeader{
	{"X-Frame-Options", report.SevOK},
	{"X-Content-Type-Options", report.SevOK},
	{"Content-Security-Policy", report.SevOK},
	{"X-Content-Security-Policy", report.SevInfo},
	{"X-WebKit-CSP", report.SevInfo},
	{"Content-Security-Policy-Report-Only", report.SevOK},
	{"Expect-CT", report.SevInfo},
	{"Permissions-Policy", report.SevOK},
	{"Cross-Origin-Opener-Policy", report.SevInfo},
	{"Cross-Origin-Resource-Policy", report.SevInfo},
	{"Cross-Origin-Embedder-Policy", report.SevInfo},
	{"X-XSS-Protection", report.SevInfo},
	{"Access-Control-Allow-Origin", report.SevInfo},
	{"Access-Control-Allow-Credentials", report.SevInfo},
	{"Referrer-Policy", report.SevInfo},
	{"X-UA-Compatible", report.SevInfo},
	{"Cache-Control", report.SevInfo},
	{"Pragma", report.SevInfo},
	{"X-Permitted-Cross-Domain-Policies", report.SevInfo},
	{"Origin-Agent-Cluster", report.SevInfo},
	{"Document-Policy", report.SevInfo},
	{"Clear-Site-Data", report.SevInfo},
	{"Reporting-Endpoints", report.SevInfo},
	{"Report-To", report.SevInfo},
	{"NEL", report.SevInfo},
}

// securityHeaders implements run_security_headers.
func (s *Scanner) securityHeaders(r *report.Result) {
	have := false
	for _, h := range securityHeaderList {
		val := s.http.header.Get(h.name)
		if val == "" {
			continue
		}
		have = true
		add(r, h.name, h.sev, h.name+": "+val, "", "")
	}
	if !have {
		add(r, "security_headers", report.SevMedium, "no security headers offered", "", "")
	}
}

// cookies implements run_cookie_flags.
func (s *Scanner) cookies(r *report.Result) {
	set := s.http.header["Set-Cookie"]
	if len(set) == 0 {
		add(r, "cookie_count", report.SevInfo, "0 cookies issued", "", "")
		return
	}
	add(r, "cookie_count", report.SevInfo, strconv.Itoa(len(set))+" cookie(s) issued", "", "")
	var secure, httpOnly int
	for _, c := range set {
		lc := strings.ToLower(c)
		if strings.Contains(lc, "secure") {
			secure++
		}
		if strings.Contains(lc, "httponly") {
			httpOnly++
		}
	}
	add(r, "cookie_secure", cookieSeverity(secure, len(set)),
		strconv.Itoa(secure)+"/"+strconv.Itoa(len(set))+" cookies marked Secure", "", "")
	add(r, "cookie_httponly", cookieSeverity(httpOnly, len(set)),
		strconv.Itoa(httpOnly)+"/"+strconv.Itoa(len(set))+" cookies marked HttpOnly", "", "")
	s.f5Cookies(r, set)
}

// F5 BIG-IP cookie value patterns (see github.com/drwetter/F5-BIGIP-Decoder).
var (
	f5IPv4Default = regexp.MustCompile(`[0-9]{8,10}\.[0-9]{3,5}\.0000`)
	f5IPv4Routed  = regexp.MustCompile(`^rd[0-9]{1,3}o0{20}f{4}[a-f0-9]{8}o[0-9]{1,5}`)
	f5IPv6Default = regexp.MustCompile(`^vi[a-f0-9]{32}\.[0-9]{1,5}`)
	f5IPv6Routed  = regexp.MustCompile(`^rd[0-9]{1,3}o[a-f0-9]{32}o[0-9]{1,5}`)
	f5Encrypted   = regexp.MustCompile(`^!.*=$`)
)

// f5Cookies implements the F5 BIG-IP cookie detection of run_cookie_flags: a
// pool-member cookie leaks a backend IP:port (MEDIUM); an encrypted F5 cookie is
// reported informationally.
func (s *Scanner) f5Cookies(r *report.Result, set []string) {
	const cwe = "CWE-212"
	for _, c := range set {
		name, value := cookieNameValue(c)
		if value == "" {
			continue
		}
		switch {
		case f5IPv4Default.MatchString(value), f5IPv4Routed.MatchString(value),
			f5IPv6Default.MatchString(value), f5IPv6Routed.MatchString(value):
			add(r, "cookie_bigip_f5", report.SevMedium,
				"Information leakage: F5 BIG-IP pool-member cookie "+name+" encodes a backend address", "", cwe)
		case f5Encrypted.MatchString(value) && len(value) == 81:
			add(r, "cookie_bigip_f5", report.SevInfo, "encrypted F5 cookie named "+name+" detected", "", cwe)
		}
	}
}

// cookieNameValue splits a Set-Cookie header value into cookie name and value
// (the first name=value pair, before any attributes).
func cookieNameValue(setCookie string) (name, value string) {
	first := setCookie
	if i := strings.IndexByte(first, ';'); i >= 0 {
		first = first[:i]
	}
	eq := strings.IndexByte(first, '=')
	if eq < 0 {
		return strings.TrimSpace(first), ""
	}
	return strings.TrimSpace(first[:eq]), strings.TrimSpace(first[eq+1:])
}

func cookieSeverity(n, total int) report.Severity {
	switch {
	case n == 0:
		return report.SevMedium
	case n == total:
		return report.SevOK
	default:
		return report.SevInfo
	}
}

// parseMaxAge extracts the max-age value (seconds) from an HSTS header value.
// ok is false if a max-age directive is present but not a valid number.
func parseMaxAge(v string) (seconds int, ok bool) {
	for _, part := range strings.Split(v, ";") {
		part = strings.TrimSpace(part)
		if !strings.HasPrefix(strings.ToLower(part), "max-age") {
			continue
		}
		eq := strings.IndexByte(part, '=')
		if eq < 0 {
			return 0, false
		}
		num := strings.Trim(strings.TrimSpace(part[eq+1:]), "\"")
		n, err := strconv.Atoi(num)
		if err != nil {
			return 0, false
		}
		return n, true
	}
	return 0, false // no max-age directive
}

func (s *Scanner) addWarning(w string) {
	s.mu.Lock()
	s.extraWarnings = append(s.extraWarnings, w)
	s.mu.Unlock()
}

// httpTLSConfig builds the TLS config for HTTP probes, adding a client
// certificate for mutual-TLS servers when one is configured.
func (s *Scanner) httpTLSConfig() *tls.Config {
	cfg := &tls.Config{InsecureSkipVerify: true, ServerName: s.Target.ServerName}
	if s.clientCert != nil {
		cfg.Certificates = []tls.Certificate{*s.clientCert}
	}
	return cfg
}

// httpProxy returns an http.Transport Proxy func routing through the configured
// proxy, or nil for a direct connection.
func (s *Scanner) httpProxy() func(*http.Request) (*url.URL, error) {
	if s.Target.Proxy == "" {
		return nil
	}
	return func(*http.Request) (*url.URL, error) {
		return &url.URL{Scheme: "http", Host: s.Target.Proxy}, nil
	}
}
