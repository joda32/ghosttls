package tlsx

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// doStartTLS performs the plaintext negotiation that upgrades a connection to
// TLS, for the given application protocol, before the ClientHello is sent. It
// ports testssl's per-protocol STARTTLS dialogs (testssl.sh L12103-12501).
func doStartTLS(c *conn, proto, host string) error {
	if c.timeout > 0 {
		_ = c.nc.SetDeadline(time.Now().Add(c.timeout))
	}
	br := bufio.NewReader(c.nc)
	var err error
	switch strings.ToLower(proto) {
	case "smtp", "smtps":
		err = startSMTP(c, br, host, "EHLO")
	case "lmtp":
		err = startSMTP(c, br, host, "LHLO")
	case "pop3", "pop3s":
		err = startPOP3(c, br)
	case "imap", "imaps":
		err = startIMAP(c, br)
	case "ftp", "ftps":
		err = startFTP(c, br)
	case "nntp", "nntps":
		err = startNNTP(c, br)
	default:
		return fmt.Errorf("starttls: unsupported protocol %q", proto)
	}
	if err != nil {
		return err
	}
	// Route subsequent reads through the bufio reader so any bytes it buffered
	// past the STARTTLS response are not lost before the TLS handshake.
	c.r = br
	return nil
}

// DialSTARTTLS dials the target, runs the STARTTLS negotiation for t.StartTLS
// (if set), and returns a net.Conn positioned just before the TLS handshake,
// ready to be wrapped by crypto/tls. Buffered plaintext bytes are preserved.
func DialSTARTTLS(t Target) (net.Conn, error) {
	timeout := t.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	c, err := dialTarget(t, timeout)
	if err != nil {
		return nil, err
	}
	if t.StartTLS != "" {
		if err := doStartTLS(c, t.StartTLS, t.ServerName); err != nil {
			c.close()
			return nil, err
		}
	}
	// Clear the dialog deadline; the caller sets its own for the handshake.
	_ = c.nc.SetDeadline(time.Time{})
	return &wrapConn{Conn: c.nc, r: c.r}, nil
}

// wrapConn is a net.Conn whose Read side is an io.Reader (the STARTTLS bufio
// reader, which yields buffered bytes first, then live ones). Writes, Close and
// deadlines pass through to the embedded connection.
type wrapConn struct {
	net.Conn
	r io.Reader
}

func (w *wrapConn) Read(p []byte) (int, error) { return w.r.Read(p) }

// sendLine writes a CRLF-terminated command.
func (c *conn) sendLine(s string) error {
	_, err := c.nc.Write([]byte(s + "\r\n"))
	return err
}

// expectPrefix reads lines until one does NOT start with "<code>-" (multiline
// continuation), then checks the final line begins with want. SMTP/FTP style.
func readMultiline(br *bufio.Reader, contMarker byte) ([]string, error) {
	var lines []string
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return lines, err
		}
		line = strings.TrimRight(line, "\r\n")
		lines = append(lines, line)
		// Continuation if 4th char is the continuation marker (e.g. '-').
		if len(line) >= 4 && line[3] == contMarker {
			continue
		}
		return lines, nil
	}
}

func startSMTP(c *conn, br *bufio.Reader, host, helo string) error {
	// Greeting (expect 220; 421 = throttled).
	lines, err := readMultiline(br, '-')
	if err != nil {
		return err
	}
	if !hasCodePrefix(lines, "220") {
		return fmt.Errorf("smtp: unexpected greeting: %q", last(lines))
	}
	name := host
	if name == "" {
		name = "ghosttls"
	}
	if err := c.sendLine(helo + " " + name); err != nil {
		return err
	}
	lines, err = readMultiline(br, '-')
	if err != nil {
		return err
	}
	if !linesContain(lines, "STARTTLS") {
		return fmt.Errorf("smtp: server does not advertise STARTTLS")
	}
	if err := c.sendLine("STARTTLS"); err != nil {
		return err
	}
	resp, err := br.ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.HasPrefix(resp, "220") {
		return fmt.Errorf("smtp: STARTTLS refused: %q", strings.TrimSpace(resp))
	}
	return nil
}

func startPOP3(c *conn, br *bufio.Reader) error {
	if _, err := br.ReadString('\n'); err != nil { // +OK greeting
		return err
	}
	if err := c.sendLine("STLS"); err != nil {
		return err
	}
	resp, err := br.ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.HasPrefix(resp, "+OK") {
		return fmt.Errorf("pop3: STLS refused: %q", strings.TrimSpace(resp))
	}
	return nil
}

func startIMAP(c *conn, br *bufio.Reader) error {
	if _, err := br.ReadString('\n'); err != nil { // * OK greeting
		return err
	}
	if err := c.sendLine("a001 STARTTLS"); err != nil {
		return err
	}
	resp, err := br.ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.Contains(resp, "a001 OK") {
		return fmt.Errorf("imap: STARTTLS refused: %q", strings.TrimSpace(resp))
	}
	return nil
}

func startFTP(c *conn, br *bufio.Reader) error {
	lines, err := readMultiline(br, '-')
	if err != nil {
		return err
	}
	if !hasCodePrefix(lines, "220") {
		return fmt.Errorf("ftp: unexpected greeting: %q", last(lines))
	}
	if err := c.sendLine("AUTH TLS"); err != nil {
		return err
	}
	resp, err := br.ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.HasPrefix(resp, "234") {
		return fmt.Errorf("ftp: AUTH TLS refused: %q", strings.TrimSpace(resp))
	}
	return nil
}

func startNNTP(c *conn, br *bufio.Reader) error {
	if _, err := br.ReadString('\n'); err != nil {
		return err
	}
	if err := c.sendLine("STARTTLS"); err != nil {
		return err
	}
	resp, err := br.ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.HasPrefix(resp, "382") {
		return fmt.Errorf("nntp: STARTTLS refused: %q", strings.TrimSpace(resp))
	}
	return nil
}

// --- small helpers ---

func last(lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	return lines[len(lines)-1]
}

func hasCodePrefix(lines []string, code string) bool {
	return len(lines) > 0 && strings.HasPrefix(last(lines), code)
}

func linesContain(lines []string, substr string) bool {
	for _, l := range lines {
		if strings.Contains(strings.ToUpper(l), strings.ToUpper(substr)) {
			return true
		}
	}
	return false
}
