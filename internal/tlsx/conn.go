package tlsx

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// record is a single TLS record read off the wire.
type record struct {
	typ     uint8
	version uint16
	payload []byte
}

// conn wraps a net.Conn with TLS record framing and a read deadline. It
// replaces testssl's fd-5 socket plus dd/wait_kill poll loop with real
// blocking I/O and SetDeadline timeouts.
type conn struct {
	nc      net.Conn
	r       io.Reader // read side: the raw conn, or a bufio reader after STARTTLS
	timeout time.Duration
}

// maxRecordPayload is the largest TLS record we accept; TLSPlaintext is capped
// at 2^14, but ciphertext/compat can add a little, so allow 2^14+2048.
const maxRecordPayload = 1<<14 + 2048

// dial opens a TCP connection to addr (host:port) with a connect timeout.
func dial(addr string, timeout time.Duration) (*conn, error) {
	nc, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, err
	}
	return &conn{nc: nc, r: nc, timeout: timeout}, nil
}

// dialTarget opens a connection to the target, tunnelling through an HTTP proxy
// (CONNECT) when t.Proxy is set. All probe entry points dial through this so a
// proxy and (later) other transport options apply uniformly.
func dialTarget(t Target, timeout time.Duration) (*conn, error) {
	if t.Proxy == "" {
		return dial(t.Addr, timeout)
	}
	nc, err := net.DialTimeout("tcp", t.Proxy, timeout)
	if err != nil {
		return nil, fmt.Errorf("proxy dial %s: %w", t.Proxy, err)
	}
	if timeout > 0 {
		_ = nc.SetDeadline(time.Now().Add(timeout))
	}
	// Send CONNECT host:port and read the proxy's status line + headers.
	req := "CONNECT " + t.Addr + " HTTP/1.1\r\nHost: " + t.Addr + "\r\n\r\n"
	if _, err := nc.Write([]byte(req)); err != nil {
		nc.Close()
		return nil, fmt.Errorf("proxy CONNECT write: %w", err)
	}
	br := bufio.NewReader(nc)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		nc.Close()
		return nil, fmt.Errorf("proxy CONNECT response: %w", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		nc.Close()
		return nil, fmt.Errorf("proxy CONNECT to %s failed: %s", t.Addr, resp.Status)
	}
	_ = nc.SetDeadline(time.Time{})
	// Any bytes the proxy buffered past the CONNECT response belong to the TLS
	// stream, so read through br.
	return &conn{nc: nc, r: br, timeout: timeout}, nil
}

// writeRecords sends raw pre-framed record bytes (the ClientHello record is
// already a complete record).
func (c *conn) writeRaw(b []byte) error {
	if c.timeout > 0 {
		_ = c.nc.SetWriteDeadline(time.Now().Add(c.timeout))
	}
	_, err := c.nc.Write(b)
	return err
}

// readRecord reads one TLS record. It returns io.EOF when the peer closes.
func (c *conn) readRecord() (*record, error) {
	if c.timeout > 0 {
		_ = c.nc.SetReadDeadline(time.Now().Add(c.timeout))
	}
	var hdr [5]byte
	if _, err := io.ReadFull(c.r, hdr[:]); err != nil {
		return nil, err
	}
	length := int(binary.BigEndian.Uint16(hdr[3:5]))
	if length > maxRecordPayload {
		return nil, fmt.Errorf("record payload too large: %d", length)
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(c.r, payload); err != nil {
		return nil, err
	}
	return &record{typ: hdr[0], version: binary.BigEndian.Uint16(hdr[1:3]), payload: payload}, nil
}

func (c *conn) close() error { return c.nc.Close() }
