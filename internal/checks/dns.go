package checks

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"ghosttls/internal/report"
)

// CAA implements the DNS CAA record check (run_certificate_info's CAA probe):
// it reports which CAs are authorised to issue for the name, climbing the domain
// tree (CAA is inherited) until a record set is found. Pure-stdlib raw DNS so the
// binary stays dependency-free.
func (s *Scanner) CAA(r *report.Result) {
	host := strings.TrimSuffix(s.Target.ServerName, ".")
	if host == "" || net.ParseIP(host) != nil {
		add(r, "DNS_CAArecord", report.SevInfo, "not checked (IP target, no domain to query)", "", "")
		return
	}
	labels := strings.Split(host, ".")
	for i := 0; i+1 < len(labels); i++ {
		name := strings.Join(labels[i:], ".")
		recs, err := lookupCAA(name, s.Target.Timeout)
		if err != nil {
			add(r, "DNS_CAArecord", report.SevInfo, "not checked ("+err.Error()+")", "", "")
			return
		}
		if len(recs) > 0 {
			add(r, "DNS_CAArecord", report.SevOK, "CAA ("+name+"): "+strings.Join(recs, ", "), "", "")
			return
		}
	}
	add(r, "DNS_CAArecord", report.SevInfo, "no CAA records found (any CA may issue)", "", "")
}

// lookupCAA queries CAA (type 257) records for name via the system resolver.
func lookupCAA(name string, timeout time.Duration) ([]string, error) {
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	query := buildDNSQuery(name, 257)
	conn, err := net.DialTimeout("udp", systemResolver(), timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 1232) // EDNS-free responses fit well within this
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return parseCAA(buf[:n])
}

// systemResolver returns the first nameserver from /etc/resolv.conf, defaulting
// to a public resolver.
func systemResolver() string {
	f, err := os.Open("/etc/resolv.conf")
	if err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if ns := strings.TrimPrefix(line, "nameserver "); ns != line {
				if ns = strings.TrimSpace(ns); ns != "" {
					return net.JoinHostPort(ns, "53")
				}
			}
		}
	}
	return "1.1.1.1:53"
}

// buildDNSQuery builds a standard recursive DNS query for name/qtype.
func buildDNSQuery(name string, qtype uint16) []byte {
	var hdr [12]byte
	var id [2]byte
	_, _ = rand.Read(id[:])
	copy(hdr[0:2], id[:])
	binary.BigEndian.PutUint16(hdr[2:], 0x0100) // RD
	binary.BigEndian.PutUint16(hdr[4:], 1)      // QDCOUNT
	b := append([]byte{}, hdr[:]...)
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if len(label) > 63 {
			label = label[:63]
		}
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	b = append(b, 0) // root label
	var tc [4]byte
	binary.BigEndian.PutUint16(tc[0:], qtype)
	binary.BigEndian.PutUint16(tc[2:], 1) // class IN
	return append(b, tc[:]...)
}

// parseCAA parses CAA (type 257) answer records from a DNS response.
func parseCAA(msg []byte) ([]string, error) {
	if len(msg) < 12 {
		return nil, errors.New("short DNS response")
	}
	qd := int(binary.BigEndian.Uint16(msg[4:]))
	an := int(binary.BigEndian.Uint16(msg[6:]))
	off := 12
	for i := 0; i < qd; i++ {
		no, err := skipDNSName(msg, off)
		if err != nil {
			return nil, err
		}
		off = no + 4 // QTYPE + QCLASS
	}
	var out []string
	for i := 0; i < an && off+10 <= len(msg); i++ {
		no, err := skipDNSName(msg, off)
		if err != nil {
			break
		}
		off = no
		typ := binary.BigEndian.Uint16(msg[off:])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8:]))
		off += 10
		if off+rdlen > len(msg) {
			break
		}
		rdata := msg[off : off+rdlen]
		off += rdlen
		if typ == 257 && len(rdata) >= 2 {
			flags := rdata[0]
			tagLen := int(rdata[1])
			if 2+tagLen <= len(rdata) {
				tag := string(rdata[2 : 2+tagLen])
				val := string(rdata[2+tagLen:])
				out = append(out, fmt.Sprintf("%d %s %q", flags, tag, val))
			}
		}
	}
	return out, nil
}

// skipDNSName advances past a (possibly compressed) DNS name, returning the
// offset just after it.
func skipDNSName(msg []byte, off int) (int, error) {
	for {
		if off >= len(msg) {
			return 0, errors.New("DNS name overflow")
		}
		l := int(msg[off])
		switch {
		case l == 0:
			return off + 1, nil
		case l&0xc0 == 0xc0: // compression pointer ends the name
			return off + 2, nil
		default:
			off += 1 + l
		}
	}
}
