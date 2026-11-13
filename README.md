# ghosttls

A pure-Go reimplementation of [testssl.sh](https://testssl.sh) — a TLS/SSL
server scanner — built as a single static binary with **no runtime dependency
on `openssl`**.

## Status

Early. The wire engine and the first vertical slice (protocols, ciphers,
certificate) work end-to-end against real servers.

| Area | State |
|------|-------|
| Pure-Go TLS wire engine (ClientHello/ServerHello, SSLv2 + SSLv3–TLS1.3, HRR, real ephemeral key shares) | ✅ working |
| Protocol detection (`run_protocols`) | ✅ SSLv2/SSLv3/TLS1.0/1.1/1.2/1.3 |
| Per-protocol cipher enumeration | ✅ working |
| Cipherlist categories (NULL/anon/EXPORT/LOW/3DES/CBC/STRONG) | ✅ working |
| Server cipher-order preference | ✅ working (≤1.2 + TLS1.3) |
| Certificate analysis + trust vs 5 CA stores | ✅ working (direct TLS **and** STARTTLS; dual-cert ECDSA/RSA vhosts) |
| Certificate breadth: Transparency/SCT, CA/B validation level (DV/OV/IV/EV), intermediate validity | ✅ working |
| Server defaults: signature algorithms offered, session (ticket) resumption | ✅ working (active probes) |
| DNS CAA records (`DNS_CAArecord`, climbs the domain tree) | ✅ working (pure-stdlib raw DNS, no deps) |
| STARTTLS (smtp/imap/pop3/ftp/nntp/lmtp) | ✅ probing + cert retrieval |
| Vulnerabilities: DROWN, POODLE, BEAST, Sweet32, FREAK, Logjam, RC4, Lucky13, CRIME | ✅ working |
| Vulnerabilities: Heartbleed, CCS injection, TLS_FALLBACK_SCSV, secure renegotiation | ✅ working (active probes) |
| Vulnerabilities: ROBOT (Bleichenbacher), ticketbleed, Logjam DH-params/common-primes | ✅ working (active probes) |
| Vulnerabilities: BREACH, Winshock (CVE-2014-6321), Opossum (CVE-2025-49812) | ✅ working |
| Vulnerabilities: client-initiated reneg (DoS, CVE-2011-1473) | ✅ working (active probe: real pure-Go TLS 1.2 ECDHE+AES-GCM handshake, then a renegotiation ClientHello) |
| Vulnerabilities: STARTTLS command injection | ✅ working (STARTTLS services) |
| Elliptic-curve enumeration + GREASE (RFC 8701) tolerance | ✅ working |
| SSL-Labs rating / letter grade (`run_rating`, 2009r spec: 30/30/40 weights, grade caps, A+..F/T/M) | ✅ working |
| HTTP headers: HSTS, HPKP, security headers, cookie flags, app banner, F5 BIG-IP cookies (`run_hsts`/`run_security_headers`/`run_cookie_flags`) | ✅ working |
| Client simulation (`run_client_simulation`, 33 current clients from testssl's data) | ✅ working |
| ALPN/HTTP2 + NPN (`run_alpn`/`run_npn`) | ✅ working |
| Mass / parallel testing (`-file targets.txt`, bounded `-parallel`) | ✅ working |
| All-IP / IPv6 scanning (`-ip all` scans every resolved A/AAAA address) | ✅ working |
| Proxy (CONNECT), mTLS client certs | ✅ working (`-proxy`, `-cert`/`-key`) |
| Per-host probe concurrency | ✅ working (`-serial` to disable) |
| Output: terminal, testssl-compat flat/pretty JSON, CSV | ✅ working |

**Performance note:** a host's independent checks run concurrently (each probe
still opens its own TCP connection), so a scan is noticeably faster than a purely
sequential one — fast CDNs scan in ~1.5 s. Pass `-serial` to run a host's checks
one at a time (useful for rate-limiting servers). In `-file` mode, hosts are also
scanned in parallel (`-parallel N`).

## Design

- **Pure-Go raw TLS**: ghosttls hand-crafts TLS/SSL records itself (for protocol
  and cipher probing where byte-level control is needed) and uses `crypto/tls` +
  `crypto/x509` for certificate retrieval and analysis. No `openssl` binary.
- **Dual output**: a Go-native findings model plus a testssl-compatible exporter
  that reproduces testssl's flat-JSON / pretty-JSON / CSV schemas verbatim, so
  existing parsers and CI keep working.
- **Self-contained**: the cipher database, candidate cipher lists and the five CA
  trust stores are embedded via `go:embed`.

## Build & run

```sh
go build -o ghosttls ./cmd/ghosttls
./ghosttls example.com
./ghosttls --format json example.com
./ghosttls --starttls smtp mail.example.com:25
./ghosttls --severity MEDIUM --no-ciphers example.com
./ghosttls --no-rating example.com            # skip the SSL-Labs grade
./ghosttls -file targets.txt -parallel 20     # mass-test many hosts concurrently
./ghosttls --no-clientsim --no-alpn example.com
./ghosttls -proxy 127.0.0.1:8080 example.com  # tunnel probes through an HTTP proxy
./ghosttls -cert client.pem -key client.key example.com   # mutual TLS
./ghosttls -serial example.com                # one check at a time (rate-limited hosts)
./ghosttls -ip all example.com                # scan every resolved IP (A + AAAA)
```

## Layout

```
cmd/ghosttls      CLI entrypoint
internal/tlsx     the TLS/SSL wire engine (ClientHello build, ServerHello parse, STARTTLS)
internal/ciphers  cipher database + candidate lists (embedded from testssl etc/)
internal/certs    five embedded CA trust stores
internal/checks   the run_* checks (protocols, ciphers, certificate)
internal/rating   SSL-Labs letter-grade engine (pure function over cached results)
internal/report   findings model, terminal renderer, testssl-compat exporters
etc/              canonical copies of the embedded data files (cipher/CA/primes/client-sim)
```

## Credit

Data files (cipher mapping, CA bundles) and the check semantics derive from
[testssl.sh](https://github.com/testssl/testssl.sh) (GPLv2), by Dirk Wetter and
contributors.
