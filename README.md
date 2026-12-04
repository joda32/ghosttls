# ghosttls

```
        ▄███▄          ghosttls   v0.1.0
     ▄█████████▄       pure-Go TLS/SSL server scanner
   ▄█████████████▄     no openssl · zero dependencies
   ███████████████
   ███████ ███████     part of the ghostfoundry toolset
   ██████   ██████
   ███████████████
   ███▀▀██▀▀██▀▀██
```

A pure-Go TLS/SSL server scanner — a from-scratch reimplementation of
[testssl.sh](https://testssl.sh) as a single static binary with **no runtime
dependency on `openssl`** and **no external Go modules**.

`ghosttls` connects to a TLS service, negotiates the full range of protocols and
cipher suites itself (it hand-crafts the `ClientHello`/`ServerHello` bytes down
to the record layer), inspects the certificate chain, runs active vulnerability
probes, checks HTTP security headers, simulates real-world clients, and computes
an SSL-Labs letter grade — then prints the result to the terminal or exports it
in testssl-compatible JSON/CSV.

---

## Highlights

- **Self-contained.** One static binary. The cipher database, candidate cipher
  lists and five CA trust stores are compiled in; DNS CAA lookups use a raw
  stdlib resolver. No `openssl`, no shelling out, no package installs.
- **Real wire engine.** Protocol and cipher probing is done by building TLS
  records by hand (SSLv2 framing through TLS 1.3, HelloRetryRequest, real
  ephemeral key shares), so results reflect what the server actually does rather
  than what a linked TLS library is willing to negotiate.
- **Active vulnerability probes**, not just cipher inference: Heartbleed, CCS
  injection, ROBOT, ticketbleed, Logjam DH parameters, secure/ client-initiated
  renegotiation, TLS_FALLBACK_SCSV, and more.
- **Post-quantum aware.** Detects hybrid ML-KEM key exchange (X25519MLKEM768, RFC 10024) — the defence against "harvest now, decrypt later".
- **Certificate depth.** Dual-certificate (ECDSA + RSA) vhosts, Certificate
  Transparency, CA/Browser-Forum validation level, intermediate validity, trust
  against Mozilla/Microsoft/Apple/Java/Linux stores.
- **testssl-compatible output.** Flat JSON, pretty JSON and CSV reproduce
  testssl's field layout, so existing parsers and CI keep working.
- **Fast.** A host's independent checks run concurrently, and `-file` mass scans
  run hosts in parallel.

---

## Install

### Build from source

Requires Go 1.27 or newer.

```sh
git clone <your-repo-url> ghosttls
cd ghosttls
go build -o ghosttls ./cmd/ghosttls
```

This produces a single `ghosttls` binary in the current directory. Copy it
anywhere on your `PATH`.

A fully static, portable binary:

```sh
CGO_ENABLED=0 go build -ldflags "-s -w" -o ghosttls ./cmd/ghosttls
```

### Run the test suite

```sh
go test ./...          # unit tests
go test -race ./...    # with the race detector
```

---

## Quick start

```sh
# Scan a web server (defaults to port 443)
ghosttls example.com

# Explicit port
ghosttls example.com:8443

# A mail server over STARTTLS
ghosttls --starttls smtp mail.example.com

# JSON for a pipeline
ghosttls --format json example.com > scan.json

# Only show real problems
ghosttls --severity MEDIUM example.com
```

---

## Usage

```
Usage: ghosttls [flags] <host[:port]>
       ghosttls [flags] -file targets.txt
```

The single positional argument is the target. A bare host uses port 443 (or the
default port for the chosen STARTTLS protocol). A literal IPv4/IPv6 address is
accepted in place of a hostname.

### Command-line options

**Connection & target**

| Flag | Default | Meaning |
|------|---------|---------|
| `-starttls <proto>` | *(none)* | Negotiate STARTTLS first. One of `smtp`, `lmtp`, `imap`, `pop3`, `ftp`, `nntp`. Changes the default port (see below). |
| `-sni <name>` | target host | Server Name Indication to send. Override when the host and the certificate name differ, or to probe a specific vhost. |
| `-ip <one\|all>` | `one` | Which resolved addresses to scan. `one` scans the first address; `all` scans every A **and** AAAA record that accepts a connection (IPv6 included), emitting one report per IP. |
| `-timeout <dur>` | `6s` | Per-connection connect/read timeout, e.g. `3s`, `10s`. |
| `-proxy <host:port>` | *(none)* | Tunnel every probe through an HTTP `CONNECT` proxy. |
| `-cert <file>` / `-key <file>` | *(none)* | Client certificate and private key (PEM) for mutual-TLS servers. Must be given together. |

**Output**

| Flag | Default | Meaning |
|------|---------|---------|
| `-format <fmt>` | `native` | `native` (terminal), `json` (flat), `json-pretty` (nested), or `csv`. |
| `-severity <level>` | `INFO` | Minimum severity to display: `INFO`, `OK`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`. Findings below the threshold are hidden (native output). |
| `-color <0..3>` | `2` | `0` none, `1` black/white markers, `2` color, `3` extra color. |

**Mass scanning**

| Flag | Default | Meaning |
|------|---------|---------|
| `-file <path>` | *(none)* | Scan every `host[:port]` listed in the file, one per line (blank lines and `#` comments ignored). |
| `-parallel <n>` | `10` | Maximum number of hosts scanned concurrently in `-file` mode. |
| `-serial` | off | Run a **single** host's checks one at a time instead of concurrently. Useful for rate-limited servers. |

**Check selection** (everything is on by default; these turn checks off)

| Flag | Skips |
|------|-------|
| `-no-ciphers` | Per-protocol cipher enumeration (also disables the rating, which needs it). |
| `-no-cert` | Certificate retrieval and analysis. |
| `-no-vuln` | All vulnerability probes. |
| `-no-http` | HTTP header checks (HSTS, security headers, cookies). |
| `-no-alpn` | ALPN / NPN detection. |
| `-no-clientsim` | Client simulation. |
| `-no-curves` | Elliptic-curve enumeration. |
| `-no-pq` | The post-quantum key-exchange check. |
| `-no-grease` | The GREASE (RFC 8701) tolerance check. |
| `-no-starttls-inject` | The STARTTLS command-injection check. |
| `-no-serverdefaults` | Signature-algorithm enumeration, session resumption and DNS CAA. |
| `-no-rating` | The SSL-Labs rating / letter grade. |

**Miscellaneous**

| Flag | Meaning |
|------|---------|
| `-grease` | Inject RFC 8701 GREASE values into *every* probe, not just the dedicated GREASE check (useful for testing middlebox tolerance across the whole scan). |

### Default ports by STARTTLS protocol

| `-starttls` | Port |
|-------------|------|
| *(none, direct TLS)* | 443 |
| `smtp`, `lmtp` | 25 |
| `imap` | 143 |
| `pop3` | 110 |
| `ftp` | 21 |
| `nntp` | 119 |

An explicit `host:port` always overrides the default.

---

## Understanding the output

### Native (terminal)

Each finding is printed as an **ID** and a human-readable result, colorized by
severity. The report opens with a header naming the host and the exact IP that
was scanned:

```
ghosttls scan of example.com (93.184.216.34:443)

SSLv2                              not offered
SSLv3                              not offered
TLS1_2                             offered
TLS1_3                             offered (final)
cert_commonName                    CN: example.com
cert_keySize                       ECDSA 256 bits
cert_chain_of_trust                passed. Trusted by all stores (Mozilla Microsoft Apple Java Linux)
...
overall_grade                      A+
```

The ID on the left is stable and matches testssl's identifiers (`cert_keySize`,
`heartbleed`, `HSTS_time`, `overall_grade`, …), so you can grep for a specific
check across scans.

### Severity levels

Findings carry one of these levels. `-severity` filters by the ranked ones:

| Level | Rank | Meaning |
|-------|------|---------|
| `INFO` | 0 | Neutral information. |
| `OK` | 0 | Good / nothing wrong. |
| `LOW` | 1 | Minor weakness. |
| `MEDIUM` | 2 | Should be addressed. |
| `HIGH` | 3 | Serious weakness. |
| `CRITICAL` | 4 | Exploitable / urgent. |
| `WARN` | — | Scan couldn't complete a check. |
| `FATAL` | — | Target unreachable / scan aborted for this host. |

### What gets checked

- **Protocols** — `SSLv2`, `SSLv3`, `TLS1`, `TLS1_1`, `TLS1_2`, `TLS1_3`: offered
  or not, and which version is finally negotiated.
- **Ciphers** — every cipher suite the server accepts per protocol
  (`cipher_tls1_2_*`, `cipher_tls1_3_*`), the full offered list
  (`supportedciphers_*`), and category roll-ups (`cipherlist_NULL`,
  `cipherlist_EXPORT`, `cipherlist_STRONG_FS`, …). `cipher_order` reports whether
  the server enforces its own preference order.
- **Certificate** — subject/CN, SANs, issuer, serial, validity window and days
  remaining, key type and size, signature algorithm, hostname match, OCSP
  stapling, Certificate Transparency, validation level (DV/OV/IV/EV),
  intermediate validity, and trust against five CA stores. Dual-cert vhosts
  report the companion certificate with `_2` IDs.
- **Vulnerabilities** — Heartbleed, CCS injection, ROBOT, ticketbleed, DROWN,
  POODLE, BEAST, Sweet32, FREAK, Logjam, RC4, Lucky13, CRIME, BREACH, Winshock,
  Opossum, secure renegotiation, client-initiated renegotiation, and
  TLS_FALLBACK_SCSV downgrade protection.
- **HTTP** — status, server/app banners, HSTS (`HSTS_time`, subdomains,
  preload), HPKP, Content-Security-Policy and other security headers, and cookie
  flags (`cookie_secure`, `cookie_httponly`).
- **Client simulation** — what protocol and cipher a range of real clients
  (browsers, Java, OpenSSL, mobile) would negotiate, or "No connection".
- **Post-quantum key exchange** (`PQ_key_exchange`) — whether the server offers
  a hybrid ML-KEM group (RFC 10024): `X25519MLKEM768` (the IANA-recommended
  hybrid), the SecP256r1/SecP384r1 variants, and the obsolete
  `X25519Kyber768Draft00`. Detected over TLS 1.3 via the HelloRetryRequest the
  server sends when offered the group with no key share — so no ML-KEM key
  material is generated. Informational: it resists "harvest now, decrypt later"
  but does not affect the grade.
- **Rating** — the SSL-Labs grade (see below).

### The SSL-Labs rating

`ghosttls` implements the SSL-Labs *SSL Server Rating Guide* (2009r), the same
model testssl uses:

```
protocol_support_score             100     (weight 30%)
key_exchange_score                 90      (weight 30%)
cipher_strength_score              90      (weight 40%)
final_score                        93
overall_grade                      A+
```

The three category scores are combined by weight into `final_score`, then mapped
to a letter grade with caps (e.g. a trust failure caps at `T`, a hostname
mismatch at `M`) and the `A+`/`A-` adjustments. Grade-affecting reasons are
emitted as `grade_cap_reason_*` and `grade_cap_warning_*`.

### Export formats

**Flat JSON** (`--format json`) — a single array of findings, each with
`id, ip, port, severity, cve, cwe, finding`:

```json
[
  { "id": "TLS1_3", "ip": "example.com/93.184.216.34", "port": "443",
    "severity": "OK", "cve": "", "cwe": "", "finding": "offered (final)" }
]
```

**Pretty JSON** (`--format json-pretty`) — a nested document with an invocation
banner and per-target objects (`targetHost`, `ip`, `port`, `service`) each
holding their findings. Suited to archival and diffing.

**CSV** (`--format csv`) — a header row followed by one row per finding:

```
"id","fqdn/ip","port","severity","finding","cve","cwe"
```

All three layouts mirror testssl's schemas field-for-field.

---

## Examples

```sh
# Full scan, human output
ghosttls example.com

# Mail server, STARTTLS on the default SMTP port (25)
ghosttls --starttls smtp mail.example.com

# IMAP on a non-standard port
ghosttls --starttls imap mail.example.com:9933

# Scan every address a host resolves to (IPv4 + IPv6)
ghosttls -ip all example.com

# Mutual TLS
ghosttls -cert client.pem -key client.key api.internal.example.com

# Through a corporate proxy
ghosttls -proxy 127.0.0.1:8080 example.com

# Fast protocol+cipher-only pass (no vuln/HTTP/sim)
ghosttls --no-vuln --no-http --no-clientsim example.com

# Mass scan from a file, 20 hosts at a time, CSV out
ghosttls -file targets.txt -parallel 20 --format csv > results.csv

# Only surface findings that need attention
ghosttls --severity LOW example.com
```

A `targets.txt` for `-file` mode:

```
# one host per line; blank lines and comments ignored
example.com
mail.example.com:25
198.51.100.10:8443
```

---

## Exit behavior

`ghosttls` exits non-zero on operational failure (bad flags, unreadable target
file, unloadable client certificate, render error). An unreachable host in a
scan is reported as a `FATAL` finding rather than aborting the run, so one dead
host never kills a `-file` batch.

---

## Project layout

```
cmd/ghosttls      CLI entrypoint, flag parsing, scan orchestration
internal/tlsx     the TLS/SSL wire engine (ClientHello build, ServerHello parse,
                  SSLv2, HRR, key shares, STARTTLS, active vuln probes)
internal/ciphers  cipher database + candidate cipher lists (embedded)
internal/curves   named-group / curve id <-> name <-> bits table
internal/certs    five embedded CA trust stores
internal/checks   the individual checks (protocols, ciphers, certificate,
                  vulnerabilities, HTTP, client simulation, curves, DNS, …)
internal/rating   SSL-Labs letter-grade engine
internal/report   findings model, terminal renderer, JSON/CSV exporters
etc/              canonical copies of the embedded data files
```

---

## Credit

The cipher mapping, CA bundles and the semantics of the individual checks derive
from [testssl.sh](https://github.com/testssl/testssl.sh) (GPLv2), by Dirk Wetter
and contributors. `ghosttls` is an independent reimplementation of that
functionality in Go.
