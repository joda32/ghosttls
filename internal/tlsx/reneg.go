package tlsx

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
)

// RenegVerdict is the outcome of the client-initiated renegotiation probe.
type RenegVerdict int

const (
	RenegNotTested RenegVerdict = iota // could not complete a baseline handshake
	RenegRefused                       // server rejected the renegotiation (good)
	RenegAccepted                      // server honoured it (DoS exposure, CVE-2011-1473)
)

// renegSuites maps the ECDHE+AES-GCM ciphers the probe supports to their AES key
// length in bytes.
var renegSuites = map[CipherID]int{
	{0xc0, 0x2b}: 16, // ECDHE-ECDSA-AES128-GCM-SHA256
	{0xc0, 0x2c}: 32, // ECDHE-ECDSA-AES256-GCM-SHA384 (SHA256 PRF still, TLS1.2 GCM)
	{0xc0, 0x2f}: 16, // ECDHE-RSA-AES128-GCM-SHA256
	{0xc0, 0x30}: 32, // ECDHE-RSA-AES256-GCM-SHA384
}

// renegOfferedCiphers is the ECDHE+AES-GCM list the baseline handshake offers.
var renegOfferedCiphers = []CipherID{{0xc0, 0x2b}, {0xc0, 0x2c}, {0xc0, 0x2f}, {0xc0, 0x30}}

// ProbeClientReneg completes a real TLS 1.2 ECDHE handshake, then sends a
// client-initiated renegotiation ClientHello (carrying the RFC 5746 verify_data)
// inside the established session and observes the server's reaction. A server
// that answers with a ServerHello accepts client renegotiation and is exposed to
// the renegotiation-DoS (CVE-2011-1473); one that sends a no_renegotiation /
// handshake_failure alert, or drops the connection, refuses it. Limited to
// ECDHE+AES-GCM on P-256/384/521/X25519; other negotiations return RenegNotTested.
func ProbeClientReneg(t Target) (RenegVerdict, error) {
	timeout := t.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	c, err := dialTarget(t, timeout)
	if err != nil {
		return RenegNotTested, err
	}
	defer c.close()
	if t.StartTLS != "" {
		if err := doStartTLS(c, t.StartTLS, t.ServerName); err != nil {
			return RenegNotTested, err
		}
	}

	h := &tls12Handshake{conn: c, serverName: t.ServerName}
	if err := h.handshake(); err != nil {
		return RenegNotTested, nil // couldn't drive a baseline handshake; honestly "not tested"
	}
	return h.renegotiate()
}

// tls12Handshake drives one TLS 1.2 ECDHE+AES-GCM handshake and holds the
// derived record-protection state for the renegotiation step.
type tls12Handshake struct {
	conn       *conn
	serverName string

	transcript   []byte // concatenated handshake messages (no record headers)
	clientRandom []byte
	serverRandom []byte
	keyLen       int

	clientKey, serverKey []byte
	clientIV, serverIV   []byte
	clientSeq, serverSeq uint64
	clientVerifyData     []byte
}

func (h *tls12Handshake) handshake() error {
	// ClientHello (reuse the builder; strip the 5-byte record header for the
	// handshake transcript).
	chRecord := buildClientHello(&HelloOpts{
		Version:    VerTLS12,
		Ciphers:    renegOfferedCiphers,
		ServerName: h.serverName,
	})
	chHS := chRecord[5:]
	h.clientRandom = chHS[6:38] // skip msg hdr(4) + legacy_version(2)
	h.transcript = append(h.transcript, chHS...)
	if err := h.conn.writeRaw(chRecord); err != nil {
		return err
	}

	// Read the server flight: ServerHello..ServerHelloDone.
	flight, fatal := readHandshakeFlight(h.conn, 24)
	if fatal || len(flight) == 0 {
		return errNoServerHello
	}
	h.transcript = append(h.transcript, flight...)
	msgs := splitHandshake(flight)

	var cipher CipherID
	var curveID uint16
	var serverPub []byte
	haveSH, haveSKE := false, false
	for _, m := range msgs {
		switch m.typ {
		case hsServerHello:
			sr, cph, ok := parseServerHelloRandomCipher(m.body)
			if !ok {
				return errNoServerHello
			}
			h.serverRandom, cipher, haveSH = sr, cph, true
		case hsServerKeyExchange:
			cid, pub, ok := parseECDHEServerKeyExchange(m.body)
			if !ok {
				return errNoServerHello
			}
			curveID, serverPub, haveSKE = cid, pub, true
		}
	}
	if !haveSH || !haveSKE {
		return errNoServerHello
	}
	keyLen, ok := renegSuites[cipher]
	if !ok {
		return errNoServerHello // non-GCM cipher; unsupported by this probe
	}
	h.keyLen = keyLen
	curve := ecdhCurve(curveID)
	if curve == nil {
		return errNoServerHello // curve we can't do
	}

	// ECDHE: client ephemeral + shared secret (pre_master_secret).
	priv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	peer, err := curve.NewPublicKey(serverPub)
	if err != nil {
		return err
	}
	preMaster, err := priv.ECDH(peer)
	if err != nil {
		return err
	}

	// ClientKeyExchange: ECPoint = len(1) || client_public.
	clientPub := priv.PublicKey().Bytes()
	cke := &builder{}
	cke.u8(hsClientKeyExchange)
	cke.block24(func(w *builder) {
		w.block8(func(w *builder) { w.raw(clientPub) })
	})
	ckeHS := cke.bytes()
	h.transcript = append(h.transcript, ckeHS...)

	// Derive keys.
	master := prf12(preMaster, "master secret", append(append([]byte{}, h.clientRandom...), h.serverRandom...), 48)
	keyBlock := prf12(master, "key expansion", append(append([]byte{}, h.serverRandom...), h.clientRandom...), 2*keyLen+8)
	h.clientKey = keyBlock[0:keyLen]
	h.serverKey = keyBlock[keyLen : 2*keyLen]
	h.clientIV = keyBlock[2*keyLen : 2*keyLen+4]
	h.serverIV = keyBlock[2*keyLen+4 : 2*keyLen+8]

	// Send ClientKeyExchange (plaintext), ChangeCipherSpec, then encrypted Finished.
	if err := h.writePlainRecord(recHandshake, ckeHS); err != nil {
		return err
	}
	if err := h.writePlainRecord(recChangeCipherSpec, []byte{0x01}); err != nil {
		return err
	}
	h.clientVerifyData = prf12(master, "client finished", transcriptHash(h.transcript), 12)
	fin := &builder{}
	fin.u8(hsFinished)
	fin.block24(func(w *builder) { w.raw(h.clientVerifyData) })
	finHS := fin.bytes()
	h.transcript = append(h.transcript, finHS...)
	if err := h.writeEncrypted(recHandshake, finHS); err != nil {
		return err
	}

	// Read server ChangeCipherSpec + encrypted Finished to confirm the handshake.
	if err := h.expectServerCCSAndFinished(master); err != nil {
		return err
	}
	return nil
}

// renegotiate sends a client-initiated renegotiation ClientHello carrying the
// RFC 5746 verify_data and classifies the server's response.
func (h *tls12Handshake) renegotiate() (RenegVerdict, error) {
	chRecord := buildClientHello(&HelloOpts{
		Version:    VerTLS12,
		Ciphers:    renegOfferedCiphers,
		ServerName: h.serverName,
		RenegInfo:  h.clientVerifyData,
	})
	chHS := chRecord[5:]
	if err := h.writeEncrypted(recHandshake, chHS); err != nil {
		return RenegNotTested, nil
	}
	// Read the reaction.
	for i := 0; i < 8; i++ {
		rec, err := h.conn.readRecord()
		if err != nil {
			return RenegRefused, nil // dropped connection => refused
		}
		switch rec.typ {
		case recAlert, recHandshake, recApplicationData:
			pt, derr := h.decrypt(rec)
			if derr != nil {
				// A plaintext (unencrypted) alert also means a refusal.
				if rec.typ == recAlert {
					return RenegRefused, nil
				}
				continue
			}
			switch rec.typ {
			case recAlert:
				return RenegRefused, nil // no_renegotiation / handshake_failure
			case recHandshake:
				if len(pt) > 0 && pt[0] == hsServerHello {
					return RenegAccepted, nil // server began a new handshake
				}
			}
		}
	}
	return RenegRefused, nil
}

// expectServerCCSAndFinished reads the server's ChangeCipherSpec and encrypted
// Finished and verifies the handshake completed.
func (h *tls12Handshake) expectServerCCSAndFinished(master []byte) error {
	sawCCS := false
	for i := 0; i < 8; i++ {
		rec, err := h.conn.readRecord()
		if err != nil {
			return err
		}
		switch rec.typ {
		case recChangeCipherSpec:
			sawCCS = true
		case recAlert:
			return errFatalAlert
		case recHandshake:
			if !sawCCS {
				continue
			}
			pt, err := h.decrypt(rec)
			if err != nil {
				return err
			}
			if len(pt) >= 4 && pt[0] == hsFinished {
				// Optionally verify the server verify_data; its presence is enough
				// to confirm the handshake succeeded for the purposes of the probe.
				return nil
			}
		}
	}
	return errNoServerHello
}

// writePlainRecord frames and sends an unencrypted record.
func (h *tls12Handshake) writePlainRecord(typ uint8, payload []byte) error {
	rec := &builder{}
	rec.u8(typ)
	rec.u16(uint16(VerTLS12))
	rec.block16(func(w *builder) { w.raw(payload) })
	return h.conn.writeRaw(rec.bytes())
}

// writeEncrypted seals payload under the client write key (TLS 1.2 AES-GCM) and
// sends it as a record of the given content type.
func (h *tls12Handshake) writeEncrypted(typ uint8, payload []byte) error {
	gcm, err := newGCM(h.clientKey)
	if err != nil {
		return err
	}
	seq := h.clientSeq
	h.clientSeq++
	var explicit [8]byte
	binary.BigEndian.PutUint64(explicit[:], seq)
	nonce := append(append([]byte{}, h.clientIV...), explicit[:]...)
	aad := aeadAAD(seq, typ, len(payload))
	sealed := gcm.Seal(nil, nonce, payload, aad)
	body := append(explicit[:], sealed...)
	return h.writePlainRecord(typ, body)
}

// decrypt opens a server-encrypted record under the server write key.
func (h *tls12Handshake) decrypt(rec *record) ([]byte, error) {
	gcm, err := newGCM(h.serverKey)
	if err != nil {
		return nil, err
	}
	if len(rec.payload) < 8+gcm.Overhead() {
		return nil, errNoServerHello
	}
	explicit := rec.payload[:8]
	ct := rec.payload[8:]
	seq := h.serverSeq
	nonce := append(append([]byte{}, h.serverIV...), explicit...)
	aad := aeadAAD(seq, rec.typ, len(ct)-gcm.Overhead())
	pt, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, err
	}
	h.serverSeq++
	return pt, nil
}

// --- crypto helpers ---

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// aeadAAD builds the TLS 1.2 AEAD additional_data: seq(8) || type(1) ||
// version(2) || plaintext_length(2).
func aeadAAD(seq uint64, typ uint8, ptLen int) []byte {
	aad := make([]byte, 13)
	binary.BigEndian.PutUint64(aad[0:8], seq)
	aad[8] = typ
	binary.BigEndian.PutUint16(aad[9:11], uint16(VerTLS12))
	binary.BigEndian.PutUint16(aad[11:13], uint16(ptLen))
	return aad
}

// prf12 is the TLS 1.2 PRF (P_SHA256), RFC 5246 §5.
func prf12(secret []byte, label string, seed []byte, length int) []byte {
	labelSeed := append([]byte(label), seed...)
	out := make([]byte, 0, length)
	a := labelSeed
	for len(out) < length {
		ha := hmac.New(sha256.New, secret)
		ha.Write(a)
		a = ha.Sum(nil)
		hb := hmac.New(sha256.New, secret)
		hb.Write(a)
		hb.Write(labelSeed)
		out = append(out, hb.Sum(nil)...)
	}
	return out[:length]
}

func transcriptHash(transcript []byte) []byte {
	sum := sha256.Sum256(transcript)
	return sum[:]
}

// parseServerHelloRandomCipher extracts server_random and the negotiated cipher
// from a ServerHello body.
func parseServerHelloRandomCipher(body []byte) (random []byte, cipher CipherID, ok bool) {
	// version(2) random(32) session_id_len(1) session_id cipher(2) ...
	if len(body) < 2+32+1 {
		return nil, CipherID{}, false
	}
	random = body[2:34]
	sidLen := int(body[34])
	off := 35 + sidLen
	if len(body) < off+2 {
		return nil, CipherID{}, false
	}
	cipher = CipherID{body[off], body[off+1]}
	return random, cipher, true
}

// parseECDHEServerKeyExchange reads the named curve id and server public key
// from an ECDHE ServerKeyExchange body: curve_type(1)=named_curve, named_curve(2),
// pubkey_len(1), pubkey, then a signature we ignore.
func parseECDHEServerKeyExchange(body []byte) (curveID uint16, pub []byte, ok bool) {
	if len(body) < 4 || body[0] != 3 { // 3 = named_curve
		return 0, nil, false
	}
	curveID = uint16(body[1])<<8 | uint16(body[2])
	pubLen := int(body[3])
	if len(body) < 4+pubLen {
		return 0, nil, false
	}
	return curveID, body[4 : 4+pubLen], true
}
