package tlsx

import "encoding/binary"

// builder is a minimal append-only byte buffer with helpers for the
// length-prefixed structures pervasive in TLS. Length placeholders are
// back-patched via the blockN helpers.
type builder struct {
	b []byte
}

func (w *builder) u8(v uint8)   { w.b = append(w.b, v) }
func (w *builder) u16(v uint16) { w.b = binary.BigEndian.AppendUint16(w.b, v) }
func (w *builder) u24(v uint32) { w.b = append(w.b, byte(v>>16), byte(v>>8), byte(v)) }
func (w *builder) raw(p []byte) { w.b = append(w.b, p...) }

// block8/16/24 write a length-prefixed block: they reserve n length bytes, run
// fn to append the body, then back-patch the length. This keeps the nested
// TLS length math correct without manual bookkeeping.
func (w *builder) block8(fn func(*builder))  { w.block(1, fn) }
func (w *builder) block16(fn func(*builder)) { w.block(2, fn) }
func (w *builder) block24(fn func(*builder)) { w.block(3, fn) }

func (w *builder) block(n int, fn func(*builder)) {
	start := len(w.b)
	for i := 0; i < n; i++ {
		w.b = append(w.b, 0)
	}
	fn(w)
	length := len(w.b) - start - n
	switch n {
	case 1:
		w.b[start] = byte(length)
	case 2:
		binary.BigEndian.PutUint16(w.b[start:], uint16(length))
	case 3:
		w.b[start] = byte(length >> 16)
		w.b[start+1] = byte(length >> 8)
		w.b[start+2] = byte(length)
	}
}

func (w *builder) bytes() []byte { return w.b }
