package curves

import "testing"

func TestCurveNames(t *testing.T) {
	cases := map[uint16]string{
		23: "secp256r1",
		24: "secp384r1",
		25: "secp521r1",
		29: "curve25519",
	}
	for id, want := range cases {
		if got := Name(id); got != want {
			t.Errorf("Name(%d) = %q, want %q", id, got, want)
		}
	}
	if Name(9999) != "" {
		t.Errorf("Name(unknown) should be empty")
	}
}

func TestCurveBits(t *testing.T) {
	cases := map[uint16]int{23: 256, 24: 384, 25: 521, 29: 253, 256: 2048}
	for id, want := range cases {
		if got := Bits(id); got != want {
			t.Errorf("Bits(%d) = %d, want %d", id, got, want)
		}
	}
}
