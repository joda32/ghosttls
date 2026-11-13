package checks

import "testing"

func TestParseMaxAge(t *testing.T) {
	cases := []struct {
		in     string
		want   int
		wantOK bool
	}{
		{"max-age=31536000; includeSubDomains; preload", 31536000, true},
		{"max-age=0", 0, true},
		{`max-age="15552000"`, 15552000, true},
		{"includeSubDomains; max-age=600", 600, true},
		{"max-age=abc", 0, false},
		{"includeSubDomains", 0, false},
		{"", 0, false},
	}
	for _, c := range cases {
		got, ok := parseMaxAge(c.in)
		if got != c.want || ok != c.wantOK {
			t.Errorf("parseMaxAge(%q) = (%d,%v), want (%d,%v)", c.in, got, ok, c.want, c.wantOK)
		}
	}
}

func TestCommonPrimesLoaded(t *testing.T) {
	if len(commonPrimes) == 0 {
		t.Fatal("common primes database is empty")
	}
	// A known 512-bit mod_ssl prime from the embedded list.
	key := "D4BCD52406F69B35994B88DE5DB89682C8157F62D8F33633EE5772F11F05AB22D6B5145B9F241E5ACC31FF090A4BC71148976F76795094E71E7903529F5A824B"
	if _, ok := commonPrimes[key]; !ok {
		t.Error("expected a known mod_ssl 512-bit prime to be present")
	}
}

func TestCookieSeverity(t *testing.T) {
	if cookieSeverity(0, 3).String() != "MEDIUM" {
		t.Error("0/3 secure should be MEDIUM")
	}
	if cookieSeverity(3, 3).String() != "OK" {
		t.Error("3/3 secure should be OK")
	}
	if cookieSeverity(1, 3).String() != "INFO" {
		t.Error("1/3 secure should be INFO")
	}
}
