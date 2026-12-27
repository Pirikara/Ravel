package common

import "testing"

func TestNodeRangePrereleaseBoundaries(t *testing.T) {
	for _, tc := range []struct {
		required, version string
		want              bool
	}{
		{">= 1.2.0-alpha", "1.2.0-beta.1", true},
		{">= 1.2.0-alpha", "1.3.0-alpha", false},
		{"^1.2.0-alpha", "1.2.1-beta", false},
		{">1.0.0 <1.3.0-rc", "1.3.0-alpha", true},
		{">1.0.0 <1.3.0-rc", "1.2.0-alpha", false},
		{"^1 || >=2.0.0-alpha", "1.3.0-beta", false},
		{"^1 || >=2.0.0-alpha", "2.0.0-beta", true},
		{">=1.2.0-alpha", "1.3.0", true},
		{">=1.2.0-alpha", "1.1.0", false},
	} {
		if got, verified := NodeRange(tc.required, tc.version); !verified || got != tc.want {
			t.Errorf("%s against %q: got (%t,%t), want (%t,true)", tc.version, tc.required, got, verified, tc.want)
		}
	}
	if _, verified := NodeRange("latest", "1.2.0-beta"); verified {
		t.Fatal("a dist-tag is not a verified range")
	}
}

func TestNodeRangeStableBoundaries(t *testing.T) {
	for _, tc := range []struct {
		required, version string
		want              bool
	}{
		{"~0.0.0", "0.0.0", true},
		{"~0.0.0", "0.0.9", true},
		{"~0.0.0", "0.1.0", false},
		{"~0.0.0", "1.0.0", false},
		{"~0.0.0 || 2.x", "1.0.0", false},
		{"~0.0.0 || 2.x", "2.1.0", true},
		{"~0", "0.1.0", true},
		{"~0.0", "0.1.0", false},
		{"^0.0.0", "0.0.1", false},
		{"^*", "1.0.0", true},
		{"<=x", "2.0.0", true},
		{">*", "1.0.0", false},
	} {
		if got, verified := NodeRange(tc.required, tc.version); !verified || got != tc.want {
			t.Errorf("%s against %q: got (%t,%t), want (%t,true)", tc.version, tc.required, got, verified, tc.want)
		}
	}
	for _, tc := range [][2]string{{"latest", "1.0.0"}, {"^1", "1.x"}, {"^1", "1.0"}} {
		if _, verified := NodeRange(tc[0], tc[1]); verified {
			t.Errorf("%q against %q should be unverified", tc[1], tc[0])
		}
	}
}
