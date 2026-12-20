package nuget

import "testing"

func TestRestoreSatisfies(t *testing.T) {
	for _, tc := range []struct {
		declared, recorded, resolved string
		want                         bool
	}{
		{"1.0.0", "[1.0.0, )", "1.1.0", true},
		{"1.0", "1.0.0", "1.10", true},
		{"1.10", "1.10", "1.9", false},
		{"[1.0.0]", "[1.0.0]", "1.0.0", true},
		{"[1.0]", "[1.0.0]", "1.0.0", true},
		{"[1.1]", "[1.1.0, 1.1.0]", "1.1.0", true},
		{"[1.1, 1.1.0]", "[1.1.0]", "1.1.0", true},
		{"[1.1]", "[1.1.0, 1.2.0]", "1.1.0", false},
		{"[1.1]", "[1.0.0, 1.1.0]", "1.1.0", false},
		{"[1.1]", "[1.1.0, 1.1.0)", "1.1.0", false},
		{"[1.1]", "[1.1.0, ]", "1.1.0", false},
		{"[1.0.0.0]", "[1.0]", "1.0.0", true},
		{"[1.0]", "[1.0.0]", "1.0.1", false},
		{"[1.0]", "[1.0.1]", "1.0.0", false},
		{"[1.0]", "1.0.0", "1.0.0", false},
		{"[1.0.0-rc]", "[1.0.0-rc]", "1.0.0-rc", true},
		{"[1.0.0]", "[1.0.0]", "1.1.0", false},
		{"1.0.0", "[1.0.0]", "1.0.0", false},
		{"1.0.0", "[1.1.0, )", "1.2.0", false},
		{"1.0.0", "[1.0.0,2.0.0)", "1.1.0", false},
		{"*", "1.0.0", "1.0.0", false},
		{"1.0.0", "1.0.0", "1.0.0-rc", false},
	} {
		if got := restoreSatisfies(tc.declared, tc.recorded, tc.resolved); got != tc.want {
			t.Errorf("restoreSatisfies(%q,%q,%q) = %t", tc.declared, tc.recorded, tc.resolved, got)
		}
	}
}
