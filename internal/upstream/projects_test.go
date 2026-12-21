package upstream

import "testing"

func TestSameRelease(t *testing.T) {
	for _, tc := range []struct {
		ecosystem, requested, reported string
		want                           bool
	}{
		{"pypi", "3.10", "3.10.0", true},
		{"pypi", "3.10", "3.10.0rc1", false},
		{"pypi", "3.10", "3.10.post1", false},
		{"pypi", "3.10", "3.10.0+local", false},
		{"pypi", "3.10", "3.10.*", false},
		{"pypi", "1!3.10", "3.10.0", false},
		{"pypi", "3.10", "3.10.1", false},
		{"maven", "3.10", "3.10.0", false},
	} {
		if got := sameRelease(tc.ecosystem, tc.requested, tc.reported); got != tc.want {
			t.Errorf("%s %s vs %s: got %v", tc.ecosystem, tc.requested, tc.reported, got)
		}
	}
}
