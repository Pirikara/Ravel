package common

import "testing"

func TestVCSSubdirectoryTarget(t *testing.T) {
	for _, test := range []struct {
		input, target string
		valid         bool
	}{
		{"", "", true}, {".", "", true},
		{"packages/core", "subdirectory=packages/core", true},
		{"../core", "", false}, {"..", "", false}, {"/core", "", false},
		{"packages/../core", "", false}, {"packages\\core", "", false},
		{"core\n", "", false}, {"core/", "", false},
	} {
		t.Run(test.input, func(t *testing.T) {
			target, valid := VCSSubdirectoryTarget(test.input)
			if target != test.target || valid != test.valid {
				t.Fatalf("got (%q, %v), want (%q, %v)", target, valid, test.target, test.valid)
			}
		})
	}
}
