package rubyversion

import "testing"

func TestNumericRubyGemsRequirementBoundaries(t *testing.T) {
	for _, sample := range []struct {
		version        string
		requirements   []string
		matches, known bool
	}{
		{"2.1.0", []string{"~> 2.0"}, true, true}, {"3.0.0", []string{"~> 2.0"}, false, true},
		{"2.5.0", []string{"~> 2.4.0"}, false, true}, {"2.4.7", []string{"~> 2.4.0"}, true, true},
		{"2.4.0", []string{"= 2.4"}, true, true}, {"2.4.0", []string{">= 2.0", "< 3.0", "!= 2.3"}, true, true},
		{"2.4.0.pre", []string{">= 2.0"}, false, false}, {"2.4.0", []string{"unsupported"}, false, false},
	} {
		matches, known := Match(sample.version, sample.requirements)
		if matches != sample.matches || known != sample.known {
			t.Fatalf("%s %v: (%v,%v)", sample.version, sample.requirements, matches, known)
		}
	}
}
