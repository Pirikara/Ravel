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

func TestReleaseAgainstPrereleaseRequirement(t *testing.T) {
	for _, tc := range []struct {
		version, requirement string
		want                 bool
	}{
		{"4.2.0", ">= 4.0.0.dev.5", true},
		{"4", "> 4.0.0.rc1", true},
		{"4.0", "= 4.0.beta.1", false},
		{"4.0", "!= 4.0.beta.1", true},
		{"4.0.1", "< 4.0.2.rc1", true},
		{"4.0", "<= 4.0.beta.1", false},
		{"4.0.1", "~> 4.0.0.dev.5", true},
		{"4.1", "~> 4.0.0.dev.5", false},
		{"3.10", ">= 4.0.0.dev.5", false},
	} {
		if got, known := Match(tc.version, []string{tc.requirement}); !known || got != tc.want {
			t.Errorf("%s %s got %v, known %v", tc.version, tc.requirement, got, known)
		}
	}
	for _, req := range []string{"4.0..pre", "4.pre.", "4.beta+1", "4.0-pre1", "4.0.0.1dev"} {
		if _, known := Match("4.2.0", []string{">= " + req}); known {
			t.Errorf("unexpectedly accepted %q", req)
		}
	}
}
