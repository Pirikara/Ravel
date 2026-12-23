package upstream

import "testing"

func TestSwiftRepositorySeparators(t *testing.T) {
	want := Coordinate{"swift", "github.com/SomeTeam/QuartzKit"}
	for _, suffix := range []string{"/", ".git/", ".git///"} {
		raw := "https://github.com/SomeTeam/QuartzKit" + suffix
		if got := Normalize("SwiftURL", raw); got != want {
			t.Errorf("normalized %q to %v", raw, got)
		}
		if !sameSourceRepository(want, "git+"+raw+"@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") {
			t.Errorf("could not associate %s with %v", raw, want)
		}
	}
	for _, raw := range []string{"https://github.com/SomeTeam//QuartzKit.git/", "https://github.com/SomeTeam/QuartzKit/tree/main/"} {
		if GitHub(raw) != "" {
			t.Errorf("unexpected GitHub repository for %q", raw)
		}
	}
}
