package nuget

import (
	"slices"
	"strconv"
	"strings"
)

// A bare PackageReference version is an inclusive minimum. Restore writes
// it either literally or as "[minimum, )". Keep exact pins distinct.
func restoreSatisfies(spec, recorded, version string) bool {
	if spec == "" || recorded == "" || version == "" {
		return false
	}
	minimum := func(v string) string {
		if lower, upper, ok := strings.Cut(v, ","); ok && strings.HasPrefix(lower, "[") && strings.TrimSpace(upper) == ")" {
			return strings.TrimSpace(lower[1:])
		}
		return v
	}
	spec, recorded = minimum(spec), minimum(recorded)
	if strings.HasPrefix(spec, "[") && strings.HasSuffix(spec, "]") {
		return spec == recorded && strings.TrimSpace(spec[1:len(spec)-1]) == version
	}
	if spec == recorded && spec == version && projectVersion.MatchString(spec) {
		return true
	}
	a, ok1 := numericRelease(spec)
	b, ok2 := numericRelease(recorded)
	v, ok3 := numericRelease(version)
	return ok1 && ok2 && ok3 && a == b && slices.Compare(v[:], a[:]) >= 0
}

func numericRelease(text string) ([4]int, bool) {
	var parts [4]int
	for i, s := range strings.Split(text, ".") {
		if i >= len(parts) {
			return parts, false
		}
		n, err := strconv.ParseUint(s, 10, 31)
		if err != nil {
			return parts, false
		}
		parts[i] = int(n)
	}
	return parts, true
}
