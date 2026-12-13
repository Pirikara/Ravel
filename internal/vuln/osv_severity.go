package vuln

import (
	"strings"

	cvss2 "github.com/pandatix/go-cvss/20"
	cvss30 "github.com/pandatix/go-cvss/30"
	cvss31 "github.com/pandatix/go-cvss/31"
	cvss4 "github.com/pandatix/go-cvss/40"
)

type osvScore struct{ Type, Score string }

func osvSeverity(packageScores, recordScores []osvScore, label string) string {
	for _, scores := range [][]osvScore{packageScores, recordScores} {
		for _, kind := range []string{"CVSS_V4", "CVSS_V3", "CVSS_V2"} {
			for _, s := range scores {
				if s.Type != kind {
					continue
				}
				n := osvBaseScore(s)
				switch {
				case n < 0:
					continue
				case n >= 9 && kind != "CVSS_V2":
					return "critical"
				case n >= 7:
					return "high"
				case n >= 4:
					return "medium"
				case n > 0:
					return "low"
				default:
					return "unknown"
				}
			}
		}
	}
	label = strings.ToLower(label)
	if label == "moderate" {
		return "medium"
	}
	if ValidSeverity(label) {
		return label
	}
	return "unknown"
}

func osvBaseScore(s osvScore) float64 {
	switch s.Type {
	case "CVSS_V4":
		if v, err := cvss4.ParseVector(s.Score); err == nil {
			return v.Score()
		}
	case "CVSS_V3":
		if strings.HasPrefix(s.Score, "CVSS:3.1/") {
			if v, err := cvss31.ParseVector(s.Score); err == nil {
				return v.BaseScore()
			}
		} else if v, err := cvss30.ParseVector(s.Score); err == nil {
			return v.BaseScore()
		}
	case "CVSS_V2":
		if v, err := cvss2.ParseVector(strings.TrimPrefix(s.Score, "CVSS:2.0/")); err == nil {
			return v.BaseScore()
		}
	}
	return -1
}
