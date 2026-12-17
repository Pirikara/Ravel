package vuln

import (
	"bytes"
	"fmt"
	"maps"
	"slices"
	"text/tabwriter"
	"time"
)

// Use only recorded times. Reading a saved snapshot must not make it look
// newer, and a local source can legitimately have no observation time.
type checkWindow struct {
	first, last time.Time
}

func (w *checkWindow) add(raw string) {
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return
	}
	if w.first.IsZero() || t.Before(w.first) {
		w.first = t
	}
	if w.last.IsZero() || t.After(w.last) {
		w.last = t
	}
}

func (w checkWindow) String() string {
	if w.first.IsZero() {
		return "unknown"
	}
	first := w.first.UTC().Format(time.RFC3339Nano)
	if w.first.Equal(w.last) {
		return first
	}
	return first + " to " + w.last.UTC().Format(time.RFC3339Nano)
}

func writeCoverage(b *bytes.Buffer, r Report) {
	if r.Partial {
		fmt.Fprintln(b, "Coverage is partial. Review the gaps below.")
	}
	switch {
	case r.Packages == 0:
		fmt.Fprintln(b, "No package occurrences to check.")
	case len(r.CoverageByEcosystem) == 0:
		fmt.Fprintln(b, "Per-occurrence source coverage is unavailable for this snapshot.")
	default:
		missing := 0
		for _, c := range r.CoverageByEcosystem {
			missing += c.NoSourceCheck
		}
		fmt.Fprintf(b, "At least one completed source check for %d/%d occurrences (%d unchecked).\n", r.Packages-missing, r.Packages, missing)
	}
	if len(r.Findings) == 0 && r.Packages > 0 {
		fmt.Fprintln(b, "Zero findings do not establish that every package is unaffected.")
	}
	if len(r.Sources) == 0 {
		return
	}
	fmt.Fprintln(b, "Selected sources and recorded check times (UTC)")
	for _, source := range r.Sources {
		var window checkWindow
		switch source {
		case "github-repository":
			for _, checked := range r.Repositories {
				window.add(checked)
			}
		case "cvelistV5":
			window.add(r.CVECheckedAt)
		case "osv":
			for _, checked := range r.OSVCheckedAt {
				window.add(checked)
			}
		case "rpm-updateinfo":
			for _, feed := range r.VendorFeeds {
				window.add(feed.Checked)
			}
		}
		fmt.Fprintf(b, "  %s  %s\n", printable(source), window)
	}
	if len(r.CoverageByEcosystem) == 0 {
		return
	}
	fmt.Fprintln(b, "Source checks by occurrence (columns overlap)")
	w := tabwriter.NewWriter(b, 0, 0, 2, ' ', 0)
	fmt.Fprint(w, "ECOSYSTEM\tTOTAL\tNO CHECK")
	for _, source := range r.Sources {
		fmt.Fprintf(w, "\t%s", printable(source))
	}
	fmt.Fprintln(w)
	for _, eco := range slices.Sorted(maps.Keys(r.CoverageByEcosystem)) {
		c := r.CoverageByEcosystem[eco]
		fmt.Fprintf(w, "%s\t%d\t%d", printable(eco), c.Occurrences, c.NoSourceCheck)
		for _, source := range r.Sources {
			switch source {
			case "github-repository":
				fmt.Fprintf(w, "\t%d", c.RepositoryChecked)
			case "cvelistV5":
				fmt.Fprintf(w, "\t%d", c.CVEIndexSearched)
			case "osv":
				fmt.Fprintf(w, "\t%d", c.OSVChecked)
			case "rpm-updateinfo":
				fmt.Fprintf(w, "\t%d", c.RPMFeedsChecked)
			default:
				fmt.Fprint(w, "\t-")
			}
		}
		fmt.Fprintln(w)
	}
	w.Flush()
}
