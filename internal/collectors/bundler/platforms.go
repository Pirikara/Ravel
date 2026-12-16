package bundler

import (
	"slices"
	"strings"
)

// Compare a locked artifact with a declared target, never the scanner host.
// Keep the fallback rules narrow: in particular, a GNU-specific build cannot
// satisfy a musl target. Unrecognized native platforms require an exact match.
func platformRank(artifact, target string) int {
	if artifact == "" {
		return 1
	}
	if artifact == target {
		return 5
	}
	cpu, os, ok := strings.Cut(artifact, "-")
	tc, tos, tok := strings.Cut(target, "-")
	if !ok || !tok {
		return 0
	}
	if cpu == tc && (os == "linux" && (tos == "linux-gnu" || tos == "linux-musl") ||
		os == "linux-gnu" && tos == "linux") {
		return 4
	}
	if (cpu == tc || cpu == "universal") && darwinPlatform(os) && darwinPlatform(tos) &&
		(os == "darwin" || tos == "darwin" || os == tos) {
		// A matching Darwin release outranks CPU specificity.
		if os == tos {
			return 4
		}
		if cpu == tc {
			return 3
		}
		return 2
	}
	return 0
}

func darwinPlatform(os string) bool {
	version, ok := strings.CutPrefix(os, "darwin")
	version = strings.TrimPrefix(version, "-")
	return ok && strings.Trim(version, "0123456789.") == ""
}

// A variant choice is meaningful only within a single release and source.
// An unresolved tie must not turn into an input-order-dependent edge.
func selectVariants(entries []*entry, targets []string) (map[string]*entry, bool) {
	if len(targets) == 0 || len(entries) == 0 {
		return nil, false
	}
	first := entries[0]
	seen := make(map[string]bool)
	for _, e := range entries {
		if e.block != first.block || e.component.Version != first.component.Version || seen[e.component.Platform] {
			return nil, false
		}
		seen[e.component.Platform] = true
	}
	selected := make(map[string]*entry)
	unique := true
	for _, target := range targets {
		best := 0
		for _, e := range entries {
			rank := platformRank(e.component.Platform, target)
			if rank > best {
				best, selected[target] = rank, e
			} else if rank > 0 && rank == best {
				selected[target] = nil
			}
		}
		if best > 0 && selected[target] == nil {
			// Omit this target only. A tie on an unversioned target
			// cannot invalidate an exact match on another target.
			unique = false
		}
	}
	return selected, unique
}

func lockedTargets(platforms []string) []string {
	targets := slices.Clone(platforms)
	slices.Sort(targets)
	return slices.Compact(targets)
}

// Both endpoints must be selected on the same target. In particular, a
// generic owner may be shadowed by a native sibling of the same release.
func matchingTargets(owner *entry, candidates []*entry, byName map[string][]*entry, targets []string) (map[*entry][]string, bool) {
	children, unique := selectVariants(candidates, targets)
	var parents map[string]*entry
	if owner != nil {
		var siblings []*entry
		for _, other := range byName[owner.component.Name] {
			if other.block == owner.block && other.component.Version == owner.component.Version {
				siblings = append(siblings, other)
			}
		}
		var parentsUnique bool
		parents, parentsUnique = selectVariants(siblings, targets)
		unique = unique && parentsUnique
	}
	active := make(map[*entry][]string)
	for _, target := range targets {
		if child := children[target]; child != nil && (owner == nil || parents[target] == owner) {
			active[child] = append(active[child], target)
		}
	}
	return active, unique
}
