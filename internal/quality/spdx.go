package quality

import (
	"fmt"
	"net/mail"
	"strings"
	"time"

	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/sbommeta"
)

type primaryReference struct {
	id, path string
}

// Explicit documentDescribes targets retain their paths. Otherwise normalize
// either relationship direction. Files may also be described; when a package
// is identified, only packages participate in this profile's primary check.
func spdxPrimaryReferences(document object, packages map[string]bool) []primaryReference {
	var refs []primaryReference
	for i, v := range arr(document["documentDescribes"]) {
		refs = append(refs, primaryReference{str(v), fmt.Sprintf("/documentDescribes/%d", i)})
	}
	if len(refs) > 0 {
		return refs
	}
	var packageRefs []primaryReference
	for i, v := range arr(document["relationships"]) {
		rel := obj(v)
		id := ""
		switch {
		case rel["relationshipType"] == "DESCRIBES" && rel["spdxElementId"] == document["SPDXID"]:
			id = str(rel["relatedSpdxElement"])
		case rel["relationshipType"] == "DESCRIBED_BY" && rel["relatedSpdxElement"] == document["SPDXID"]:
			id = str(rel["spdxElementId"])
		default:
			continue
		}
		ref := primaryReference{id, fmt.Sprintf("/relationships/%d", i)}
		refs = append(refs, ref)
		if packages[id] {
			packageRefs = append(packageRefs, ref)
		}
	}
	if len(packageRefs) > 0 {
		return packageRefs
	}
	return refs
}

// Decode only fields with standard equivalents or profile requirements, so
// large provenance/evidence annotations are not materialized a second time.
type spdxGeneration struct {
	Timestamp    string             `json:"timestamp"`
	Tool         model.ToolIdentity `json:"tool"`
	Lifecycles   []string           `json:"lifecycles"`
	Authors      []model.Contact    `json:"authors"`
	Organization string             `json:"organization"`
}

type creatorKey struct {
	role, name, email string
}

func (r *Result) spdxGenerationConsistency(g *spdxGeneration, creators []any, timestamp string) {
	tool := g.Tool.Name
	if g.Tool.Version != "" {
		tool += "-" + g.Tool.Version
	}
	required := map[creatorKey]bool{{role: "Tool", name: tool}: true}
	for _, author := range g.Authors {
		if err := sbommeta.ValidateContact(author); err != nil {
			r.add("error", "generation_metadata_invalid", "/comment", err.Error())
		}
		required[creatorKey{"Person", strings.TrimSpace(author.Name), author.Email}] = true
	}
	if g.Organization != "" {
		if !sbommeta.ValidText(g.Organization) {
			r.add("error", "generation_metadata_invalid", "/comment", "Invalid declared SBOM organization")
		}
		required[creatorKey{role: "Organization", name: strings.TrimSpace(g.Organization)}] = true
	}
	// Index each creator once, including a name-only alias when an email is
	// provided. This avoids an authors-by-creators quadratic comparison.
	index := map[creatorKey][]int{}
	for i, value := range creators {
		role, body, ok := strings.Cut(strings.TrimSpace(str(value)), ": ")
		if !ok || role != "Tool" && role != "Person" && role != "Organization" {
			continue
		}
		body = strings.TrimSpace(body)
		key := creatorKey{role: role, name: body}
		index[key] = append(index[key], i)
		if role == "Tool" || !strings.HasSuffix(body, ")") {
			continue
		}
		if split := strings.LastIndex(body, " ("); split >= 0 {
			value := body[split+2 : len(body)-1]
			address, err := mail.ParseAddress(value)
			if err == nil && address.Address == value {
				key = creatorKey{role, strings.TrimSpace(body[:split]), value}
				index[key] = append(index[key], i)
				key.email = ""
				index[key] = append(index[key], i)
			}
		}
	}
	covered := make([]bool, len(creators))
	consistent := true
	for key := range required {
		positions := index[key]
		consistent = consistent && len(positions) > 0
		for _, i := range positions {
			covered[i] = true
		}
	}
	standardTime, standardErr := time.Parse(time.RFC3339, timestamp)
	annotationTime, annotationErr := time.Parse(time.RFC3339, g.Timestamp)
	if !consistent || standardErr != nil || annotationErr != nil || !standardTime.Equal(annotationTime) {
		r.add("error", "generation_metadata_inconsistent", "/comment", "Generation annotation tool, timestamp, authors and organization must agree with standard creation fields")
	}
	for _, matched := range covered {
		if !matched {
			r.add("warning", "generation_creators_additional", "/creationInfo/creators", "Additional standard creators are not covered by the Ravel generation annotation")
			break
		}
	}
}
