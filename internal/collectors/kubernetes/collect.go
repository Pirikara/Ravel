package kubernetes

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	packageurl "github.com/package-url/packageurl-go"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/collectors/oci"
	"github.com/Pirikara/Ravel/internal/model"
)

var platformPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]*/[a-z0-9][a-z0-9_.-]*(?:/[a-zA-Z0-9_.-]+)?$`)

type imageScanner func(string, string) (model.Document, error)

// Collect uses the registry collector sequentially. A supplied tag is resolved
// once per normalized reference; package occurrences are isolated by immutable
// image identity. No target process or cluster-side workload is executed.
func Collect(plan Plan, platform string, cache *oci.AnalysisCache) (model.Document, error) {
	return collect(plan, platform, func(reference, platform string) (model.Document, error) {
		return oci.CollectReferenceWithCache(reference, platform, cache)
	})
}

func collect(plan Plan, platform string, scan imageScanner) (model.Document, error) {
	if !platformPattern.MatchString(platform) {
		return model.Document{}, errors.New("Kubernetes scans require --platform os/architecture[/variant]")
	}
	project := filepath.Base(filepath.Clean(plan.Source))
	if plan.Source == "-" {
		project = "kubernetes-stdin"
	}
	doc := common.NewDocument(plan.Source, project, "kubernetes", nil)
	doc.Metadata = &model.Metadata{Lifecycles: []string{"design"}, Evidence: append([]model.Evidence{}, plan.evidence...)}
	doc.Sources = append([]string{}, plan.Sources...)
	doc.Coverage.Platforms = []string{platform}
	doc.Coverage.Issues = append(doc.Coverage.Issues, plan.issues...)
	if len(plan.issues) > 0 {
		doc.Coverage.GraphState = "partial"
		doc.Coverage.OriginState = "partial"
	}
	references := map[string]string{}
	images := map[string]bool{}
	for _, w := range plan.workloads {
		identity := w.identity
		workloadID := "kubernetes:workload:" + common.ID(identity.APIVersion+"\x00"+identity.Kind+"\x00"+identity.Namespace+"\x00"+identity.Name)
		doc.Components = append(doc.Components, model.Component{ID: workloadID, Kind: "application", Name: identity.Kind + "/" + identity.Name, Kubernetes: &identity, Evidence: []model.Evidence{w.evidence}})
		doc.Edges = append(doc.Edges, model.Edge{From: "root", To: workloadID, Kind: "contains", Evidence: w.evidence})
		for _, c := range w.containers {
			imageID := references[c.image]
			if imageID == "" {
				if len(references) >= MaxImages {
					return model.Document{}, errors.New("too many distinct declared images")
				}
				input, err := scan(c.image, platform)
				if err != nil {
					return model.Document{}, fmt.Errorf("image for %s/%s container %s: %w", identity.Kind, identity.Name, c.identity.Container, err)
				}
				resolved, err := name.NewDigest(input.Source)
				if err != nil || !strings.HasPrefix(resolved.DigestStr(), "sha256:") || len(resolved.DigestStr()) != 71 {
					return model.Document{}, errors.New("image collector did not return a selected SHA-256 manifest reference")
				}
				imageID = "kubernetes:image:" + common.ID(resolved.Name()+"\x00"+platform)
				references[c.image] = imageID
				if !images[imageID] {
					images[imageID] = true
					if len(images) == 1 {
						doc.Metadata.Lifecycles = append(doc.Metadata.Lifecycles, "post-build")
					}
					manifestEvidence := model.Evidence{Collector: "oci-registry", InputPath: resolved.Name(), InputDigest: resolved.DigestStr(), Method: "image-manifest"}
					purl := packageurl.NewPackageURL("oci", "", filepath.Base(resolved.RepositoryStr()), resolved.DigestStr(), packageurl.QualifiersFromMap(map[string]string{"repository_url": resolved.Context().Name(), "arch": strings.Split(platform, "/")[1]}), "").ToString()
					doc.Components = append(doc.Components, model.Component{ID: imageID, Kind: "container", Name: resolved.Context().Name(), Version: resolved.DigestStr(), Platform: platform, PURL: purl, PURLBasis: "source_qualified", Image: &model.ImageIdentity{Reference: resolved.Name(), Platform: platform}, Evidence: []model.Evidence{c.evidence, manifestEvidence}})
					if err := appendImage(&doc, input, imageID, resolved.Name()); err != nil {
						return model.Document{}, err
					}
				}
			}
			identity := c.identity
			containerID := "kubernetes:container:" + common.ID(workloadID+"\x00"+identity.ContainerType+"\x00"+identity.Container)
			doc.Components = append(doc.Components, model.Component{ID: containerID, Kind: "application", Name: identity.Container, Kubernetes: &identity, Evidence: []model.Evidence{c.evidence}})
			doc.Edges = append(doc.Edges, model.Edge{From: workloadID, To: containerID, Kind: "contains", Evidence: c.evidence}, model.Edge{From: containerID, To: imageID, Kind: "depends_on", Evidence: c.evidence})
			if len(doc.Components) > 200000 || len(doc.Edges) > 1000000 {
				return model.Document{}, errors.New("Kubernetes inventory exceeds component/edge limits")
			}
		}
	}
	common.Finalize(&doc)
	return doc, nil
}

func appendImage(doc *model.Document, input model.Document, imageID, reference string) error {
	ids := map[string]string{"root": imageID}
	for _, c := range input.Components {
		if c.ID == "" || c.ID == "root" || ids[c.ID] != "" {
			return errors.New("invalid image component identity")
		}
		ids[c.ID] = imageID + ":" + common.ID(c.ID)
	}
	for _, c := range input.Components {
		c.ID = ids[c.ID]
		c.Context = strings.TrimSpace(c.Context + " image=" + reference)
		doc.Components = append(doc.Components, c)
	}
	for _, e := range input.Edges {
		from, to := ids[e.From], ids[e.To]
		if from == "" || to == "" {
			return errors.New("image dependency references an unknown component")
		}
		if e.From == "root" && e.Condition == "" && (e.Kind == "installed" || e.Kind == "observed") {
			e.Kind = "contains"
		}
		e.From, e.To = from, to
		doc.Edges = append(doc.Edges, e)
	}
	for _, o := range input.Origins {
		if ids[o.Occurrence] == "" {
			return errors.New("image origin references an unknown component")
		}
		o.Occurrence = ids[o.Occurrence]
		doc.Origins = append(doc.Origins, o)
	}
	for _, d := range input.Development {
		if ids[d.Occurrence] == "" {
			return errors.New("image development record references an unknown component")
		}
		d.Occurrence = ids[d.Occurrence]
		doc.Development = append(doc.Development, d)
	}
	for _, r := range input.Runtimes {
		r.Scope = reference + ":" + r.Scope
		doc.Runtimes = append(doc.Runtimes, r)
	}
	doc.Sources = append(doc.Sources, reference)
	doc.Coverage.Inputs = append(doc.Coverage.Inputs, model.InputCoverage{Project: input.Project, Source: reference, Manager: input.Coverage.Manager, GraphState: input.Coverage.GraphState, OriginState: input.Coverage.OriginState, Packages: input.Coverage.Packages, Edges: input.Coverage.Edges, Issues: input.Coverage.Issues})
	for _, issue := range input.Coverage.Issues {
		issue.Scope = reference + ":" + issue.Scope
		doc.Coverage.Issues = append(doc.Coverage.Issues, issue)
	}
	if input.Coverage.GraphState != "complete_for_scope" {
		doc.Coverage.GraphState = "partial"
	}
	if input.Coverage.OriginState != "complete_for_scope" {
		doc.Coverage.OriginState = "partial"
	}
	return nil
}
