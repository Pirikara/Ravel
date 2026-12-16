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
	return CollectWithAnalyzer(plan, platform, cache, oci.Analyzer{})
}

func CollectWithAnalyzer(plan Plan, platform string, cache *oci.AnalysisCache, an oci.Analyzer) (model.Document, error) {
	return collect(plan, platform, func(reference, platform string) (model.Document, error) {
		return an.CollectReferenceWithCache(reference, platform, cache)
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
					if err := common.AppendArtifact(&doc, input, imageID, resolved.Name(), "image="+resolved.Name()); err != nil {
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
