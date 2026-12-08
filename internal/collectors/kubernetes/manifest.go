// Package kubernetes inventories images declared in rendered Kubernetes objects.
// It does not render templates, execute commands, or connect to a cluster.
package kubernetes

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	"gopkg.in/yaml.v3"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
)

const (
	MaxFileBytes  = 16 << 20
	MaxInputBytes = 64 << 20
	MaxFiles      = 1024
	MaxResources  = 10000
	MaxImages     = 128
)

type containerDeclaration struct {
	identity model.KubernetesIdentity
	image    string
	evidence model.Evidence
}

type workload struct {
	identity   model.KubernetesIdentity
	evidence   model.Evidence
	containers []containerDeclaration
}

// Plan is a validated snapshot of the supplied resource definitions. Collection
// parses all files before fetching any image, so malformed input cannot produce
// a successful empty inventory or a partially generated SBOM.
type Plan struct {
	Source    string
	Sources   []string
	workloads []workload
	issues    []model.Issue
	evidence  []model.Evidence
	resources int
	seen      map[string]bool
}

// Read accepts one YAML/JSON stream or a directory of rendered YAML/JSON files.
// Explicitly excluded output files are not re-ingested on a subsequent run.
func Read(input string, recursive bool, excluded ...string) (Plan, error) {
	p := Plan{Source: input, seen: map[string]bool{}}
	var files []string
	if input == "-" {
		if recursive {
			return p, errors.New("--recursive requires a manifest directory")
		}
		data, err := io.ReadAll(io.LimitReader(os.Stdin, MaxFileBytes+1))
		if err != nil {
			return p, err
		}
		if len(data) > MaxFileBytes {
			return p, errors.New("manifest input exceeds size limit")
		}
		p.Sources = []string{"stdin"}
		if err := p.readStream("stdin", data); err != nil {
			return p, err
		}
	} else {
		info, err := os.Lstat(input)
		if err != nil {
			return p, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return p, errors.New("manifest input must not be a symbolic link")
		}
		if info.IsDir() {
			err = filepath.WalkDir(input, func(path string, entry os.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if entry.IsDir() {
					if path != input && !recursive {
						return filepath.SkipDir
					}
					return nil
				}
				if entry.Type()&os.ModeSymlink != 0 {
					return fmt.Errorf("symbolic link in manifest directory: %s", path)
				}
				if !entry.Type().IsRegular() {
					return fmt.Errorf("non-regular manifest input: %s", path)
				}
				ext := strings.ToLower(filepath.Ext(path))
				if ext != ".yaml" && ext != ".yml" && ext != ".json" {
					return nil
				}
				for _, skip := range excluded {
					if sameFile(path, skip) {
						return nil
					}
				}
				files = append(files, path)
				if len(files) > MaxFiles {
					return errors.New("too many manifest files")
				}
				return nil
			})
			if err != nil {
				return p, err
			}
		} else {
			if !info.Mode().IsRegular() {
				return p, errors.New("manifest input must be a regular file")
			}
			if recursive {
				return p, errors.New("--recursive requires a manifest directory")
			}
			files = []string{input}
		}
		sort.Strings(files)
		total := 0
		for _, path := range files {
			f, err := os.Open(path)
			if err != nil {
				return p, err
			}
			data, readErr := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
			closeErr := f.Close()
			if readErr != nil {
				return p, readErr
			}
			if closeErr != nil {
				return p, closeErr
			}
			total += len(data)
			if len(data) > MaxFileBytes || total > MaxInputBytes {
				return p, errors.New("manifest input exceeds size limit")
			}
			p.Sources = append(p.Sources, path)
			if err := p.readStream(path, data); err != nil {
				return p, fmt.Errorf("%s: %w", path, err)
			}
		}
	}
	if p.resources == 0 {
		return p, errors.New("no Kubernetes resources found; supply rendered YAML or JSON")
	}
	images := map[string]bool{}
	for _, w := range p.workloads {
		for _, c := range w.containers {
			images[c.image] = true
		}
	}
	if len(images) > MaxImages {
		return p, errors.New("too many distinct declared images")
	}
	return p, nil
}

func sameFile(a, b string) bool {
	if b == "" || b == "-" {
		return false
	}
	aa, _ := filepath.Abs(a)
	bb, _ := filepath.Abs(b)
	if aa == bb {
		return true
	}
	ai, ae := os.Stat(a)
	bi, be := os.Stat(b)
	return ae == nil && be == nil && os.SameFile(ai, bi)
}

func (p *Plan) readStream(path string, data []byte) error {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	snapshot := common.NewEvidenceSource(path, "kubernetes-manifest", data)
	inputEvidence := snapshot.At("")
	inputEvidence.Method = "deployment-declaration"
	p.evidence = append(p.evidence, inputEvidence)
	for index := 0; ; index++ {
		var node yaml.Node
		if err := decoder.Decode(&node); err == io.EOF {
			return nil
		} else if err != nil {
			return fmt.Errorf("invalid rendered manifest: %w", err)
		}
		if len(node.Content) == 0 || node.Content[0].Tag == "!!null" {
			continue
		}
		count := 0
		if err := checkNode(&node, 0, &count); err != nil {
			return err
		}
		e := snapshot.At("/documents/" + strconv.Itoa(index))
		e.Method = "deployment-declaration"
		if err := p.resource(node.Content[0], e, "", "", 0); err != nil {
			return err
		}
	}
}

func checkNode(n *yaml.Node, depth int, count *int) error {
	*count++
	if depth > 64 || *count > 200000 {
		return errors.New("manifest structure exceeds limit")
	}
	if n.Kind == yaml.AliasNode {
		return errors.New("YAML aliases are unsupported; supply rendered objects without aliases")
	}
	if n.Kind == yaml.MappingNode {
		seen := map[string]bool{}
		for i := 0; i < len(n.Content); i += 2 {
			key := n.Content[i]
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" || key.Value == "<<" || seen[key.Value] {
				return fmt.Errorf("invalid or duplicate manifest key at line %d", key.Line)
			}
			seen[key.Value] = true
		}
	}
	for _, child := range n.Content {
		if err := checkNode(child, depth+1, count); err != nil {
			return err
		}
	}
	return nil
}

func field(n *yaml.Node, keys ...string) *yaml.Node {
	for _, key := range keys {
		if n == nil || n.Kind != yaml.MappingNode {
			return nil
		}
		var next *yaml.Node
		for i := 0; i < len(n.Content); i += 2 {
			if n.Content[i].Value == key {
				next = n.Content[i+1]
				break
			}
		}
		n = next
	}
	return n
}

func text(n *yaml.Node) string {
	if n != nil && n.Kind == yaml.ScalarNode && n.Tag == "!!str" {
		return n.Value
	}
	return ""
}

var podPaths = map[string][]string{
	"v1/Pod":                   {"spec"},
	"v1/ReplicationController": {"spec", "template", "spec"},
	"apps/v1/Deployment":       {"spec", "template", "spec"},
	"apps/v1/StatefulSet":      {"spec", "template", "spec"},
	"apps/v1/DaemonSet":        {"spec", "template", "spec"},
	"apps/v1/ReplicaSet":       {"spec", "template", "spec"},
	"batch/v1/Job":             {"spec", "template", "spec"},
	"batch/v1/CronJob":         {"spec", "jobTemplate", "spec", "template", "spec"},
}

var resourceName = regexp.MustCompile(`^[a-z0-9](?:[-a-z0-9.]*[a-z0-9])?$`)
var labelName = regexp.MustCompile(`^[a-z0-9](?:[-a-z0-9]*[a-z0-9])?$`)

var nonWorkloads = map[string]bool{
	"v1/ConfigMap": true, "v1/Secret": true, "v1/Service": true, "v1/Namespace": true,
	"v1/ServiceAccount": true, "v1/PersistentVolume": true, "v1/PersistentVolumeClaim": true,
	"rbac.authorization.k8s.io/v1/Role": true, "rbac.authorization.k8s.io/v1/RoleBinding": true,
	"rbac.authorization.k8s.io/v1/ClusterRole": true, "rbac.authorization.k8s.io/v1/ClusterRoleBinding": true,
	"networking.k8s.io/v1/Ingress": true, "networking.k8s.io/v1/NetworkPolicy": true,
	"autoscaling/v2/HorizontalPodAutoscaler": true, "policy/v1/PodDisruptionBudget": true,
	"apiextensions.k8s.io/v1/CustomResourceDefinition": true,
}

func (p *Plan) resource(n *yaml.Node, e model.Evidence, defaultAPI, defaultKind string, depth int) error {
	p.resources++
	if p.resources > MaxResources || depth > 16 {
		return errors.New("too many or deeply nested Kubernetes resources")
	}
	if n.Kind != yaml.MappingNode {
		return errors.New("Kubernetes resource must be an object")
	}
	api, kind := text(field(n, "apiVersion")), text(field(n, "kind"))
	if api == "" {
		api = defaultAPI
	}
	if kind == "" {
		kind = defaultKind
	}
	if api == "" || kind == "" {
		return errors.New("resource lacks apiVersion or kind; supply rendered Kubernetes objects")
	}
	if len(api) > 512 || len(kind) > 128 {
		return errors.New("invalid resource API version or kind")
	}
	if api == "v1" && kind == "List" || strings.HasSuffix(kind, "List") && podPaths[api+"/"+strings.TrimSuffix(kind, "List")] != nil {
		items := field(n, "items")
		if items == nil || items.Kind != yaml.SequenceNode {
			return errors.New("Kubernetes List lacks an items array")
		}
		for i, item := range items.Content {
			child := e
			child.Pointer += "/items/" + strconv.Itoa(i)
			baseAPI, baseKind := "", ""
			if kind != "List" {
				baseAPI, baseKind = api, strings.TrimSuffix(kind, "List")
			}
			if err := p.resource(item, child, baseAPI, baseKind, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	identity := model.KubernetesIdentity{APIVersion: api, Kind: kind, Namespace: text(field(n, "metadata", "namespace")), Name: text(field(n, "metadata", "name"))}
	path := podPaths[api+"/"+kind]
	if path == nil {
		if !nonWorkloads[api+"/"+kind] {
			p.issues = append(p.issues, model.Issue{Code: "kubernetes_resource_unhandled", Name: api + "/" + kind, Scope: e.InputPath, Line: n.Line})
		}
		return nil
	}
	if len(identity.Name) > 253 || !resourceName.MatchString(identity.Name) {
		return fmt.Errorf("%s requires a literal metadata.name", kind)
	}
	if node := field(n, "metadata", "namespace"); node != nil && (node.Kind != yaml.ScalarNode || node.Tag != "!!str") {
		return errors.New("metadata.namespace must be a string")
	}
	if identity.Namespace != "" && (len(identity.Namespace) > 63 || !labelName.MatchString(identity.Namespace)) {
		return errors.New("invalid declared namespace")
	}
	key := api + "\x00" + kind + "\x00" + identity.Namespace + "\x00" + identity.Name
	if p.seen[key] {
		return fmt.Errorf("duplicate Kubernetes resource: %s/%s/%s", kind, identity.Namespace, identity.Name)
	}
	p.seen[key] = true
	pod := field(n, path...)
	if pod == nil || pod.Kind != yaml.MappingNode {
		return fmt.Errorf("%s lacks a Pod specification", kind)
	}
	w := workload{identity: identity, evidence: e}
	w.evidence.Line = n.Line
	containerNames := map[string]bool{}
	for _, group := range []string{"containers", "initContainers", "ephemeralContainers"} {
		list := field(pod, group)
		if list == nil {
			if group == "containers" {
				return fmt.Errorf("%s lacks containers", kind)
			}
			continue
		}
		if list.Kind != yaml.SequenceNode || group == "containers" && len(list.Content) == 0 {
			return fmt.Errorf("invalid %s array", group)
		}
		for i, entry := range list.Content {
			containerName, image := text(field(entry, "name")), text(field(entry, "image"))
			if len(containerName) > 63 || !labelName.MatchString(containerName) || containerNames[containerName] {
				return errors.New("missing or duplicate container name")
			}
			containerNames[containerName] = true
			if image == "" || len(image) > 2048 || strings.ContainsAny(image, " \t\r\n{}$") {
				return fmt.Errorf("container %s requires a rendered image reference", containerName)
			}
			ref, err := name.ParseReference(image)
			if err != nil {
				return fmt.Errorf("invalid image reference for container %s: %w", containerName, err)
			}
			c := containerDeclaration{identity: identity, image: ref.Name(), evidence: e}
			c.identity.Container, c.identity.ContainerType, c.identity.DeclaredImage = containerName, group, image
			c.evidence.Pointer += "/" + strings.Join(path, "/") + "/" + group + "/" + strconv.Itoa(i) + "/image"
			c.evidence.Line = field(entry, "image").Line
			w.containers = append(w.containers, c)
		}
	}
	p.workloads = append(p.workloads, w)
	return nil
}
