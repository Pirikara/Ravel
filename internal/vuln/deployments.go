package vuln

import (
	"slices"
	"strings"

	"github.com/Pirikara/Ravel/internal/model"
)

type Deployment struct {
	Component string `json:"componentId"`
	Resource  string `json:"resource"`
}

// Follow observed containment and deployment references. An ordinary library
// dependency alone is insufficient evidence of a package's physical presence.
func attachDeployments(doc model.Document, findings []Finding) {
	nodes := map[string]model.Component{}
	for _, c := range doc.Components {
		nodes[c.ID] = c
	}
	parents := map[string][]string{}
	for _, e := range doc.Edges {
		if e.Condition != "" {
			continue
		}
		if e.Kind == "contains" || e.Kind == "embedded" || e.Kind == "installed" || e.Kind == "depends_on" && (e.Evidence.Collector == "aws-inventory" || nodes[e.From].Kubernetes != nil) {
			parents[e.To] = append(parents[e.To], e.From)
		}
	}
	cache := map[string][]Deployment{}
	for i := range findings {
		id := findings[i].Component
		if previous, ok := cache[id]; ok {
			findings[i].Deployments = previous
			continue
		}
		seen := map[string]bool{id: true}
		queue := []string{id}
		var found []Deployment
		for len(queue) > 0 {
			current := queue[0]
			queue = queue[1:]
			for _, parent := range parents[current] {
				if seen[parent] {
					continue
				}
				seen[parent] = true
				queue = append(queue, parent)
				c := nodes[parent]
				resource := ""
				switch {
				case c.Image != nil:
					resource = c.Image.Reference
				case c.Kubernetes != nil && c.Kubernetes.Container == "":
					resource = c.Kubernetes.Kind + "/" + c.Kubernetes.Name
					if c.Kubernetes.Namespace != "" {
						resource = c.Kubernetes.Namespace + "/" + resource
					}
				case len(c.Evidence) > 0 && c.Evidence[0].Collector == "aws-inventory":
					kind, value, _ := strings.Cut(c.Context, " ")
					switch kind {
					case "ecs-service", "ecs-task", "lambda-version", "ec2-instance", "Pod", "Deployment", "DaemonSet", "StatefulSet", "Job", "CronJob", "pod":
						resource = value
					}
				}
				if resource != "" {
					found = append(found, Deployment{c.ID, resource})
				}
			}
		}
		slices.SortFunc(found, func(a, b Deployment) int { return strings.Compare(a.Component, b.Component) })
		cache[id] = found
		findings[i].Deployments = found
	}
}
