package export

import (
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestContainmentIsSeparateFromDependencies(t *testing.T) {
	root := component{BomRef: "root", Name: "deployment", Type: "application"}
	components := []component{{BomRef: "workload", Name: "web", Type: "application"}, {BomRef: "image", Name: "image", Type: "container"}, {BomRef: "package", Name: "shared", Type: "library"}}
	edges := []model.Edge{{From: "root", To: "workload", Kind: "contains"}, {From: "workload", To: "image", Kind: "depends_on"}, {From: "image", To: "package", Kind: "contains"}}
	nested, top, err := nestContainedComponents(root, components, edges)
	if err != nil || len(nested.Components) != 1 || len(top) != 1 || top[0].BomRef != "image" || len(top[0].Components) != 1 {
		t.Fatalf("incorrect containment: %#v %#v %v", nested, top, err)
	}
	for _, bad := range [][]model.Edge{
		{{From: "image", To: "package", Kind: "contains"}, {From: "workload", To: "package", Kind: "contains"}},
		{{From: "image", To: "package", Kind: "contains"}, {From: "package", To: "image", Kind: "contains"}},
		{{From: "image", To: "absent", Kind: "contains"}},
		{{From: "image", To: "root", Kind: "contains"}},
	} {
		if _, _, err := nestContainedComponents(root, components, bad); err == nil {
			t.Fatalf("invalid containment accepted: %#v", bad)
		}
	}
}
