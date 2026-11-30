// Package sbomschema provides one embedded copy of the SBOM schemas used by
// both the CLI's quality validator and integration tests.
package sbomschema

import (
	"embed"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

//go:embed *.json
var files embed.FS

var compiled = sync.OnceValues(func() (map[string]*jsonschema.Schema, error) {
	c := jsonschema.NewCompiler()
	for _, name := range []string{"bom-1.7.schema.json", "cryptography-defs.schema.json", "jsf-0.82.schema.json", "spdx.schema.json", "spdx-2.3.schema.json", "ravel-0.1.schema.json"} {
		data, err := files.ReadFile(name)
		if err != nil {
			return nil, err
		}
		var doc any
		if err := json.Unmarshal(data, &doc); err != nil {
			return nil, err
		}
		id := "http://cyclonedx.org/schema/" + name
		if name == "spdx-2.3.schema.json" {
			id = "http://spdx.org/rdf/terms/2.3"
		}
		if name == "ravel-0.1.schema.json" {
			id = "https://github.com/Pirikara/Ravel/schema/0.1"
		}
		if err := c.AddResource(id, doc); err != nil {
			return nil, err
		}
	}
	result := map[string]*jsonschema.Schema{}
	for format, id := range map[string]string{"cyclonedx-json": "http://cyclonedx.org/schema/bom-1.7.schema.json", "spdx-json": "http://spdx.org/rdf/terms/2.3", "ravel-json": "https://github.com/Pirikara/Ravel/schema/0.1"} {
		s, err := c.Compile(id)
		if err != nil {
			return nil, err
		}
		result[format] = s
	}
	return result, nil
})

func Validate(format string, doc any) error {
	schemas, err := compiled()
	if err != nil {
		return err
	}
	s, ok := schemas[format]
	if !ok {
		return fmt.Errorf("unsupported SBOM format %q", format)
	}
	return s.Validate(doc)
}
