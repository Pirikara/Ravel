package model

// Metadata describes this SBOM document's generation. Collection may set only
// Lifecycles; timestamps and producer identity are attached after cached analysis.
type Metadata struct {
	Timestamp    string           `json:"timestamp,omitempty"`
	Tool         ToolIdentity     `json:"tool"`
	Operation    string           `json:"operation,omitempty"`
	Lifecycles   []string         `json:"lifecycles,omitempty"`
	Authors      []Contact        `json:"authors,omitempty"`
	Organization string           `json:"organization,omitempty"`
	Evidence     []Evidence       `json:"evidence,omitempty"`
	Previous     []CreationRecord `json:"previous,omitempty"`
}

type CreationRecord struct {
	Source       string       `json:"source"`
	Timestamp    string       `json:"timestamp"`
	Tool         ToolIdentity `json:"tool"`
	Operation    string       `json:"operation,omitempty"`
	Authors      []Contact    `json:"authors,omitempty"`
	Organization string       `json:"organization,omitempty"`
	Evidence     []Evidence   `json:"evidence,omitempty"`
}

func CreationHistory(doc Document) []CreationRecord {
	if doc.Metadata == nil {
		return nil
	}
	m := doc.Metadata
	records := append([]CreationRecord(nil), m.Previous...)
	if m.Timestamp != "" {
		records = append(records, CreationRecord{doc.Source, m.Timestamp, m.Tool, m.Operation, m.Authors, m.Organization, m.Evidence})
	}
	return records
}

type ToolIdentity struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Contact struct {
	Name  string `json:"name"`
	Email string `json:"email,omitempty"`
}

// EntityAssertion is a declared organization and role, not an authenticated
// identity. Distribution URLs and repository ownership do not create one.
type EntityAssertion struct {
	Name     string     `json:"name"`
	URL      string     `json:"url,omitempty"`
	Basis    string     `json:"basis"`
	Evidence []Evidence `json:"evidence"`
}

func AnalysisMetadata(manager string) *Metadata {
	phase := ""
	switch manager {
	case "oci", "dpkg", "apk", "rpm", "conda", "go-binary", "rust-auditable", "java-archive", "python-wheel", "python-egg", "python-sdist", "npm-archive", "nuget-archive", "deb-archive", "rpm-archive", "ruby-gem", "bun-runtime", "deno-runtime", "composer-installed", "haproxy-server", "httpd-server", "java-runtime", "memcached-server", "micromamba-runtime", "node-runtime", "npm-installed", "nuget-deps", "pip-vendor", "python-installed", "python-runtime", "postgres-runtime", "redis-runtime", "ruby-installed", "ruby-runtime", "setuptools-vendor", "php-cli", "php-fpm":
		phase = "post-build"
	case "wordpress", "bundler", "gemspec", "github-actions", "helm", "npm", "bun", "deno", "swiftpm", "nuget", "uv", "pylock", "requirements", "pyproject", "pnpm", "poetry", "yarn", "cargo", "composer", "conan", "cocoapods", "pipenv", "pdm", "go", "gomod", "pub", "gradle", "maven", "sbt", "mix", "rebar", "shards", "cabal", "stack", "julia", "renv", "conda-lock", "pixi", "runtime":
		phase = "pre-build"
	}
	if phase == "" {
		return nil
	}
	return &Metadata{Lifecycles: []string{phase}}
}
