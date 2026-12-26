package model

// Evidence methods for Java archive identities.
const (
	JavaManifestMatch = "java-manifest-filename"
	JavaPOMMatch      = "java-pom-filename"
)

type Evidence struct {
	Collector   string `json:"collector"`
	InputPath   string `json:"inputPath"`
	InputDigest string `json:"inputDigest"`
	Line        int    `json:"line"`
	Pointer     string `json:"pointer,omitempty"`
	Method      string `json:"method"`
	ObservedAt  string `json:"observedAt,omitempty"`
}

type Hash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

// SourcePackage is the distribution build input recorded for an installed OS package.
type SourcePackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// ArchiveReference describes a record inside a distribution. It never
// establishes that the referenced package was shipped or installed.
type ArchiveReference struct {
	Path        string `json:"path"`
	Ecosystem   string `json:"ecosystem"`
	Kind        string `json:"kind"`
	Name        string `json:"name"`
	Version     string `json:"version,omitempty"`
	Requirement string `json:"requirement,omitempty"`
	Scope       string `json:"scope,omitempty"`
}

type Component struct {
	ArchiveReferences []ArchiveReference `json:"archiveReferences,omitempty"`
	ID                string             `json:"id"`
	Kind              string             `json:"kind"`
	Name              string             `json:"name"`
	Version           string             `json:"version"`
	Platform          string             `json:"platform,omitempty"`
	Context           string             `json:"context,omitempty"`
	PURL              string             `json:"purl,omitempty"`
	// PURLBasis records an inferred coordinate or one qualified by source
	// metadata. It does not assert independently verified artifact provenance.
	PURLBasis string `json:"purlBasis,omitempty"`
	// RegistryAmbiguous records a non-default feed configuration without
	// assigning a feed to this occurrence or persisting configuration secrets.
	RegistryAmbiguous bool                 `json:"registryAmbiguous,omitempty"`
	Hashes            []Hash               `json:"hashes,omitempty"`
	Patches           []Patch              `json:"patches,omitempty"`
	Evidence          []Evidence           `json:"evidence"`
	SourcePackage     *SourcePackage       `json:"sourcePackage,omitempty"`
	Licenses          []LicenseDeclaration `json:"licenses,omitempty"`
	Supplier          *EntityAssertion     `json:"supplier,omitempty"`
	Manufacturer      *EntityAssertion     `json:"manufacturer,omitempty"`
	Kubernetes        *KubernetesIdentity  `json:"kubernetes,omitempty"`
	Image             *ImageIdentity       `json:"image,omitempty"`
}

// KubernetesIdentity describes a declaration, not an observed running Pod.
// An empty namespace remains unspecified instead of borrowing kubeconfig state.
type KubernetesIdentity struct {
	APIVersion    string `json:"apiVersion"`
	Kind          string `json:"kind"`
	Namespace     string `json:"namespace,omitempty"`
	Name          string `json:"name"`
	Container     string `json:"container,omitempty"`
	ContainerType string `json:"containerType,omitempty"`
	DeclaredImage string `json:"declaredImage,omitempty"`
}

// ImageIdentity records the selected immutable manifest, not a mutable tag or
// an assertion that this image has been deployed.
type ImageIdentity struct {
	Reference string `json:"reference"`
	Platform  string `json:"platform"`
}

// LicenseDeclaration records package metadata, not a license conclusion or a
// classification of the package's files. Expression is populated only for a
// recognized SPDX expression; Value retains the declaration (URLs are cleaned).
type LicenseDeclaration struct {
	Value      string     `json:"value"`
	Kind       string     `json:"kind"`
	Expression string     `json:"expression,omitempty"`
	Evidence   []Evidence `json:"evidence"`
}

// Patch describes a project-local modification declared for a package. Hashes
// on the component continue to describe the unmodified distribution artifact.
type Patch struct {
	Path     string     `json:"path,omitempty"`
	Hash     *Hash      `json:"hash,omitempty"`
	Status   string     `json:"status"`
	Evidence []Evidence `json:"evidence"`
}

type Edge struct {
	From      string   `json:"from"`
	To        string   `json:"to"`
	Kind      string   `json:"kind"`
	Condition string   `json:"condition,omitempty"`
	Evidence  Evidence `json:"evidence"`
}

type Origin struct {
	Occurrence string   `json:"occurrence"`
	Kind       string   `json:"kind"`
	SafeURL    string   `json:"safeUrl"`
	LocalPath  string   `json:"localPath,omitempty"`
	Target     string   `json:"target,omitempty"`
	Revision   string   `json:"revision,omitempty"`
	VCSType    string   `json:"vcsType,omitempty"`
	Status     string   `json:"status"`
	Evidence   Evidence `json:"evidence"`
}

type Development struct {
	Occurrence string   `json:"occurrence"`
	SafeURL    string   `json:"safeUrl"`
	Status     string   `json:"status"`
	Directory  string   `json:"directory,omitempty"`
	Evidence   Evidence `json:"evidence"`
}

// ToolSource belongs to one version declaration. A local pointer is relative
// to its input file. A registry lookup supplies separate response evidence.
type ToolSource struct {
	Redacted bool      `json:"redacted,omitempty"`
	Kind     string    `json:"kind"`
	SafeURL  string    `json:"safeUrl"`
	Status   string    `json:"status"`
	Platform string    `json:"platform,omitempty"`
	Pointer  string    `json:"pointer,omitempty"`
	Evidence *Evidence `json:"evidence,omitempty"`
}

// VersionRequirement describes a repository declaration without claiming installation.
type VersionRequirement struct {
	Integrity   string       `json:"integrity,omitempty"`
	PURL        string       `json:"purl,omitempty"`
	PURLBasis   string       `json:"purlBasis,omitempty"`
	Sources     []ToolSource `json:"sources,omitempty"`
	Name        string       `json:"name"`
	Requirement string       `json:"requirement"`
	Relation    string       `json:"relation"`
	Scope       string       `json:"scope"`
	Policy      string       `json:"policy,omitempty"`
	Evidence    Evidence     `json:"evidence"`
}

// ProjectIdentity is the root application identity and its evidence. A
// scope-label method identifies a scan label rather than a manifest claim.
// It is separate from Project, which names the scan scope or output document.
type ProjectIdentity struct {
	Name         string               `json:"name"`
	Version      string               `json:"version,omitempty"`
	Evidence     Evidence             `json:"evidence"`
	Licenses     []LicenseDeclaration `json:"licenses,omitempty"`
	Supplier     *EntityAssertion     `json:"supplier,omitempty"`
	Manufacturer *EntityAssertion     `json:"manufacturer,omitempty"`
}

// GitProvenance describes the checked-out revision around a repository scan.
// RequestedURL is the input location for a remote scan, not a package origin.
type GitProvenance struct {
	Commit       string `json:"commit"`
	Dirty        bool   `json:"dirty"`
	Scope        string `json:"scope,omitempty"`
	RequestedURL string `json:"requestedUrl,omitempty"`
	RequestedRef string `json:"requestedRef,omitempty"`
}

type Issue struct {
	ToolLookup string `json:"toolLookup,omitempty"`
	Code       string `json:"code"`
	Name       string `json:"name,omitempty"`
	Line       int    `json:"line,omitempty"`
	Scope      string `json:"scope,omitempty"`
}

type InputCoverage struct {
	Project     string  `json:"project"`
	Source      string  `json:"source"`
	Manager     string  `json:"manager"`
	GraphState  string  `json:"graphState"`
	OriginState string  `json:"originState"`
	Packages    int     `json:"packages"`
	Edges       int     `json:"edges"`
	Issues      []Issue `json:"issues"`
}

type Coverage struct {
	Manager     string          `json:"manager"`
	GraphState  string          `json:"graphState"`
	OriginState string          `json:"originState"`
	Platforms   []string        `json:"platforms,omitempty"`
	Regions     []string        `json:"regions,omitempty"`
	Packages    int             `json:"packages"`
	Edges       int             `json:"edges"`
	Issues      []Issue         `json:"issues"`
	Inputs      []InputCoverage `json:"inputs,omitempty"`
}

// InputSnapshot identifies one recorded input. A document may have other inputs.
type InputSnapshot struct {
	Kind   string `json:"kind"`
	Path   string `json:"path"`
	Digest string `json:"digest"`
}

type Document struct {
	Metadata       *Metadata            `json:"metadata,omitempty"`
	SchemaVersion  string               `json:"schemaVersion"`
	Project        string               `json:"project"`
	Root           *ProjectIdentity     `json:"root,omitempty"`
	Source         string               `json:"source"`
	InputSnapshots []InputSnapshot      `json:"inputSnapshots,omitempty"`
	Sources        []string             `json:"sources,omitempty"`
	Components     []Component          `json:"components"`
	Edges          []Edge               `json:"edges"`
	Origins        []Origin             `json:"origins"`
	Development    []Development        `json:"development"`
	Runtimes       []VersionRequirement `json:"runtimes,omitempty"`
	Tools          []VersionRequirement `json:"tools,omitempty"`
	Git            []GitProvenance      `json:"git,omitempty"`
	Coverage       Coverage             `json:"coverage"`
}
