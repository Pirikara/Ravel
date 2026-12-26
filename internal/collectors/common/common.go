package common

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"sort"
	"strings"

	packageurl "github.com/package-url/packageurl-go"
	"golang.org/x/mod/module"

	"github.com/Pirikara/Ravel/internal/licensing"
	"github.com/Pirikara/Ravel/internal/model"
)

func NewDocument(path, project, manager string, data []byte) model.Document {
	return model.Document{
		Metadata:      model.AnalysisMetadata(manager),
		SchemaVersion: "0.1", Project: project, Source: path,
		Components: []model.Component{}, Edges: []model.Edge{}, Origins: []model.Origin{}, Development: []model.Development{}, Runtimes: []model.VersionRequirement{},
		Coverage: model.Coverage{Manager: manager, GraphState: "complete_for_scope", OriginState: "complete_for_scope", Issues: []model.Issue{}},
	}
}

// EvidenceSource binds evidence to one input snapshot. Its digest is computed
// once; At returns independent evidence values for locations within that input.
// Construct a separate source for each input, even when paths are the same.
type EvidenceSource struct {
	base model.Evidence
}

func NewEvidenceSource(path, collector string, data []byte) EvidenceSource {
	h := sha256.Sum256(data)
	return EvidenceSource{base: model.Evidence{Collector: collector, InputPath: path, InputDigest: "sha256:" + hex.EncodeToString(h[:]), Method: "lockfile-analysis"}}
}

// Snapshot keeps the input binding even when there are no package occurrences.
func (source EvidenceSource) Snapshot(kind string) model.InputSnapshot {
	return model.InputSnapshot{Kind: kind, Path: source.base.InputPath, Digest: source.base.InputDigest}
}

func (source EvidenceSource) At(pointer string) model.Evidence {
	evidence := source.base
	evidence.Pointer = pointer
	return evidence
}

func Evidence(path, collector, pointer string, data []byte) model.Evidence {
	return NewEvidenceSource(path, collector, data).At(pointer)
}

func ID(seed string) string {
	h := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(h[:12])
}

func NpmPURL(name, version string) string {
	if name == "" || version == "" {
		return ""
	}
	if strings.HasPrefix(name, "@") {
		parts := strings.SplitN(name, "/", 2)
		if len(parts) != 2 {
			return ""
		}
		return packageurl.NewPackageURL("npm", parts[0], parts[1], version, nil, "").ToString()
	}
	return packageurl.NewPackageURL("npm", "", name, version, nil, "").ToString()
}

func GoModulePURL(path, version string) string {
	if version == "" {
		return ""
	}
	base := GoMainModulePURL(path)
	if base == "" {
		return ""
	}
	return base + "@" + PURLVersion(version)
}

// PURLVersion escapes version separators that net/url.PathEscape leaves intact.
func PURLVersion(version string) string {
	return strings.ReplaceAll(url.PathEscape(version), "+", "%2B")
}

func GoMainModulePURL(path string) string {
	if path == "" {
		return ""
	}
	parts := strings.Split(path, "/")
	if parts[0] != strings.ToLower(parts[0]) || len(parts) == 1 && module.CheckPath(path) != nil {
		return ""
	}
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	return "pkg:golang/" + strings.Join(parts, "/")
}

// RecordGoPURLCompatibility exposes the historical golang PURL lowercase
// rule's conflict with case-sensitive Go module identities. Go paths retain
// their spelling; consumers that lowercase PURLs can change their meaning.
// Call only for modules eligible for a Go PURL, never for replacements whose
// original module coordinate deliberately has no PURL.
func RecordGoPURLCompatibility(doc *model.Document, modulePath, purl string, evidence model.Evidence) {
	if modulePath == strings.ToLower(modulePath) {
		return
	}
	code := "go_module_purl_case_preserved"
	if purl == "" {
		code = "go_module_purl_unavailable"
	}
	doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{
		Code: code, Name: modulePath,
		Scope: evidence.InputPath, Line: evidence.Line,
	})
}

func DefaultNpmRegistry(raw string) bool {
	if raw == "registry.npmjs.org" || raw == "registry.yarnpkg.com" {
		return true
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") ||
		(!strings.EqualFold(u.Hostname(), "registry.npmjs.org") && !strings.EqualFold(u.Hostname(), "registry.yarnpkg.com")) ||
		u.Port() != "" && u.Port() != "443" {
		return false
	}
	return strings.Contains(u.EscapedPath(), "/-/")
}

func Integrity(raw string) []model.Hash {
	var hashes []model.Hash
	for _, token := range strings.Fields(raw) {
		parts := strings.SplitN(token, "-", 2)
		if len(parts) != 2 {
			continue
		}
		alg := strings.ToUpper(parts[0])
		switch alg {
		case "SHA-1", "SHA-256", "SHA-384", "SHA-512":
		default:
			// SRI uses sha512, sha384, etc. without the hyphen.
			switch alg {
			case "SHA1":
				alg = "SHA-1"
			case "SHA256":
				alg = "SHA-256"
			case "SHA384":
				alg = "SHA-384"
			case "SHA512":
				alg = "SHA-512"
			default:
				continue
			}
		}
		payload := strings.SplitN(parts[1], "?", 2)[0]
		decoded, err := base64.StdEncoding.DecodeString(payload)
		if err != nil {
			continue
		}
		wantLength := map[string]int{"SHA-1": 20, "SHA-256": 32, "SHA-384": 48, "SHA-512": 64}[alg]
		if len(decoded) != wantLength {
			continue
		}
		hashes = append(hashes, model.Hash{Alg: alg, Content: hex.EncodeToString(decoded)})
	}
	return hashes
}

func HexSHA256(raw string) []model.Hash {
	if len(raw) != 64 {
		return nil
	}
	if _, err := hex.DecodeString(raw); err != nil {
		return nil
	}
	return []model.Hash{{Alg: "SHA-256", Content: strings.ToLower(raw)}}
}

func Finalize(doc *model.Document) {
	for i := range doc.Components {
		sortArchiveRefs(doc.Components[i].ArchiveReferences)
		doc.Components[i].Licenses = licensing.Normalize(doc.Components[i].Licenses)
	}
	if doc.Root != nil {
		doc.Root.Licenses = licensing.Normalize(doc.Root.Licenses)
	}
	qualifyOriginPURLs(doc)
	for _, origin := range doc.Origins {
		if origin.Kind != "vcs" || origin.SafeURL == "" {
			continue
		}
		found := false
		for _, source := range doc.Development {
			if source.Occurrence == origin.Occurrence && source.SafeURL == origin.SafeURL {
				found = true
				break
			}
		}
		if !found {
			doc.Development = append(doc.Development, model.Development{Occurrence: origin.Occurrence, SafeURL: origin.SafeURL, Status: "inferred_from_vcs_source", Evidence: origin.Evidence})
		}
	}
	for _, issue := range doc.Coverage.Issues {
		switch issue.Code {
		case "pear_registry_invalid", "pear_registry_limited", "pear_registry_unsupported":
			doc.Coverage.GraphState = "partial"
			doc.Coverage.OriginState = "partial"
		case "pear_registry_graph_unavailable":
			doc.Coverage.GraphState = "partial"
		case "python_installed_metadata_unscanned":
			doc.Coverage.GraphState = "partial"
			doc.Coverage.OriginState = "partial"
		case "python_dependency_graph_limited":
			doc.Coverage.GraphState = "partial"
		case "purl_source_ambiguous":
			doc.Coverage.OriginState = "partial"
		case "installed_distribution_origin_unverified", "python_direct_url_invalid", "python_direct_url_unsupported":
			doc.Coverage.OriginState = "partial"
		case "image_system_metadata_scan_limited", "image_lockfile_scan_limited", "image_project_file_limited", "image_project_file_unsupported", "image_lockfile_invalid", "image_lockfile_match_ambiguous", "image_lockfile_source_conflict", "image_lockfile_no_installed_match", "image_lockfile_installation_unverified":
			doc.Coverage.GraphState = "partial"
			doc.Coverage.OriginState = "partial"
		case "shards_package_invalid", "shards_manifest_dependency_invalid", "shards_transitive_graph_unavailable":
			doc.Coverage.GraphState = "partial"
		case "shards_source_unresolved", "shards_distribution_bytes_unverified":
			doc.Coverage.OriginState = "partial"
		case "pixi_package_unhandled", "pixi_package_identity_unresolved", "pixi_duplicate_package_record", "pixi_environment_invalid", "pixi_platform_invalid", "pixi_selected_package_unresolved", "pixi_duplicate_selection", "pixi_requirement_invalid", "pixi_virtual_requirement_unresolved", "pixi_requirement_constraints_unverified", "pixi_manifest_environment_unresolved", "pixi_manifest_feature_unresolved", "pixi_manifest_target_unresolved", "pixi_manifest_dependency_category_unhandled", "pixi_manifest_dependency_table_unresolved", "pixi_manifest_dependency_invalid", "pixi_manifest_feature_platform_unresolved", "pixi_manifest_requirement_invalid", "pixi_manifest_group_unresolved", "pixi_manifest_self_reference_unresolved", "pixi_manifest_marker_unverified":
			doc.Coverage.GraphState = "partial"
		case "pixi_hash_invalid", "pixi_source_unresolved", "pixi_distribution_bytes_unverified", "pixi_metadata_invalid":
			doc.Coverage.OriginState = "partial"
		case "pixi_source_build_graph_unavailable":
			doc.Coverage.GraphState = "partial"
		case "conda_lock_package_invalid", "conda_lock_dependency_invalid", "conda_lock_platform_unlisted", "conda_virtual_requirement_unresolved", "conda_lock_constraints_unverified", "conda_lock_category_invalid":
			doc.Coverage.GraphState = "partial"
		case "conda_lock_hash_invalid", "conda_lock_source_unresolved", "conda_lock_distribution_bytes_unverified":
			doc.Coverage.OriginState = "partial"
		case "rebar_lock_entry_invalid", "rebar_lock_source_unhandled", "rebar_dependency_graph_unavailable":
			doc.Coverage.GraphState = "partial"
		case "rebar_package_hash_unrepresented", "rebar_distribution_origin_unverified":
			doc.Coverage.OriginState = "partial"
		case "sbt_dependency_graph_unavailable", "sbt_dependency_invalid", "sbt_configuration_invalid", "sbt_configuration_unavailable":
			doc.Coverage.GraphState = "partial"
		case "sbt_distribution_origin_unverified", "sbt_artifact_hash_unverified":
			doc.Coverage.OriginState = "partial"
		case "renv_package_invalid", "renv_requirements_invalid", "renv_requirements_unavailable":
			doc.Coverage.GraphState = "partial"
		case "renv_distribution_origin_unverified", "renv_repository_unresolved", "renv_source_unverified", "renv_metadata_invalid":
			doc.Coverage.OriginState = "partial"
		case "julia_manifest_entry_invalid", "julia_dependency_invalid":
			doc.Coverage.GraphState = "partial"
			doc.Coverage.OriginState = "partial"
		case "julia_distribution_origin_unverified":
			doc.Coverage.OriginState = "partial"
		case "stack_lock_selection_unverified", "stack_snapshot_contents_unavailable", "stack_lock_package_invalid", "stack_lock_package_unhandled":
			doc.Coverage.GraphState = "partial"
		case "stack_distribution_bytes_unverified":
			doc.Coverage.OriginState = "partial"
		case "cabal_freeze_graph_unavailable", "cabal_freeze_unversioned_constraint", "cabal_freeze_version_pins_unavailable":
			doc.Coverage.GraphState = "partial"
		case "cabal_freeze_origin_unverified":
			doc.Coverage.OriginState = "partial"
		case "nuget_packages_config_graph_unavailable", "nuget_packages_config_installation_unverified":
			doc.Coverage.GraphState = "partial"
		case "nuget_packages_config_origin_unverified":
			doc.Coverage.OriginState = "partial"
		case "mix_direct_dependencies_unavailable", "mix_dependency_constraints_unverified", "mix_dependency_unresolved", "mix_dependency_invalid", "mix_lock_entry_invalid", "mix_source_unhandled":
			doc.Coverage.GraphState = "partial"
		case "mix_distribution_origin_unverified", "mix_registry_unverified", "mix_archive_hash_invalid":
			doc.Coverage.OriginState = "partial"
		case "conan_lock_selection_unverified", "conan_dependency_graph_unavailable", "conan_invalid_reference", "conan_unresolved_node":
			doc.Coverage.GraphState = "partial"
		case "conan_distribution_origin_unverified":
			doc.Coverage.OriginState = "partial"
		case "conda_dependency_graph_unavailable", "conda_installed_dependency_constraints_unverified", "conda_installed_dependency_invalid", "conda_installed_dependency_limit":
			doc.Coverage.GraphState = "partial"
		case "conda_distribution_origin_unverified":
			doc.Coverage.OriginState = "partial"
		case "micromamba_runtime_graph_unavailable":
			doc.Coverage.GraphState = "partial"
		case "micromamba_runtime_origin_unavailable":
			doc.Coverage.OriginState = "partial"
		case "conda_installed_metadata_invalid", "conda_installed_metadata_oversized", "conda_installed_metadata_link_unresolved", "conda_installed_metadata_unsupported":
			doc.Coverage.GraphState = "partial"
			doc.Coverage.OriginState = "partial"
		case "dotnet_standalone_assembly_graph_unavailable":
			doc.Coverage.GraphState = "partial"
		case "dotnet_standalone_assembly_origin_unavailable":
			doc.Coverage.OriginState = "partial"
		case "lock_package_reachability_unknown":
			doc.Coverage.GraphState = "partial"
		case "dotnet_standalone_assembly_identity_unverified":
			doc.Coverage.GraphState = "partial"
			doc.Coverage.OriginState = "partial"
		case "dependency_constraint_mismatch", "unresolved_dependency", "ambiguous_dependency", "missing_direct_dependencies", "duplicate_spec", "conditional_graph", "unsupported_lock_version", "unsupported_lock_feature", "unreachable_graph", "lock_remote_reachability_unknown", "manifest_freshness_unverified", "target_conditions_unresolved", "transitive_graph_unavailable", "vendor_manifest_mismatch", "workspace_unresolved", "workspace_version_unresolved", "workspace_manifest_mismatch", "artifact_graph_partial", "multi_module_scope_root", "maven_module_unresolved", "maven_inherited_dependencies_unavailable", "maven_profiles_unresolved", "gradle_variant_union", "gradle_unidentified_component", "cargo_dep_kinds_unavailable", "duplicate_archive_entry", "source_scan_limited", "source_parse_error", "source_import_map_unavailable", "version_unresolved", "lock_tree_limited", "dependency_constraint_unverified", "dpkg_package_unhealthy", "dpkg_installation_status_unverified", "node_runtime_not_executable", "apk_package_unhealthy", "apk_dependency_unparsed", "image_language_packages_unscanned", "declared_dependencies_unresolved", "python_requirement_unparsed", "requested_extra_graph_unavailable", "conditional_dependency_unresolved", "node_dependency_manifest_invalid", "node_resolution_unverified", "node_package_alias_unverified", "node_dependency_specifier_unverified", "rpm_requirement_unparsed", "rpm_file_requirement_unresolved", "rpm_dependency_flags_unavailable", "go_binary_graph_unavailable", "go_binary_toolchain_unparsed", "go_binary_module_unparsed", "go_binary_local_replacement_unresolved", "pip_vendor_graph_unavailable", "pip_vendor_parent_unresolved", "python_runtime_graph_unavailable", "node_runtime_graph_unavailable", "postgres_runtime_graph_unavailable", "redis_runtime_graph_unavailable", "ruby_installed_activation_unresolved", "ruby_installed_dependency_unparsed", "ruby_installed_dependency_scan_limited", "ruby_installed_dependency_constraint_unverified", "ruby_installed_dependency_unresolved", "ruby_installed_dependency_ambiguous", "ruby_runtime_graph_unavailable":
			doc.Coverage.GraphState = "partial"
		case "rpm_file_inventory_unavailable", "rpm_file_inventory_limited", "rpm_boolean_guard_unverified", "python_egg_requirements_unscanned", "composer_installed_files_unverified", "composer_installed_requirement_invalid", "composer_installed_provider_invalid", "composer_installed_virtual_provider_unverified", "composer_package_manifest_invalid", "composer_package_manifest_oversized", "composer_package_manifest_link_unresolved", "composer_package_manifest_unsupported", "composer_package_manifest_scan_limited", "composer_package_manifest_mismatch", "dotnet_runtime_assets_unverified", "dotnet_manifest_only_library", "dotnet_non_runtime_library_omitted", "dotnet_library_type_unhandled", "dotnet_dependency_invalid", "dotnet_root_project_unresolved", "dotnet_runtimepack_identity_unverified", "dotnet_runtime_assembly_identity_unverified", "dotnet_runtime_assembly_rid_unselected", "dotnet_runtime_assembly_ambiguous", "dotnet_runtime_assembly_invalid", "dotnet_runtime_assembly_oversized", "dotnet_runtime_assembly_link_unresolved", "dotnet_runtime_assembly_unsupported", "dotnet_runtime_assembly_scan_limited":
			doc.Coverage.GraphState = "partial"
		case "python_installed_metadata_invalid", "composer_installed_metadata_invalid", "composer_installed_metadata_oversized", "composer_installed_metadata_link_unresolved", "composer_installed_metadata_unsupported", "dotnet_deps_metadata_invalid", "dotnet_deps_metadata_oversized", "dotnet_deps_metadata_link_unresolved", "dotnet_deps_metadata_unsupported", "node_installed_metadata_invalid", "java_installed_archive_invalid", "java_installed_archive_oversized", "java_installed_archive_link_unresolved", "go_binary_invalid", "go_binary_oversized", "go_binary_scan_limited", "pip_vendor_manifest_invalid", "python_runtime_invalid", "python_runtime_oversized", "python_runtime_scan_limited", "node_runtime_invalid", "node_runtime_oversized", "node_runtime_version_unavailable", "node_runtime_version_mismatch", "node_runtime_header_invalid", "postgres_runtime_invalid", "postgres_runtime_oversized", "redis_runtime_invalid", "redis_runtime_oversized", "ruby_installed_spec_invalid", "ruby_runtime_invalid", "ruby_runtime_oversized", "ruby_runtime_scan_limited":
			doc.Coverage.GraphState = "partial"
			doc.Coverage.OriginState = "partial"
		case "missing_source", "registry_url_unresolved", "ambiguous_source", "unsafe_or_invalid_source", "source_unresolved", "distribution_source_unavailable", "dotnet_package_hash_invalid", "patch_metadata_invalid", "patch_unavailable", "patch_integrity_mismatch", "go_binary_origin_unavailable", "pip_vendor_origin_unavailable", "python_runtime_origin_unavailable", "node_runtime_origin_unavailable", "postgres_runtime_origin_unavailable", "redis_runtime_origin_unavailable", "ruby_installed_origin_unavailable", "ruby_runtime_origin_unavailable":
			doc.Coverage.OriginState = "partial"
		case "standalone_elf_graph_unavailable", "bun_runtime_graph_unavailable", "deno_runtime_graph_unavailable", "rustc_graph_unavailable":
			doc.Coverage.GraphState = "partial"
		case "bun_runtime_invalid", "bun_runtime_oversized", "deno_runtime_invalid", "deno_runtime_oversized", "deno_runtime_scan_limited", "rustc_launcher_scan_limited", "rustc_installation_unverified":
			doc.Coverage.GraphState = "partial"
			doc.Coverage.OriginState = "partial"
		case "standalone_elf_origin_unavailable", "bun_runtime_origin_unavailable", "deno_runtime_origin_unavailable", "rustc_origin_unavailable":
			doc.Coverage.OriginState = "partial"
		case "python_vendor_scan_limited", "python_vendor_metadata_unverified", "setuptools_vendor_metadata_invalid", "setuptools_vendor_parent_unresolved":
			doc.Coverage.GraphState = "partial"
			doc.Coverage.OriginState = "partial"
		case "python_vendor_graph_unavailable", "setuptools_vendor_graph_unavailable":
			doc.Coverage.GraphState = "partial"
		case "python_vendor_origin_unavailable", "setuptools_vendor_origin_unavailable":
			doc.Coverage.OriginState = "partial"
		case "rust_auditable_invalid", "rust_auditable_legacy_ambiguous", "rust_auditable_scan_limited":
			doc.Coverage.GraphState = "partial"
			doc.Coverage.OriginState = "partial"
		case "rust_auditable_graph_declared":
			doc.Coverage.GraphState = "partial"
		case "rust_auditable_origin_unverified":
			doc.Coverage.OriginState = "partial"
		case "r_installed_description_invalid", "r_installed_library_path_unresolved":
			doc.Coverage.GraphState = "partial"
			doc.Coverage.OriginState = "partial"
		case "r_installed_dependency_unparsed", "r_installed_dependency_unresolved", "r_installed_dependency_ambiguous", "r_installed_dependency_constraint_unverified":
			doc.Coverage.GraphState = "partial"
		case "r_installed_origin_unavailable":
			doc.Coverage.OriginState = "partial"
		case "wordpress_plugin_dependency_unresolved", "wordpress_plugin_activation_unverified", "wordpress_plugin_scan_limited", "wordpress_plugin_header_unavailable", "wordpress_plugin_header_invalid":
			doc.Coverage.GraphState = "partial"
		case "wordpress_plugin_origin_unavailable":
			doc.Coverage.OriginState = "partial"
		case "node_system_owner_unresolved", "node_system_owner_ambiguous", "node_system_ownership_scan_limited", "ruby_platform_config_invalid", "ruby_platform_config_oversized":
			doc.Coverage.GraphState = "partial"
		}
	}
	doc.Coverage.Packages = len(doc.Components)
	doc.Coverage.Edges = len(doc.Edges)
	sort.Slice(doc.Components, func(i, j int) bool { return doc.Components[i].ID < doc.Components[j].ID })
	sort.Slice(doc.Edges, func(i, j int) bool {
		a, b := doc.Edges[i], doc.Edges[j]
		if a.From != b.From {
			return a.From < b.From
		}
		if a.To != b.To {
			return a.To < b.To
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Condition != b.Condition {
			return a.Condition < b.Condition
		}
		return a.Evidence.Pointer < b.Evidence.Pointer
	})
	sort.Slice(doc.Origins, func(i, j int) bool {
		a, b := doc.Origins[i], doc.Origins[j]
		if a.Occurrence != b.Occurrence {
			return a.Occurrence < b.Occurrence
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.SafeURL != b.SafeURL {
			return a.SafeURL < b.SafeURL
		}
		return a.Revision < b.Revision
	})
	sort.Slice(doc.Development, func(i, j int) bool {
		a, b := doc.Development[i], doc.Development[j]
		if a.Occurrence != b.Occurrence {
			return a.Occurrence < b.Occurrence
		}
		if a.SafeURL != b.SafeURL {
			return a.SafeURL < b.SafeURL
		}
		if a.Directory != b.Directory {
			return a.Directory < b.Directory
		}
		if a.Status != b.Status {
			return a.Status < b.Status
		}
		if a.Evidence.InputPath != b.Evidence.InputPath {
			return a.Evidence.InputPath < b.Evidence.InputPath
		}
		if a.Evidence.Pointer != b.Evidence.Pointer {
			return a.Evidence.Pointer < b.Evidence.Pointer
		}
		return a.Evidence.Line < b.Evidence.Line
	})
	sort.Slice(doc.Coverage.Issues, func(i, j int) bool {
		a, b := doc.Coverage.Issues[i], doc.Coverage.Issues[j]
		if a.Code != b.Code {
			return a.Code < b.Code
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Scope < b.Scope
	})
}
