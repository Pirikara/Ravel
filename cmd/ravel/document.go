package main

import (
	"context"
	"errors"
	"flag"
	"time"

	"github.com/Pirikara/Ravel/internal/enrich"
	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/sbommeta"
)

type documentOptions struct {
	result           *model.Document
	upstreamRequests int
	gitDiff          bool
	Author           string
	Email            string
	Organization     string
	MetadataFile     string
	Operation        string
	Declarations     *sbommeta.Declarations
}

func documentFlags(fs *flag.FlagSet, operation string) *documentOptions {
	o := &documentOptions{Operation: operation}
	fs.StringVar(&o.Author, "author", "", "declare the SBOM author `NAME`")
	fs.StringVar(&o.Email, "author-email", "", "declare the SBOM author `EMAIL` (requires --author)")
	fs.StringVar(&o.Organization, "organization", "", "declare the producing organization `NAME`")
	fs.StringVar(&o.MetadataFile, "metadata", "", "read metadata declarations from JSON `FILE`")
	return o
}

type networkAccess struct {
	allowed             bool
	explicitDeny        bool
	legacyTransportOnly bool
}

// The legacy --network allow grants transport access only on scans. Existing
// jobs must not start disclosing package coordinates when they upgrade.
func (o *documentOptions) networkFlags(fs *flag.FlagSet) func() (networkAccess, error) {
	allow := fs.Bool("allow-network", false, "allow network access including public registry lookups of package names and versions")
	legacy := fs.String("network", "deny", "legacy network policy (allow or deny)")
	var legacyEnrich bool
	var limit int
	if o.Operation == "scan" {
		fs.BoolVar(&legacyEnrich, "enrich", false, "legacy lookup switch for --network allow")
		fs.IntVar(&limit, "max-requests", 1000, "limit public metadata lookups to `N` requests with --allow-network (0 disables lookups)")
	}
	return func() (networkAccess, error) {
		var current, oldNetwork, oldEnrich, hasLimit bool
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "allow-network":
				current = true
			case "network":
				oldNetwork = true
			case "enrich":
				oldEnrich = true
			case "max-requests":
				hasLimit = true
			}
		})
		if current && (oldNetwork || oldEnrich) {
			return networkAccess{}, errors.New("use --allow-network on its own, without --network or --enrich")
		}
		if *legacy != "deny" && *legacy != "allow" {
			return networkAccess{}, errors.New("--network must be deny or allow")
		}
		access := networkAccess{allowed: *allow || *legacy == "allow"}
		access.explicitDeny = !access.allowed && (current || oldNetwork)
		access.legacyTransportOnly = *legacy == "allow" && !legacyEnrich
		if o.Operation != "scan" {
			return access, nil
		}
		if legacyEnrich && !access.allowed {
			return networkAccess{}, errors.New("use --allow-network to enable upstream lookups")
		}
		if *allow || legacyEnrich {
			if limit == 0 && legacyEnrich {
				return networkAccess{}, errors.New("--enrich requires at least one request")
			}
			if limit < 0 || limit > 10000 {
				return networkAccess{}, errors.New("--max-requests must be between 0 and 10000")
			}
			o.upstreamRequests = limit
		} else if hasLimit {
			return networkAccess{}, errors.New("--max-requests requires --allow-network")
		}
		return access, nil
	}
}

func (o *documentOptions) validate() error {
	if o.Email != "" && o.Author == "" {
		return errors.New("--author-email requires --author")
	}
	if o.Author != "" {
		if err := sbommeta.ValidateContact(model.Contact{Name: o.Author, Email: o.Email}); err != nil {
			return err
		}
	}
	if o.Organization != "" && !sbommeta.ValidText(o.Organization) {
		return errors.New("invalid --organization")
	}
	if o.MetadataFile != "" {
		d, err := sbommeta.ReadDeclarations(o.MetadataFile)
		if err != nil {
			return err
		}
		o.Declarations = d
	}
	return nil
}

// Only local collectors and saved documents with local inputs need these
// checks. Source labels in a cloud inventory are provenance, not filenames.
func overwritesSource(doc *model.Document, output, report string) bool {
	var logical map[string]bool
	if doc.Coverage.Manager == "aws" {
		// AppendArtifact records each cloud reference in coverage. Other
		// sources, including declarations added by Stamp, stay protected.
		logical = map[string]bool{doc.Source: true}
		for _, input := range doc.Coverage.Inputs {
			logical[input.Source] = true
		}
		// A declaration can share a label with a cloud reference. Local
		// input evidence takes precedence, including after re-enrichment.
		for _, creation := range model.CreationHistory(*doc) {
			for _, ev := range creation.Evidence {
				if ev.Collector == "operator-metadata" {
					delete(logical, ev.InputPath)
				}
			}
		}
	}
	conflicts := func(source string) bool {
		return source != "" && !logical[source] && (samePath(output, source) || report != "" && samePath(report, source))
	}
	if conflicts(doc.Source) {
		return true
	}
	for _, source := range doc.Sources {
		if conflicts(source) {
			return true
		}
	}
	return false
}

func prepareDocument(parent context.Context, doc *model.Document, output, report string, options ...documentOptions) error {
	o := documentOptions{Operation: "scan"}
	if len(options) > 0 {
		o = options[0]
	}
	// The shared writer owns only --metadata. Each command checks its
	// actual inputs before passing the document here for export.
	if o.MetadataFile != "" && (samePath(output, o.MetadataFile) || report != "" && samePath(report, o.MetadataFile)) {
		return errors.New("output and report cannot overwrite an input or metadata declaration")
	}
	if o.upstreamRequests > 0 {
		ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
		defer cancel()
		updated, err := enrich.Repositories(ctx, *doc, "all", enrich.Options{MaxRequests: o.upstreamRequests})
		if err != nil {
			return err
		}
		if err := parent.Err(); err != nil {
			return err
		}
		*doc = updated
	} else if o.Operation == "scan" {
		enrich.InferModuleRepositories(doc)
	}
	return sbommeta.Stamp(doc, buildVersion(), o.Operation, o.Declarations, model.Contact{Name: o.Author, Email: o.Email}, o.Organization)
}
