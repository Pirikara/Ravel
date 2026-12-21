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
	fs.StringVar(&o.Author, "author", "", "declared SBOM author name")
	fs.StringVar(&o.Email, "author-email", "", "declared SBOM author email (requires --author)")
	fs.StringVar(&o.Organization, "organization", "", "organization creating this SBOM")
	fs.StringVar(&o.MetadataFile, "metadata", "", "operator metadata declarations JSON file")
	return o
}

// Only an explicit opt-in may send package coordinates outside the scan.
func (o *documentOptions) enrichmentFlags(fs *flag.FlagSet, network *string) func() error {
	enabled := fs.Bool("enrich", false, "look up upstream repositories for eligible packages")
	limit := fs.Int("max-requests", 1000, "maximum metadata requests with --enrich")
	return func() error {
		if !*enabled {
			seen := false
			fs.Visit(func(f *flag.Flag) {
				if f.Name == "max-requests" {
					seen = true
				}
			})
			if seen {
				return errors.New("--max-requests requires --enrich")
			}
			return nil
		}
		if *network != "allow" {
			return errors.New("--enrich requires --network allow")
		}
		if *limit < 1 || *limit > 10000 {
			return errors.New("--max-requests must be between 1 and 10000")
		}
		o.upstreamRequests = *limit
		return nil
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
	}
	return sbommeta.Stamp(doc, buildVersion(), o.Operation, o.Declarations, model.Contact{Name: o.Author, Email: o.Email}, o.Organization)
}
