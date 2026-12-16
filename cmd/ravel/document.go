package main

import (
	"errors"
	"flag"
	"fmt"

	"github.com/Pirikara/Ravel/internal/collectors/javaarchive"
	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/sbommeta"
)

type documentOptions struct {
	javaDB       string
	javaIndex    *javaarchive.Index
	result       *model.Document
	Author       string
	Email        string
	Organization string
	MetadataFile string
	Operation    string
	Declarations *sbommeta.Declarations
}

func documentFlags(fs *flag.FlagSet, operation string) *documentOptions {
	o := &documentOptions{Operation: operation}
	fs.StringVar(&o.Author, "author", "", "declared SBOM author name")
	fs.StringVar(&o.Email, "author-email", "", "declared SBOM author email (requires --author)")
	fs.StringVar(&o.Organization, "organization", "", "organization creating this SBOM")
	fs.StringVar(&o.MetadataFile, "metadata", "", "operator metadata declarations JSON file")
	return o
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

func prepareDocument(doc *model.Document, output, report string, options ...documentOptions) error {
	o := documentOptions{Operation: "scan"}
	if len(options) > 0 {
		o = options[0]
	}
	for _, source := range append([]string{doc.Source, o.MetadataFile}, doc.Sources...) {
		if source != "" && (samePath(output, source) || report != "" && samePath(report, source)) {
			return fmt.Errorf("output and report cannot overwrite an input or metadata declaration")
		}
	}
	return sbommeta.Stamp(doc, buildVersion(), o.Operation, o.Declarations, model.Contact{Name: o.Author, Email: o.Email}, o.Organization)
}
