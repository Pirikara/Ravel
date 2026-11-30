package sbommeta

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/safeurl"
)

type Entity struct {
	Name string `json:"name"`
	URL  string `json:"url,omitempty"`
}

type Subject struct {
	Ref          string  `json:"ref"`
	Supplier     *Entity `json:"supplier,omitempty"`
	Manufacturer *Entity `json:"manufacturer,omitempty"`
}

var ErrInvalidEpoch = errors.New("invalid SOURCE_DATE_EPOCH")

// Declarations are operator assertions, not registry or identity verification.
type Declarations struct {
	SchemaVersion string          `json:"schemaVersion"`
	Authors       []model.Contact `json:"authors,omitempty"`
	Organization  string          `json:"organization,omitempty"`
	Components    []Subject       `json:"components,omitempty"`
	file          string
	data          []byte
}

func (d *Declarations) hasOccurrences() bool {
	for _, subject := range d.Components {
		if subject.Ref != "root" {
			return true
		}
	}
	return false
}

func ValidText(s string) bool {
	return strings.TrimSpace(s) != "" && len(s) <= 512 && !strings.ContainsFunc(s, unicode.IsControl)
}

func ValidateContact(c model.Contact) error {
	if !ValidText(c.Name) {
		return errors.New("author name must be nonempty text without control characters (max 512 bytes)")
	}
	if c.Email != "" {
		address, err := mail.ParseAddress(c.Email)
		if err != nil || address.Address != c.Email || len(c.Email) > 320 {
			return errors.New("author email must be a plain email address")
		}
	}
	return nil
}

func ReadDeclarations(file string) (*Declarations, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return nil, errors.New("metadata declaration must be a regular file up to 1 MiB")
	}
	data, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > 1<<20 {
		return nil, errors.New("metadata declaration exceeds 1 MiB")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var d Declarations
	if err := decoder.Decode(&d); err != nil {
		return nil, fmt.Errorf("invalid metadata declaration: %w", err)
	}
	var extra struct{}
	if decoder.Decode(&extra) != io.EOF {
		return nil, errors.New("metadata declaration must contain one JSON object")
	}
	if d.SchemaVersion != "1" || len(d.Authors) > 32 || len(d.Components) > 1000 {
		return nil, errors.New("unsupported metadata schema or declaration count limit")
	}
	for _, a := range d.Authors {
		if err := ValidateContact(a); err != nil {
			return nil, err
		}
	}
	if d.Organization != "" && !ValidText(d.Organization) {
		return nil, errors.New("invalid metadata organization")
	}
	for _, s := range d.Components {
		if strings.TrimSpace(s.Ref) == "" || len(s.Ref) > 4096 || s.Supplier == nil && s.Manufacturer == nil {
			return nil, errors.New("metadata component needs a ref and supplier or manufacturer")
		}
		for _, e := range []*Entity{s.Supplier, s.Manufacturer} {
			if e == nil {
				continue
			}
			if !ValidText(e.Name) || e.URL != "" && (safeurl.Clean(e.URL) != e.URL || !strings.HasPrefix(e.URL, "https://") && !strings.HasPrefix(e.URL, "http://")) {
				return nil, errors.New("entity requires a name and an optional credential-free HTTP(S) URL")
			}
		}
	}
	d.file, d.data = file, data
	return &d, nil
}

func (d *Declarations) apply(doc *model.Document) error {
	if d == nil {
		return nil
	}
	source := common.NewEvidenceSource(d.file, "operator-metadata", d.data)
	proof := func(pointer string) model.Evidence {
		e := source.At(pointer)
		e.Method = "operator-declaration"
		return e
	}
	assertion := func(e *Entity, pointer string) *model.EntityAssertion {
		if e == nil {
			return nil
		}
		return &model.EntityAssertion{Name: e.Name, URL: e.URL, Basis: "operator_declared", Evidence: []model.Evidence{proof(pointer)}}
	}
	assign := func(target **model.EntityAssertion, value *model.EntityAssertion) error {
		if value == nil {
			return nil
		}
		if *target != nil {
			if (*target).Name != value.Name || (*target).URL != value.URL {
				return errors.New("conflicting entity declarations for the same occurrence and role")
			}
			copy := **target
			copy.Evidence = append(append([]model.Evidence(nil), copy.Evidence...), value.Evidence...)
			*target = &copy
		} else {
			*target = value
		}
		return nil
	}
	index := map[string][]int{}
	if d.hasOccurrences() {
		for i, c := range doc.Components {
			index[c.ID] = append(index[c.ID], i)
			if c.PURL != "" && c.PURL != c.ID {
				index[c.PURL] = append(index[c.PURL], i)
			}
		}
	}
	for i, s := range d.Components {
		pointer := fmt.Sprintf("/components/%d", i)
		found := false
		if s.Ref == "root" {
			if doc.Root == nil {
				e := proof(pointer + "/ref")
				e.Method = "scope-label"
				doc.Root = &model.ProjectIdentity{Name: doc.Project, Evidence: e}
			}
			if err := assign(&doc.Root.Supplier, assertion(s.Supplier, pointer+"/supplier")); err != nil {
				return err
			}
			if err := assign(&doc.Root.Manufacturer, assertion(s.Manufacturer, pointer+"/manufacturer")); err != nil {
				return err
			}
			found = true
		} else {
			for _, j := range index[s.Ref] {
				c := &doc.Components[j]
				if err := assign(&c.Supplier, assertion(s.Supplier, pointer+"/supplier")); err != nil {
					return err
				}
				if err := assign(&c.Manufacturer, assertion(s.Manufacturer, pointer+"/manufacturer")); err != nil {
					return err
				}
				found = true
			}
		}
		if !found {
			return fmt.Errorf("metadata ref did not match an occurrence: %s", s.Ref)
		}
	}
	doc.Metadata.Authors = append([]model.Contact(nil), d.Authors...)
	doc.Metadata.Organization = d.Organization
	doc.Metadata.Evidence = append(doc.Metadata.Evidence, proof(""))
	if !slices.Contains(doc.Sources, d.file) {
		doc.Sources = append(doc.Sources, d.file)
	}
	return nil
}

func Now() (string, error) {
	t := time.Now().UTC()
	if value, ok := os.LookupEnv("SOURCE_DATE_EPOCH"); ok {
		n, err := strconv.ParseInt(value, 10, 64)
		if err != nil || n < 0 {
			return "", ErrInvalidEpoch
		}
		t = time.Unix(n, 0).UTC()
	}
	value := t.Format(time.RFC3339)
	if _, err := time.Parse(time.RFC3339, value); err != nil {
		return "", fmt.Errorf("%w: outside RFC 3339 range", ErrInvalidEpoch)
	}
	return value, nil
}

// Stamp runs after collection/cache lookup. Input creation records remain
// provenance, while current document authors come only from explicit options.
func Stamp(doc *model.Document, version, operation string, d *Declarations, author model.Contact, organization string) error {
	if author.Name != "" || author.Email != "" {
		if err := ValidateContact(author); err != nil {
			return err
		}
	}
	if organization != "" && !ValidText(organization) {
		return errors.New("invalid metadata organization")
	}
	created, err := Now()
	if err != nil {
		return err
	}
	// Commit only after every declaration matched without conflicts. Callers
	// may share a collected document with another export or a cache writer.
	original := doc
	copy := *doc
	if d != nil {
		if d.hasOccurrences() {
			copy.Components = append([]model.Component(nil), doc.Components...)
		}
		copy.Sources = append([]string(nil), doc.Sources...)
		if doc.Root != nil {
			root := *doc.Root
			copy.Root = &root
		}
	}
	doc = &copy
	prior := model.CreationHistory(*doc)
	var phases []string
	if doc.Metadata != nil {
		phases = append(phases, doc.Metadata.Lifecycles...)
	}
	doc.Metadata = &model.Metadata{Timestamp: created, Tool: model.ToolIdentity{Name: "Ravel", Version: version}, Operation: operation, Lifecycles: phases, Previous: prior}
	if err := d.apply(doc); err != nil {
		return err
	}
	if author.Name != "" {
		doc.Metadata.Authors = append(doc.Metadata.Authors, author)
		e := common.Evidence("cli:--author", "operator-metadata", "/authors", []byte(author.Name+"\x00"+author.Email))
		e.Method = "operator-declaration"
		doc.Metadata.Evidence = append(doc.Metadata.Evidence, e)
	}
	if organization != "" {
		doc.Metadata.Organization = organization
		e := common.Evidence("cli:--organization", "operator-metadata", "/organization", []byte(organization))
		e.Method = "operator-declaration"
		doc.Metadata.Evidence = append(doc.Metadata.Evidence, e)
	}
	*original = *doc
	return nil
}

func ForExport(doc model.Document) (*model.Metadata, error) {
	if doc.Metadata != nil && doc.Metadata.Timestamp != "" {
		timestamp, err := time.Parse(time.RFC3339, doc.Metadata.Timestamp)
		if err != nil {
			return nil, errors.New("invalid document metadata timestamp")
		}
		copy := *doc.Metadata
		copy.Timestamp = timestamp.UTC().Format(time.RFC3339)
		return &copy, nil
	}
	copy := doc
	if err := Stamp(&copy, "", "export", nil, model.Contact{}, ""); err != nil {
		return nil, err
	}
	return copy.Metadata, nil
}
