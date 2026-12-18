package common

import "github.com/Pirikara/Ravel/internal/model"

// FileOwners is populated only for absolute paths selected by the caller.
// Aliases of the same final file share an entry.
type FileOwners map[string]*FileOwner

type FileOwner struct {
	ID        string
	Digest    string
	Evidence  model.Evidence
	Ambiguous bool
}

func (owners FileOwners) Record(path, id, digest string, ev model.Evidence) {
	o := owners[path]
	if o == nil {
		return
	}
	if o.ID != "" && (o.ID != id || o.Digest != digest) {
		o.Ambiguous = true
		return
	}
	ev.Pointer = path
	ev.Method = "recorded-file-owner"
	o.ID, o.Digest, o.Evidence = id, digest, ev
}
