package common

import (
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestEvidenceSourceSnapshots(t *testing.T) {
	data := []byte("abc")
	source := NewEvidenceSource("same.lock", "test-lock", data)
	want := model.Evidence{
		Collector: "test-lock", InputPath: "same.lock",
		InputDigest: "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
		Pointer:     "/packages/a~1b", Method: "lockfile-analysis",
	}
	if got := source.At(want.Pointer); got != want {
		t.Fatalf("evidence = %#v, want %#v", got, want)
	}

	// Neither changes to the original buffer nor to a returned record affect
	// the snapshot used by subsequent records.
	data[0] = 'z'
	changed := source.At("/first")
	changed.InputDigest = "changed"
	changed.InputPath = "other.lock"
	changed.Collector = "other"
	changed.Method = "manifest-analysis"
	changed.Line = 7
	changed.ObservedAt = "changed"
	if got := source.At(want.Pointer); got != want {
		t.Fatalf("snapshot changed: %#v", got)
	}
	want.Pointer = ""
	if got := source.At(""); got != want {
		t.Fatalf("pointer leaked between records: %#v", got)
	}

	// Reusing a path must not reuse the digest of different input content.
	empty := NewEvidenceSource("same.lock", "test-lock", nil)
	want.InputDigest = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if got := empty.At(""); got != want {
		t.Fatalf("different input reused old evidence: %#v", got)
	}
	if got := Evidence("same.lock", "test-lock", "", nil); got != want {
		t.Fatalf("one-off evidence = %#v, want %#v", got, want)
	}
}
