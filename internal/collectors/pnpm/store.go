package pnpm

import (
	"crypto/sha256"
	"fmt"
	"net/url"
	"path"
	"strings"

	"github.com/Pirikara/Ravel/internal/model"
)

// CollectVirtualStore returns a candidate manifest path for each snapshot in
// an installed lock. Callers must check the final manifest and reachability
// independently. Neither an entry in the lock nor a locator proves presence.
func CollectVirtualStore(file, project string) (model.Document, map[string]string, error) {
	paths := make(map[string]string)
	doc, err := collect(file, project, paths)
	return doc, paths, err
}

var storeEscapes = strings.NewReplacer(
	"/", "+", "\\", "+", ":", "+", "?", "+", "*", "+", `"`, "+",
	"<", "+", ">", "+", "|", "+", "#", "+",
	")(", "_", "(", "_", ")", "_",
)

// Keep peer and patch suffixes in the locator. For pnpm 10's default
// shortened names the suffix is the first 32 hex digits of the digest of
// the full encoded name. Never use a prefix match for shortened directories.
func storeManifest(key, name string) string {
	key = strings.TrimPrefix(key, "/")
	if strings.Contains(key, "(") {
		key = strings.TrimSuffix(key, ")")
	}
	const maxLength, digestLength = 120, 32
	dir := storeEscapes.Replace(key)
	// pnpm also disambiguates mixed case on case-insensitive filesystems.
	mixedCase := !strings.HasPrefix(dir, "file+") && strings.ToLower(dir) != dir
	if len(dir) > maxLength || mixedCase {
		sum := sha256.Sum256([]byte(dir))
		dir = fmt.Sprintf("%s_%x", dir[:min(len(dir), maxLength-digestLength-1)], sum[:digestLength/2])
	}
	return dir + "/node_modules/" + name + "/package.json"
}

// Deployed pnpm locks can pair an absolute file URL in the snapshot with
// a relative directory in the resolution. Check the shared path segments
// without resolving either location on the scan host.
func storeDirectory(base string, pkg packageEntry) (lockedIdentity, bool) {
	name, loc, ok := splitNamedLocation(base, "file:")
	if !ok || pkg.Resolution.Type != "directory" || pkg.Resolution.Tarball != "" || (pkg.Name != "" && name != pkg.Name) || (pkg.Version != "" && !packageVersion.MatchString(pkg.Version)) {
		return lockedIdentity{}, false
	}
	u, err := url.Parse("file:" + loc)
	if err != nil || u.Host != "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || !path.IsAbs(u.Path) || path.Clean(u.Path) != u.Path {
		return lockedIdentity{}, false
	}
	dir := path.Clean(pkg.Resolution.Directory)
	for strings.HasPrefix(dir, "../") {
		dir = strings.TrimPrefix(dir, "../")
	}
	if dir == "." || dir == ".." || path.IsAbs(dir) || !strings.HasSuffix(u.Path, "/"+dir) {
		return lockedIdentity{}, false
	}
	return lockedIdentity{name: name, version: pkg.Version, localPath: loc, directory: true}, true
}
