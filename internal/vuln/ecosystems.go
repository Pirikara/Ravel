package vuln

import (
	"cmp"
	"net/url"
	"regexp"
	"strings"

	"deps.dev/util/semver"
	strictver "github.com/Masterminds/semver/v3"
	"github.com/Pirikara/Ravel/internal/collectors/apk"
	"github.com/Pirikara/Ravel/internal/collectors/dpkg"
	"github.com/Pirikara/Ravel/internal/collectors/rpm"
	"github.com/Pirikara/Ravel/internal/model"
	packageurl "github.com/package-url/packageurl-go"
)

const opaqueVersion semver.System = 255

type ecosystem struct {
	osv      string
	versions semver.System
}

// A blank OSV name means no public version feed is assumed for that coordinate.
// Explicit CVE package URLs remain usable for those packages.
var ecosystems = map[string]ecosystem{
	"npm": {"npm", semver.NPM}, "pypi": {"PyPI", semver.PyPI},
	"golang": {"Go", semver.Go}, "cargo": {"crates.io", semver.Cargo}, "maven": {"Maven", semver.Maven},
	"nuget": {"NuGet", semver.NuGet}, "gem": {"RubyGems", semver.RubyGems}, "composer": {"Packagist", semver.Composer},
	"swift": {"SwiftURL", semver.DefaultSystem}, "pub": {"Pub", semver.DefaultSystem}, "hex": {"Hex", semver.DefaultSystem},
	"githubactions": {"GitHub Actions", semver.DefaultSystem}, "julia": {"Julia", semver.DefaultSystem},
	"hackage": {"Hackage", opaqueVersion}, "cran": {"CRAN", opaqueVersion}, "wordpress-plugin": {"WordPress:Plugin", opaqueVersion},
	"conan": {"", opaqueVersion}, "conda": {"", opaqueVersion}, "cocoapods": {"", semver.RubyGems},
	"shards": {"", semver.DefaultSystem}, "generic": {"", opaqueVersion}, "binary": {"", opaqueVersion},
	"deb": {"", opaqueVersion}, "apk": {"", opaqueVersion}, "rpm": {"", opaqueVersion},
}

func system(eco string) semver.System {
	if spec, ok := ecosystems[eco]; ok {
		return spec.versions
	}
	return opaqueVersion
}

func normalized(eco, name string) coordinate {
	eco = strings.ToLower(eco)
	switch eco {
	case "pip", "pypi":
		return coordinate{"pypi", pySeparators.ReplaceAllString(strings.ToLower(name), "-")}
	case "go", "golang":
		eco = "golang"
	case "rust", "crates.io", "cargo":
		eco = "cargo"
	case "rubygems", "gem":
		eco = "gem"
	case "packagist", "composer":
		eco = "composer"
		name = strings.ToLower(name)
	case "nuget":
		eco = "nuget"
		name = strings.ToLower(name)
	case "erlang", "hex":
		eco = "hex"
	case "actions", "github actions", "githubactions":
		eco = "githubactions"
		name = strings.ToLower(name)
	case "swifturl", "swift":
		eco = "swift"
		name = strings.TrimSuffix(strings.TrimPrefix(name, "https://"), ".git")
	}
	return coordinate{eco, name}
}

func coordinateFromPURL(raw string) coordinate {
	// packageurl-go lowercases Go module paths, which are case sensitive.
	typ := ""
	if strings.HasPrefix(raw, "pkg:golang/") {
		typ = "golang"
		raw = "pkg:generic/" + strings.TrimPrefix(raw, "pkg:golang/")
	}
	p, err := packageurl.FromString(raw)
	if err != nil {
		return coordinate{}
	}
	if typ == "" {
		typ = p.Type
	}
	name := p.Name
	if p.Namespace != "" {
		sep := "/"
		if typ == "maven" {
			sep = ":"
		}
		name = p.Namespace + sep + name
	}
	return normalized(typ, name)
}

func supported(k coordinate) bool {
	return k.Ecosystem != "" && k.Name != "" && k.Ecosystem != advisoryIndex
}

func osType(eco string) bool { return eco == "deb" || eco == "rpm" || eco == "apk" }

var numericRelease = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*$`)
var plainRelease = regexp.MustCompile(`^[0-9][A-Za-z0-9.+_:~-]*$`)

func releaseVersion(k coordinate, raw string) (string, bool) {
	v := raw
	switch k.Ecosystem {
	case "npm", "cargo", "swift", "pub", "hex", "githubactions", "julia":
		v = strings.TrimPrefix(v, "v")
		_, err := strictver.StrictNewVersion(v)
		return v, err == nil
	case "golang":
		if k.Name == "stdlib" {
			v = strings.TrimPrefix(v, "go")
		}
		v = strings.TrimPrefix(v, "v")
		_, err := strictver.StrictNewVersion(v)
		return v, err == nil
	case "composer":
		v = strings.TrimPrefix(v, "v")
	case "pypi":
		if strings.Contains(v, "+") {
			return "", false
		}
	case "maven":
		if !plainRelease.MatchString(v) || strings.HasSuffix(strings.ToUpper(v), "-SNAPSHOT") {
			return "", false
		}
	}
	if system(k.Ecosystem) == opaqueVersion {
		return v, plainRelease.MatchString(v)
	}
	_, ok := parsed(system(k.Ecosystem), v)
	return v, ok
}

func runtimeRepository(c model.Component) string {
	for _, e := range c.Evidence {
		switch e.Collector {
		case "ruby-runtime-elf":
			if c.Name == "ruby" {
				return "ruby/ruby"
			}
		case "python-runtime-elf":
			if c.Name == "python" {
				return "python/cpython"
			}
		case "node-runtime-elf":
			if c.Name == "node" {
				return "nodejs/node"
			}
		case "bun-runtime-elf":
			if c.Name == "bun" {
				return "oven-sh/bun"
			}
		case "deno-runtime-elf":
			if c.Name == "deno" {
				return "denoland/deno"
			}
		case "redis-runtime-elf":
			if c.Name == "redis" {
				return "redis/redis"
			}
		case "micromamba-elf":
			if c.Name == "micromamba" {
				return "mamba-org/mamba"
			}
		case "postgres-runtime-elf":
			if c.Name == "postgresql" {
				return "postgres/postgres"
			}
		case "memcached-server-elf":
			if c.Name == "memcached" {
				return "memcached/memcached"
			}
		case "httpd-server-elf":
			if c.Name == "httpd" {
				return "apache/httpd"
			}
		case "haproxy-server-elf":
			if c.Name == "haproxy" {
				return "haproxy/haproxy"
			}
		case "php-cli-elf", "php-fpm-elf", "php-runtime-elf":
			if strings.HasPrefix(c.Name, "php") {
				return "php/php-src"
			}
		}
	}
	return ""
}

func coordinateRepo(k coordinate) string {
	if k == (coordinate{"golang", "stdlib"}) {
		return "golang/go"
	}
	switch k.Ecosystem {
	case "githubactions":
		parts := strings.Split(k.Name, "/")
		if len(parts) < 2 {
			return ""
		}
		return repoName("https://github.com/" + strings.Join(parts[:2], "/"))
	case "swift", "golang":
		if !strings.HasPrefix(strings.ToLower(k.Name), "github.com/") {
			return ""
		}
		parts := strings.Split(k.Name, "/")
		if len(parts) < 3 {
			return ""
		}
		return repoName("https://" + strings.Join(parts[:3], "/"))
	}
	return ""
}

func sameSourceRepository(k coordinate, raw string) bool {
	repo := coordinateRepo(k)
	if repo == "" {
		return false
	}
	raw = strings.TrimPrefix(raw, "git+")
	raw, _, _ = strings.Cut(raw, "@")
	return repoName(raw) == repo
}

func distroEcosystem(c occurrence) string {
	p, err := packageurl.FromString(c.PURL)
	if err != nil {
		return ""
	}
	d, ok := strings.CutPrefix(p.Qualifiers.Map()["distro"], p.Namespace+"-")
	if !ok || !plainRelease.MatchString(d) {
		return ""
	}
	major, tail, _ := strings.Cut(d, ".")
	minor, _, _ := strings.Cut(tail, ".")
	switch p.Type + "/" + p.Namespace {
	case "deb/debian":
		return "Debian:" + major
	case "deb/ubuntu":
		if minor == "" {
			return ""
		}
		name := "Ubuntu:" + major + "." + minor
		if yearOK := len(major) == 2 && (major[1]-'0')%2 == 0; yearOK && minor == "04" {
			name += ":LTS"
		}
		return name
	case "apk/alpine":
		if minor != "" {
			return "Alpine:v" + major + "." + minor
		}
	case "apk/wolfi":
		return "Wolfi"
	case "apk/chainguard":
		return "Chainguard"
	case "rpm/opensuse-leap":
		return "openSUSE:Leap " + d
	case "rpm/rhel":
		if distroMajor.MatchString(major) {
			return "Red Hat"
		}
	case "rpm/sles":
		if major == "15" && distroMajor.MatchString(minor) {
			return "SUSE"
		}
	case "rpm/almalinux":
		return "AlmaLinux:" + major
	case "rpm/rocky":
		return "Rocky Linux:" + major
	case "rpm/azurelinux", "rpm/mariner":
		return "Azure Linux:" + major
	}
	return ""
}

func publicRegistry(eco string, u *url.URL) bool {
	if u.Scheme != "https" || u.User != nil {
		return false
	}
	switch eco {
	case "npm":
		return u.Host == "registry.npmjs.org"
	case "pypi":
		return u.Host == "pypi.org" || u.Host == "files.pythonhosted.org"
	case "cargo":
		return u.Host == "crates.io" || u.Host == "index.crates.io" || u.Host == "static.crates.io" || u.Host == "github.com" && strings.TrimSuffix(u.Path, "/") == "/rust-lang/crates.io-index"
	case "gem":
		return u.Host == "rubygems.org" || u.Host == "index.rubygems.org"
	case "nuget":
		return u.Host == "api.nuget.org" || u.Host == "www.nuget.org" || u.Host == "globalcdn.nuget.org"
	case "golang":
		return u.Host == "proxy.golang.org"
	case "maven":
		return (u.Host == "repo.maven.apache.org" || u.Host == "repo1.maven.org") && (u.Path == "/maven2" || strings.HasPrefix(u.Path, "/maven2/"))
	case "composer":
		return u.Host == "packagist.org" || u.Host == "repo.packagist.org"
	case "pub":
		return u.Host == "pub.dev" || u.Host == "pub.dartlang.org"
	case "hex":
		return u.Host == "hex.pm" || u.Host == "repo.hex.pm"
	case "hackage":
		return u.Host == "hackage.haskell.org"
	case "cran":
		return u.Host == "cran.r-project.org" || u.Host == "cloud.r-project.org"
	case "jsr":
		return u.Host == "jsr.io"
	case "cocoapods":
		return u.Host == "cdn.cocoapods.org"
	case "conan":
		return u.Host == "center.conan.io" || u.Host == "center2.conan.io"
	case "julia":
		return u.Host == "github.com" && strings.TrimSuffix(u.Path, "/") == "/JuliaRegistries/General"
	}
	return false
}

func legacyEcosystem(k coordinate) bool { return k.Ecosystem == "npm" || k.Ecosystem == "pypi" }

// compareRelease uses the package manager's ordering. Unknown schemes support
// exact equality only, so an unrecognised range cannot produce a clean verdict.
func compareRelease(k coordinate, a, b string) (int, bool) {
	switch k.Ecosystem {
	case "githubactions", "swift", "cargo", "pub", "hex", "julia", "composer":
		a, b = strings.TrimPrefix(a, "v"), strings.TrimPrefix(b, "v")
	case "cran", "hackage", "wordpress-plugin":
		// Haskell and PHP compare release components lexicographically. R
		// additionally treats trailing zeros as equal and permits dash separators.
		if k.Ecosystem == "cran" {
			a, b = strings.ReplaceAll(a, "-", "."), strings.ReplaceAll(b, "-", ".")
		}
		if !numericRelease.MatchString(a) || !numericRelease.MatchString(b) {
			return 0, a != "" && a == b
		}
		aa, bb := strings.Split(a, "."), strings.Split(b, ".")
		for i := 0; i < max(len(aa), len(bb)); i++ {
			x, y := "", ""
			if i < len(aa) {
				x = strings.TrimLeft(aa[i], "0")
			} else if k.Ecosystem != "cran" {
				return -1, true
			}
			if i < len(bb) {
				y = strings.TrimLeft(bb[i], "0")
			} else if k.Ecosystem != "cran" {
				return 1, true
			}
			if len(x) != len(y) {
				return cmp.Compare(len(x), len(y)), true
			}
			if n := strings.Compare(x, y); n != 0 {
				return n, true
			}
		}
		return 0, true
	case "apk":
		return apk.CompareVersions(a, b)
	case "deb":
		return dpkg.CompareVersions(a, b)
	case "rpm":
		return rpm.CompareVersions(a, b)
	}
	sys := system(k.Ecosystem)
	if k.Ecosystem == "binary" {
		switch k.Name {
		case "ruby":
			sys = semver.RubyGems
		case "python":
			sys = semver.PyPI
		case "node", "bun", "deno", "redis", "httpd", "memcached", "haproxy":
			sys = semver.DefaultSystem
		}
	}
	if sys == opaqueVersion {
		return 0, a != "" && a == b
	}
	va, ok := parsed(sys, a)
	if !ok {
		return 0, false
	}
	vb, ok := parsed(sys, b)
	if !ok {
		return 0, false
	}
	return va.Compare(vb), true
}

func typedInterval(k coordinate, typ string) bool {
	switch typ {
	case "semver":
		return k.Ecosystem == "npm" || k.Ecosystem == "cargo" || k.Ecosystem == "golang" || k.Ecosystem == "swift" || k.Ecosystem == "pub" || k.Ecosystem == "hex" || k.Ecosystem == "julia" || k.Ecosystem == "githubactions"
	case "pep440", "python", "pep-440":
		return k.Ecosystem == "pypi"
	case "rpm", "maven", "nuget", "composer":
		return k.Ecosystem == typ
	case "dpkg", "deb":
		return k.Ecosystem == "deb"
	case "apk":
		return k.Ecosystem == "apk"
	case "rubygems", "gem":
		return k.Ecosystem == "gem"
	}
	return false
}
