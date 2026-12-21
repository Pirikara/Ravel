package vuln

import (
	"cmp"
	"regexp"
	"strings"

	"deps.dev/util/semver"
	strictver "github.com/Masterminds/semver/v3"
	"github.com/Pirikara/Ravel/internal/collectors/apk"
	"github.com/Pirikara/Ravel/internal/collectors/dpkg"
	"github.com/Pirikara/Ravel/internal/collectors/rpm"
	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/upstream"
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

func normalized(eco, name string) coordinate { return coordinate(upstream.Normalize(eco, name)) }

func coordinateFromPURL(raw string) coordinate { return coordinate(upstream.FromPURL(raw)) }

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

func coordinateRepo(k coordinate) string { return upstream.CoordinateRepo(upstream.Coordinate(k)) }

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
