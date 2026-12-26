# OCI lock correlation v1 (draft)

This profile checks whether declarations were attached to observed packages in
a pinned Linux OCI layout. It requires the layout identity, tar inventory and
final filesystem contracts. A separate adapter reads only surviving regular
files from the measured layer spans. It does not run package managers.

## Accepted inputs

Use small, dedicated layouts with directories and only these metadata files.
Use plain ASCII paths, simple names and numeric three-part versions.

- npm package-lock.json or npm-shrinkwrap.json, v2/v3 packages maps with an
  empty root entry. Use literal node_modules placements, optional HTTPS
  resolved URLs and SHA-256 integrity. Exact sibling dependencies require
  one lock at that scope. Installed package.json contains name, version and
  optionally _resolved. No aliases, links, workspace records or hoisting.
- requirements.txt with one exact pin per line and minimal dist-info/METADATA
  under site-packages. Compare names after lowercasing and collapsing runs of
  hyphens, dots and underscores. No markers, extras or URL references.
- Gemfile.lock with one GEM remote, one ruby-platform gem and a matching
  dependency declaration. Installed gemspecs are literal stubs in versioned
  gems directories. No evaluation of Ruby code.

At least one lock must survive. Other files and unsupported shapes are outside
the profile. Limits are 1 MiB total metadata, 256 files, 256 declarations,
256 observations, 256 links and 8 MiB each for the document and normalized
exchange. Exceeding a resource bound is inconclusive.

## Conditional guarantee

Given the adapter's observations, pins, links and candidate projection,
the checker compares multisets, including multiplicity. Every observation must
have its own installed membership and original evidence. A pin alone cannot
create a package. Match ecosystem, normalized name and explicit placement
first. Prefer the deepest ancestor, counting root above global fallback.
Python and Ruby allow fallback only for one lock scope in that ecosystem
and one installation group for the coordinate. A nearer declaration blocks
a farther one even when its version or recorded source contradicts the install.

At the nearest scope require exact versions and compatible known URLs. Reject
ambiguous attachment when eligible signatures or sources disagree. Use the
lexically first file for equivalent records. Bind evidence to the layer blob,
file path, content digest, collector, method and pointer or line. Preserve
recorded URLs. A lock-only source must be marked correlated_from_lockfile.
Lock integrity distinguishes artifacts but cannot certify installed bytes.
Only uniquely mapped sibling endpoints can contribute a depends_on edge,
always marked lockfile_installation=unverified.

A verified lock-correlation claim is conditional on the trusted Python
metadata readers, normalization, evidence and SBOM projection, and the
normalized JSON bridge. These steps are outside the Lean proof. A correlation
does not establish that an installer used a lock or downloaded an artifact.
PURLs, licenses, general dependency resolution, complete image inventory
and the other installed-package and lock formats are outside this claim.
