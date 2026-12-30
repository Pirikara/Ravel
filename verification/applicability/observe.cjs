// Observe virtual placements independently of both Ravel and the profile checker.
const { createRequire } = require('node:module')
const path = require('node:path')
const assert = require('node:assert/strict')
const expected = require('../npm/fixtures/npm12.json')
const fromNpm = createRequire(path.resolve(process.argv[2], 'bin/npm-cli.js'))
const Arborist = fromNpm('@npmcli/arborist')
const npm = fromNpm('../package.json').version
const arborist = fromNpm('@npmcli/arborist/package.json').version
assert.equal(npm, expected.npm)
assert.equal(arborist, expected.arborist)
assert.equal(fromNpm('npm-package-arg/package.json').version, expected.npmPackageArg)

async function main() {
  const graph = process.argv[3] === '--graph'
  const tree = await new Arborist({path: process.cwd(), offline: true, ignoreScripts: true}).loadVirtual()
  const rows = []
  for (const node of tree.inventory.values()) {
    if (node.isRoot || node.isLink) continue
    // Local link targets can be named without a package version. Keep
    // Arborist's empty version in graph observations. Inventory-only
    // comparisons retain their existing version requirement.
    const versionlessLink = graph && node.linksIn.size && node.version === ''
    assert(node.location && node.package.name && (node.version || versionlessLink),
      'incomplete virtual placement')
    rows.push([node.location, node.package.name, node.version])
  }
  const result = {node: process.version, npm, arborist, rows}
  if (graph) {
    result.edges = []
    result.unmatched = []
    for (const node of tree.inventory.values()) {
      if (node.isLink) continue
      for (const edge of node.edgesOut.values()) {
        if (edge.type === 'workspace') continue
        if (edge.valid && edge.to) {
          result.edges.push([node.location, edge.type, edge.to.target.location])
        } else {
          result.unmatched.push([node.location, edge.type, edge.name, edge.error])
        }
      }
    }
  }
  console.log(JSON.stringify(result))
}

main().catch(err => { console.error(err); process.exitCode = 1 })
