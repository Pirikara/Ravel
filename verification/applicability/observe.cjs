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
  const tree = await new Arborist({path: process.cwd(), offline: true, ignoreScripts: true}).loadVirtual()
  const rows = []
  for (const node of tree.inventory.values()) {
    if (node.isRoot || node.isLink) continue
    assert(node.location && node.package.name && node.version, 'incomplete virtual placement')
    rows.push([node.location, node.package.name, node.version])
  }
  console.log(JSON.stringify({node: process.version, npm, arborist, rows}))
}

main().catch(err => { console.error(err); process.exitCode = 1 })
