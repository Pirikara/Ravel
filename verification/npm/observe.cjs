// Replay the frozen observations with npm alone. Never import Ravel or the oracle.
const assert = require('node:assert/strict')
const { execFileSync } = require('node:child_process')
const { createHash } = require('node:crypto')
const fs = require('node:fs')
const { createRequire } = require('node:module')
const os = require('node:os')
const path = require('node:path')
const expected = require('./fixtures/npm12.json')
const cli = path.resolve(process.argv[2], 'bin/npm-cli.js')
const fromNpm = createRequire(cli)
const Arborist = fromNpm('@npmcli/arborist')
const npa = fromNpm('npm-package-arg')

async function observe(raw, placements, graph) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npm-observe-'))
  try {
    const lock = path.join(dir, 'package-lock.json')
    fs.writeFileSync(lock, raw)
    const tree = await new Arborist({ path: dir, offline: true, ignoreScripts: true }).loadVirtual()
    const rows = Array.from(tree.inventory.values()).filter(n => !n.isRoot)
      .map(n => [n.location, n.package.name, n.version])
    rows.sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
    if (graph) {
      const edges = []
      const unmatched = []
      for (const node of tree.inventory.values()) {
        for (const edge of node.edgesOut.values()) {
          if (edge.type === 'workspace') continue
          if (edge.valid && edge.to) edges.push([node.location, edge.type, edge.to.target.location])
          else unmatched.push([node.location, edge.name, edge.error])
        }
      }
      assert.deepEqual(edges.sort(), [...graph.edges].sort(), graph.id)
      assert.deepEqual(unmatched.sort(), [...(graph.unmatched || [])].sort(), graph.id)
    } else {
      assert.deepEqual(rows, placements)
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
}

function rewrite(seed, version) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npm-rewrite-'))
  try {
    const lock = path.join(dir, 'package-lock.json')
    fs.writeFileSync(lock, seed)
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify(JSON.parse(seed).packages['']))
    execFileSync(process.execPath, [cli, 'install', '--offline', '--package-lock-only',
      '--ignore-scripts', '--no-fund', '--no-audit', '--loglevel=error',
      '--lockfile-version=' + version, '--cache', path.join(dir, 'cache')], { cwd: dir })
    return fs.readFileSync(lock)
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
}

async function main() {
  assert.equal(fromNpm('../package.json').version, expected.npm)
  assert.equal(fromNpm('@npmcli/arborist/package.json').version, expected.arborist)
  assert.equal(fromNpm('npm-package-arg/package.json').version, expected.npmPackageArg)
  assert.equal(expected.inventories.length, 2)
  assert.equal(Object.keys(expected.selectors).length, 15)
  const files = expected.inventories.flatMap(group => Object.keys(group.locks))
  assert.equal(new Set(files).size, 4)
  let locksChecked = 0
  for (const {locks, placements} of expected.inventories) {
    assert.equal(Object.keys(locks).length, 2)
    const inputs = new Map()
    for (const [file, digest] of Object.entries(locks)) {
      const raw = fs.readFileSync(path.resolve(__dirname, 'fixtures', file))
      assert.equal(createHash('sha256').update(raw).digest('hex'), digest, file)
      const doc = JSON.parse(raw)
      inputs.set(doc.lockfileVersion, raw)
      await observe(raw, placements)
      if (doc.lockfileVersion === 2) {
        doc.dependencies = { phantom: { version: '9.9.9' } }
        await observe(JSON.stringify(doc), placements)
      }
      locksChecked++
    }
    assert.deepEqual([...inputs.keys()].sort(), [2, 3])
    for (const version of [2, 3]) {
      assert.deepEqual(rewrite(inputs.get(3), version), inputs.get(version))
    }
  }
  const graphs = require('./fixtures/graphs.json')
  assert.equal(graphs.length, 8)
  assert.equal(new Set(graphs.map(graph => graph.id)).size, graphs.length)
  for (const graph of graphs) {
    for (const lockfileVersion of [2, 3]) {
      await observe(JSON.stringify({ lockfileVersion, packages: graph.packages }), null, graph)
    }
  }
  console.log(`Arborist dependency targets, types, and unresolved reasons matched for ${graphs.length * 2} synthetic lockfiles.`)
  for (const [selector, type] of Object.entries(expected.selectors)) {
    assert.equal(npa.resolve('app', selector).type, type, selector)
  }
  console.log(`npm ${expected.npm}: matched ${locksChecked} lockfile round trips and package placements, ` +
    `and ${Object.keys(expected.selectors).length} dependency selector classifications.`)
}
main().catch(err => { console.error(err); process.exitCode = 1 })
