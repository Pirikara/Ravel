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

async function observe(raw, placements) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npm-observe-'))
  try {
    const lock = path.join(dir, 'package-lock.json')
    fs.writeFileSync(lock, raw)
    const tree = await new Arborist({ path: dir, offline: true, ignoreScripts: true }).loadVirtual()
    const rows = Array.from(tree.inventory.values()).filter(n => !n.isRoot)
      .map(n => [n.location, n.package.name, n.version])
    rows.sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
    assert.deepEqual(rows, placements)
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
  for (const [selector, type] of Object.entries(expected.selectors)) {
    assert.equal(npa.resolve('app', selector).type, type, selector)
  }
  console.log('npm ' + expected.npm + ' でロック ' + locksChecked +
    ' 件の再出力・配置と、依存指定 ' + Object.keys(expected.selectors).length + ' 件の分類が一致。')
}
main().catch(err => { console.error(err); process.exitCode = 1 })
