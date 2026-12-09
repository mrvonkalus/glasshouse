import assert from 'node:assert/strict'
import test from 'node:test'
import {
  buildYamlCorpus,
  buildYamlDifferentialReport,
  renderYamlJson,
  renderYamlMarkdown,
} from '../harnesses/yaml-differential'
import { runYamlAdapters } from '../lib/yaml-adapters'
import { compareUnicodeScalarStrings, normalizeYamlValue, typedNodeKey } from '../lib/yaml-typed-ast'
import { yamlShrinkCandidates } from '../lib/yaml-shrink'

test('typed AST preserves scalar types and sorts mapping keys', () => {
  const node = normalizeYamlValue({ z: true, a: [null, 1, 1.5, '1'] })
  assert.equal(node.kind, 'mapping')
  if (node.kind === 'mapping') {
    assert.deepEqual(node.entries.map(([key]) => key), ['a', 'z'])
    assert.deepEqual(node.entries[0][1], { kind: 'sequence', items: [
      { kind: 'null' }, { kind: 'integer', value: '1' },
      { kind: 'float', value: '1.5' }, { kind: 'string', value: '1' },
    ] })
  }
  assert.notEqual(typedNodeKey({ kind: 'string', value: '1' }), typedNodeKey({ kind: 'integer', value: '1' }))
  const loop: unknown[] = []
  loop.push(loop)
  assert.equal(normalizeYamlValue(loop).kind, 'sequence')
  assert.deepEqual(normalizeYamlValue(loop), { kind: 'sequence', items: [{ kind: 'error', code: 'cycle' }] })
  assert.ok(compareUnicodeScalarStrings('\uE000', '😀') < 0)
  const unicodeKeys = normalizeYamlValue({ '\uE000': 2, '😀': 1 })
  assert.equal(unicodeKeys.kind, 'mapping')
  if (unicodeKeys.kind === 'mapping') {
    assert.deepEqual(unicodeKeys.entries.map(([key]) => key), ['\uE000', '😀'])
  }
})

test('valid JSON keys on opposite sides of UTF-16 ordering agree across available runtimes', () => {
  const document = JSON.stringify({ '\uE000': 2, '😀': 1 })
  const expected = typedNodeKey(normalizeYamlValue(JSON.parse(document)))
  for (const batch of runYamlAdapters([document])) {
    if (batch.status === 'available') {
      assert.equal(typedNodeKey(batch.results![0].node), expected, batch.id)
    }
  }
})

test('seeded corpus is deterministic and baseline documents are strict JSON', () => {
  assert.deepEqual(buildYamlCorpus(1, 15), buildYamlCorpus(1, 15))
  assert.notDeepEqual(buildYamlCorpus(1, 15), buildYamlCorpus(2, 15))
  for (const row of buildYamlCorpus(1, 30).filter(row => row.category === 'json-baseline')) {
    assert.doesNotThrow(() => JSON.parse(row.document), row.id)
  }
})

test('external availability is explicit and the two JS parsers exercise merge behavior', () => {
  const batches = runYamlAdapters(['base: &base {x: 1}\nout: {<<: *base}'], { skipExternal: true })
  assert.deepEqual(batches.map(batch => batch.status), [
    'available', 'available', 'unavailable', 'unavailable', 'unavailable',
  ])
  assert.notEqual(typedNodeKey(batches[0].results![0].node), typedNodeKey(batches[1].results![0].node))
})

test('JSON subset null baseline and disagreement classifications derive from live parser results', () => {
  const report = buildYamlDifferentialReport({ seed: 100, fuzzCount: 10 })
  assert.equal(report.totals.totalCases, report.cases.length)
  assert.equal(report.totals.baselineMismatches, 0)
  assert.equal(report.nullResults.strictJsonSubsetAgreement, report.nullResults.strictJsonSubsetChecked)
  assert.equal(Object.values(report.totals.classifications).reduce((a, b) => a + b, 0), report.totals.totalCases)
  assert.equal(report.totals.classifications['baseline-disagreement'], 0)
  for (const row of report.cases) {
    const groups = new Set(row.partition)
    assert.equal(row.classification === 'agreement', groups.size === 1, row.id)
    assert.equal(row.decisions.length, report.totals.availableParsers, row.id)
  }
  const py = report.provenance.parsers.find(parser => parser.id === 'pyyaml')
  if (py?.status === 'available') {
    assert.equal(report.cases.find(row => row.id === 'coerce-no')?.classification, 'scalar-coercion-drift')
    assert.equal(report.cases.find(row => row.id === 'duplicate-top')?.classification, 'duplicate-key-drift')
  }
  assert.ok(report.totals.classifications['merge-key-drift'] > 0)
})

test('each minimum retains its parser partition and is minimal in reducer neighborhood', () => {
  const report = buildYamlDifferentialReport({ fuzzCount: 0, skipExternal: true })
  assert.ok(report.minima.length > 0)
  for (const minimum of report.minima) {
    assert.equal(minimum.reduction.oneMinimal, true)
    assert.equal(minimum.reduction.minimalityScope, 'candidate-neighborhood')
    assert.deepEqual(minimum.partition, (() => {
      const groups = new Map<string, number>()
      return minimum.decisions.map(decision => {
        const key = typedNodeKey(decision.node)
        if (!groups.has(key)) groups.set(key, groups.size)
        return groups.get(key)!
      })
    })())
    assert.ok(yamlShrinkCandidates(minimum.reduction.witness).every(
      candidate => candidate.length < minimum.reduction.witness.length
    ))
  }
})

test('JSON and Markdown reports show every live classification count', () => {
  const report = buildYamlDifferentialReport({ fuzzCount: 0, skipExternal: true, shrink: false })
  assert.deepEqual(JSON.parse(renderYamlJson(report)), report)
  const markdown = renderYamlMarkdown(report)
  for (const [classification, count] of Object.entries(report.totals.classifications)) {
    assert.ok(markdown.includes(`| \`${classification}\` | ${count} |`), classification)
  }
  assert.ok(markdown.includes(`${report.nullResults.strictJsonSubsetAgreement}/${report.nullResults.strictJsonSubsetChecked}`))
})
