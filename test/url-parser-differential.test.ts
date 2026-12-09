'use strict'

import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import path from 'node:path'
import test from 'node:test'
import {
  buildCuratedCorpus,
  buildUrlDifferentialReport,
  categoryFeature,
  classifyCase,
  compareParserResults,
  generateSeededCorpus,
  parseNodeLegacy,
  parseNodeWhatwg,
  parseWhatwgPackage,
  renderCompactJson,
  renderMarkdown,
  shrinkUrlWitness,
} from '../harnesses/url-parser-differential'
import { runGoUrlBatch, runPythonUrlBatch } from '../lib/url-cross-runtime'

test('seeded URL corpus is deterministic, bounded, and has a strict canonical core', () => {
  const left = generateSeededCorpus(6060, 100)
  const right = generateSeededCorpus(6060, 100)
  assert.deepEqual(left, right)
  assert.notDeepEqual(left, generateSeededCorpus(6061, 100))
  assert.equal(left.length, 100)
  assert.ok(left.some((row) => row.strictCore))
  assert.ok(left.some((row) => !row.strictCore))
  assert.ok(left.every((row) => row.input.length < 200))
  assert.throws(() => generateSeededCorpus(6060, -1), RangeError)
  assert.throws(() => generateSeededCorpus(6060, 10001), RangeError)
  assert.ok(buildCuratedCorpus().every((row) => row.strictCore === (row.category === 'strict-core')))
  assert.throws(() => buildUrlDifferentialReport({ seed: 0, fuzzCount: 0, skipExternalOracles: true }), RangeError)
})

test('parser normalization finds field and status differences without comparing error prose', () => {
  const core = 'https://example.com/a?x=1#f'
  const a = parseNodeWhatwg(core)
  const b = parseNodeLegacy(core)
  const c = parseWhatwgPackage(core)
  assert.equal(a.status, 'ok')
  assert.deepEqual(a, b)
  assert.deepEqual(a, c)
  assert.deepEqual(compareParserResults({ 'node-whatwg': a, 'node-legacy': b, 'whatwg-url': c }), [])
  const ipv6 = 'https://[2001:db8::1]/a'
  const ipv6Whatwg = parseNodeWhatwg(ipv6)
  const ipv6Legacy = parseNodeLegacy(ipv6)
  assert.equal(ipv6Whatwg.status, 'ok')
  if (ipv6Whatwg.status === 'ok') assert.equal(ipv6Whatwg.ast.host, '2001:db8::1')
  assert.deepEqual(ipv6Whatwg, ipv6Legacy)

  const portInput = 'http://example.com:80/a'
  const portDiff = compareParserResults({
    'node-whatwg': parseNodeWhatwg(portInput),
    'node-legacy': parseNodeLegacy(portInput),
    'whatwg-url': parseWhatwgPackage(portInput),
  })
  assert.ok(portDiff.includes('port'))
  assert.equal(classifyCase({ id: 'x', input: portInput, category: 'default-port', strictCore: false, origin: 'curated' }, portDiff, true), 'documented-dialect')
  assert.equal(classifyCase({ id: 'x', input: portInput, category: 'default-port', strictCore: false, origin: 'curated' }, ['path'], true), 'unclassified')

  const strictCase = { id: 'core', input: core, category: 'strict-core' as const, strictCore: true, origin: 'curated' as const }
  assert.equal(classifyCase(strictCase, [], false), 'strict-core-drift', 'unanimous parse failure is not a null result')
  assert.equal(classifyCase(strictCase, [], true), 'strict-core-agreement')
  assert.equal(categoryFeature('https://EXAMPLE.com/a', 'host-case'), true)
  assert.equal(categoryFeature('https://example.com/a', 'host-case'), false)
  assert.equal(categoryFeature('https://example.com/Upper', 'host-case'), false)
  assert.equal(categoryFeature('HTTPS://example.com/a', 'host-case'), false)

  const encodedUser = 'https://user%40x:p%3Aq@example.com/a'
  const userWhatwg = parseNodeWhatwg(encodedUser)
  assert.equal(userWhatwg.status, 'ok')
  if (userWhatwg.status === 'ok') assert.equal(userWhatwg.ast.userinfo, 'user@x:p:q')
  assert.deepEqual(userWhatwg, parseNodeLegacy(encodedUser))
  assert.deepEqual(userWhatwg, parseWhatwgPackage(encodedUser))

  assert.deepEqual(compareParserResults({
    'node-whatwg': { status: 'error', error: 'one runtime message' },
    'node-legacy': { status: 'error', error: 'different runtime message' },
  }), [])
  assert.deepEqual(compareParserResults({
    'node-whatwg': { status: 'error', error: 'bad URL' },
    'node-legacy': b,
  }), ['status'])
})

test('cross-runtime probes report available or unavailable explicitly', () => {
  const input = ['https://example.com/a']
  assert.equal(runPythonUrlBatch(input, { pythonBin: '/definitely/missing-python' }).status, 'unavailable')
  assert.equal(runGoUrlBatch(input, { goBin: '/definitely/missing-go' }).status, 'unavailable')
  const python = runPythonUrlBatch(input)
  if (python.status === 'available') {
    assert.equal(python.results.length, 1)
    assert.deepEqual(python.results[0], parseNodeWhatwg(input[0]))
    const encoded = 'https://user%40x:p%3Aq@example.com/a'
    const encodedResult = runPythonUrlBatch([encoded])
    assert.equal(encodedResult.status, 'available')
    if (encodedResult.status === 'available') {
      assert.deepEqual(encodedResult.results[0], parseNodeWhatwg(encoded))
    }
  } else {
    assert.match(python.reason, /Python/)
  }
  const go = runGoUrlBatch(input)
  if (go.status === 'available') {
    assert.equal(go.results.length, 1)
    assert.deepEqual(go.results[0], parseNodeWhatwg(input[0]))
  } else {
    assert.match(go.reason, /Go/)
  }
})

test('live report preserves a zero-drift strict core and coherent taxonomy', () => {
  const report = buildUrlDifferentialReport({ seed: 6060, fuzzCount: 80, skipExternalOracles: true })
  assert.equal(report.totals.totalCases, 111)
  assert.equal(report.cases.length, report.totals.totalCases)
  assert.equal(report.totals.curatedCases + report.totals.fuzzedCases, report.totals.totalCases)
  assert.equal(report.totals.strictCoreCases + report.totals.outsideCoreCases, report.totals.totalCases)
  assert.equal(Object.values(report.totals.classificationCounts).reduce((a, b) => a + b, 0), report.totals.totalCases)
  assert.equal(report.totals.strictCoreDrifts, 0)
  assert.equal(report.totals.strictCoreAgreements, report.totals.strictCoreCases)
  assert.equal(report.totals.unclassifiedCases, report.cases.filter((row) => row.classification === 'unclassified').length)
  const classifications = Object.fromEntries(Object.keys(report.totals.classificationCounts).map((key) => [key, 0])) as Record<string, number>
  const categories = Object.fromEntries(Object.keys(report.totals.categoryCounts).map((key) => [key, 0])) as Record<string, number>
  const fields = Object.fromEntries(Object.keys(report.fieldParity).map((key) => [key, { strictCoreDifferences: 0, outsideCoreDifferences: 0 }])) as Record<string, { strictCoreDifferences: number; outsideCoreDifferences: number }>
  for (const row of report.cases) {
    classifications[row.classification]++
    categories[row.category]++
    for (const field of row.differentFields) {
      fields[field][row.strictCore ? 'strictCoreDifferences' : 'outsideCoreDifferences']++
    }
    if (row.strictCore) {
      const available = Object.values(row.results).filter((result) => result.status !== 'unavailable')
      assert.equal(row.classification === 'strict-core-agreement',
        available.every((result) => result.status === 'ok') && row.differentFields.length === 0)
    }
    if (row.classification === 'out-of-core-agreement') assert.deepEqual(row.differentFields, [])
    if (row.classification === 'documented-dialect' || row.classification === 'unclassified') {
      assert.ok(row.differentFields.length > 0)
    }
  }
  assert.deepEqual(report.totals.classificationCounts, classifications)
  assert.deepEqual(report.totals.categoryCounts, categories)
  assert.deepEqual(report.fieldParity, fields)
  assert.equal(report.totals.strictCoreCases, report.cases.filter((row) => row.strictCore).length)
  assert.equal(report.totals.strictCoreAgreements, classifications['strict-core-agreement'])
  assert.equal(report.totals.strictCoreDrifts, classifications['strict-core-drift'])
  assert.equal(report.nullResults.strictCore.agreements, report.totals.strictCoreAgreements)
  assert.equal(report.nullResults.strictCore.checked, report.totals.strictCoreCases)
  assert.equal(report.totals.parserEvaluations,
    report.totals.totalCases * Object.values(report.provenance.parsers).filter((parser) => parser.status === 'available').length)
  assert.equal(report.provenance.parsers['python-urllib'].status, 'unavailable')
  assert.equal(report.provenance.parsers['go-neturl'].status, 'unavailable')
  assert.equal(report.totals.parserEvaluations, report.totals.totalCases * 3)
  assert.ok(report.cases.some((row) => row.classification === 'documented-dialect'))
  assert.equal(JSON.parse(renderCompactJson(report)).totals.totalCases, report.totals.totalCases)
})

test('reducer preserves a local field disagreement and the source feature', () => {
  const source = 'http://example.com:80/a'
  const reduced = shrinkUrlWitness(source, 'default-port', 'port')
  assert.ok(reduced.reducedInput.length < source.length)
  assert.match(reduced.reducedInput, /^http:\/\/[a-zA-Z0-9.-]+:80/)
  assert.ok(compareParserResults({
    'node-whatwg': parseNodeWhatwg(reduced.reducedInput),
    'node-legacy': parseNodeLegacy(reduced.reducedInput),
    'whatwg-url': parseWhatwgPackage(reduced.reducedInput),
  }).includes('port'))
  const report = buildUrlDifferentialReport({ fuzzCount: 0, skipExternalOracles: true })
  assert.ok(report.reducedWitnesses.every((row) => row.reducedInput.length <= row.sourceInput.length))
})

test('CLI JSON and Markdown render the same live classification counts', () => {
  const script = path.resolve(__dirname, '..', 'harnesses', 'url-parser-differential.js')
  const jsonRun = spawnSync(process.execPath, [script, '--json', '--fuzz-count', '0', '--skip-external-oracles'], { encoding: 'utf8' })
  const mdRun = spawnSync(process.execPath, [script, '--fuzz-count', '0', '--skip-external-oracles'], { encoding: 'utf8' })
  assert.equal(jsonRun.status, 0, jsonRun.stderr)
  assert.equal(mdRun.status, 0, mdRun.stderr)
  const report = JSON.parse(jsonRun.stdout) as ReturnType<typeof buildUrlDifferentialReport>
  assert.equal(mdRun.stdout.trim(), renderMarkdown(report).trim())
  for (const [classification, count] of Object.entries(report.totals.classificationCounts)) {
    assert.ok(mdRun.stdout.includes(`| \`${classification}\` | ${count} |`))
  }
})
