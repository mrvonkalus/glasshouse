'use strict'

import { runYamlAdapters, type ParserBatch, type YamlAdapterOptions, type YamlParserId } from '../lib/yaml-adapters'
import { normalizeYamlValue, typedNodeKey, type TypedNode } from '../lib/yaml-typed-ast'
import { shrinkYamlWitness, type YamlReduction } from '../lib/yaml-shrink'

const { makeRand } = require('../lib/rand') as {
  makeRand: (seed: number) => { int: (n: number) => number; pick: <T>(values: readonly T[]) => T }
}

export type YamlCategory = 'json-baseline' | 'scalar-coercion' | 'merge-key' |
  'duplicate-key' | 'alias' | 'formatting'
export type YamlClassification = 'agreement' | 'baseline-disagreement' |
  'scalar-coercion-drift' | 'merge-key-drift' | 'duplicate-key-drift' |
  'alias-drift' | 'formatting-drift'

export interface YamlCase { id: string; category: YamlCategory; document: string; source: 'curated' | 'seeded' }
export interface YamlCaseResult {
  id: string
  category: YamlCategory
  source: 'curated' | 'seeded'
  document: string
  classification: YamlClassification
  partition: number[]
  decisions: Array<{ parser: YamlParserId; node: TypedNode; error: string | null }>
}
export interface YamlMinimum {
  classification: Exclude<YamlClassification, 'agreement'>
  sourceCaseId: string
  partition: number[]
  reduction: YamlReduction
  decisions: YamlCaseResult['decisions']
}
export interface YamlDifferentialReport {
  name: 'YAML typed-AST cross-runtime differential'
  seed: number
  fuzzCount: number
  provenance: {
    nodeVersion: string
    platform: string
    parsers: Array<Pick<ParserBatch, 'id' | 'version' | 'runtimeVersion' | 'status' | 'reason'>>
  }
  normalization: 'typed-ast-v1'
  totals: {
    curatedCases: number
    seededCases: number
    totalCases: number
    availableParsers: number
    baselineCases: number
    baselineMismatches: number
    classifications: Record<YamlClassification, number>
  }
  nullResults: { strictJsonSubsetAgreement: number; strictJsonSubsetChecked: number }
  cases: YamlCaseResult[]
  minima: YamlMinimum[]
  limits: string[]
}

export interface BuildYamlReportOptions extends YamlAdapterOptions {
  seed?: number
  fuzzCount?: number
  shrink?: boolean
}

export const DEFAULT_YAML_SEED = 20261208
export const DEFAULT_YAML_FUZZ_COUNT = 144

const CURATED_CASES: YamlCase[] = [
  { id: 'json-null', category: 'json-baseline', document: 'null', source: 'curated' },
  { id: 'json-boolean', category: 'json-baseline', document: 'true', source: 'curated' },
  { id: 'json-int', category: 'json-baseline', document: '42', source: 'curated' },
  { id: 'json-negative', category: 'json-baseline', document: '-23', source: 'curated' },
  { id: 'json-float', category: 'json-baseline', document: '3.5', source: 'curated' },
  { id: 'json-string', category: 'json-baseline', document: '"hello"', source: 'curated' },
  { id: 'json-sequence', category: 'json-baseline', document: '[1, false, null, "x"]', source: 'curated' },
  { id: 'json-mapping', category: 'json-baseline', document: '{"a": 1, "b": [false, "x"]}', source: 'curated' },
  { id: 'json-nested', category: 'json-baseline', document: '{"outer": {"n": 3.5, "s": "yes"}}', source: 'curated' },
  { id: 'json-unicode-key-order', category: 'json-baseline', document: JSON.stringify({ '\uE000': 2, '😀': 1 }), source: 'curated' },
  { id: 'coerce-no', category: 'scalar-coercion', document: 'flag: no', source: 'curated' },
  { id: 'coerce-off', category: 'scalar-coercion', document: 'flag: off', source: 'curated' },
  { id: 'coerce-yes', category: 'scalar-coercion', document: 'flag: yes', source: 'curated' },
  { id: 'coerce-leading-zero', category: 'scalar-coercion', document: 'value: 010', source: 'curated' },
  { id: 'coerce-o-prefix', category: 'scalar-coercion', document: 'value: 0o10', source: 'curated' },
  { id: 'coerce-sexagesimal', category: 'scalar-coercion', document: 'value: 1:20', source: 'curated' },
  { id: 'coerce-underscore', category: 'scalar-coercion', document: 'value: 1_000', source: 'curated' },
  { id: 'coerce-nan', category: 'scalar-coercion', document: 'value: .nan', source: 'curated' },
  { id: 'merge-basic', category: 'merge-key', document: 'defaults: &base {a: 1, b: 2}\nout: {<<: *base, b: 3}', source: 'curated' },
  { id: 'merge-sequence', category: 'merge-key', document: 'a: &a {x: 1}\nb: &b {x: 2, y: 3}\nout: {<<: [*a, *b]}', source: 'curated' },
  { id: 'duplicate-top', category: 'duplicate-key', document: 'a: 1\na: 2', source: 'curated' },
  { id: 'duplicate-flow', category: 'duplicate-key', document: '{a: 1, a: 2}', source: 'curated' },
  { id: 'alias-basic', category: 'alias', document: 'first: &item {x: 1}\nsecond: *item', source: 'curated' },
  { id: 'alias-shadow', category: 'alias', document: 'first: &item 1\nsecond: &item 2\nthird: *item', source: 'curated' },
  { id: 'format-literal', category: 'formatting', document: 'text: |-\n  hello\n  world\n', source: 'curated' },
  { id: 'format-folded', category: 'formatting', document: 'text: >+\n  hello\n  world\n', source: 'curated' },
  { id: 'format-bom', category: 'formatting', document: '\uFEFFvalue: true', source: 'curated' },
  { id: 'format-tab', category: 'formatting', document: 'value:\tno', source: 'curated' },
]

export function buildYamlCorpus(seed = DEFAULT_YAML_SEED, fuzzCount = DEFAULT_YAML_FUZZ_COUNT): YamlCase[] {
  if (!Number.isInteger(fuzzCount) || fuzzCount < 0 || fuzzCount > 900) throw new RangeError('fuzzCount must be 0..900')
  const rand = makeRand(seed)
  const cases = [...CURATED_CASES]
  for (let i = 0; i < fuzzCount; i++) {
    const key = rand.pick(['flag', 'setting', 'x', 'mode'])
    const a = rand.int(10)
    const b = rand.int(10)
    const family = i % 6
    const generated: Pick<YamlCase, 'category' | 'document'> = family === 0
      ? { category: 'json-baseline', document: JSON.stringify({
        [key]: [a, b % 2 === 0, null, rand.pick(['yes', '010', 'plain']), a + 0.5],
      }) }
      : family === 1
        ? { category: 'scalar-coercion', document: `${key}: ${rand.pick(['no', 'off', 'yes', '010', '0o10', '1:20', '1_000'])}` }
        : family === 2
          ? { category: 'merge-key', document: `base: &base {x: ${a}, y: ${b}}\nout: {<<: *base, x: ${b}}` }
          : family === 3
            ? { category: 'duplicate-key', document: `${key}: ${a}\n${key}: ${b}` }
            : family === 4
              ? { category: 'alias', document: `first: &item ${a}\nsecond: &item ${b}\nref: *item` }
              : { category: 'formatting', document: `${key}: |${rand.pick(['-', '+', ''])}\n  line${a}\n  line${b}\n` }
    cases.push({ id: `seeded-${String(i).padStart(3, '0')}`, ...generated, source: 'seeded' })
  }
  return cases
}

function partitionFor(nodes: TypedNode[]): number[] {
  const groups = new Map<string, number>()
  return nodes.map(node => {
    const key = typedNodeKey(node)
    if (!groups.has(key)) groups.set(key, groups.size)
    return groups.get(key)!
  })
}

function classify(category: YamlCategory, partition: number[], baselineMismatch = false): YamlClassification {
  if (category === 'json-baseline') return baselineMismatch ? 'baseline-disagreement' : 'agreement'
  if (new Set(partition).size <= 1) return 'agreement'
  switch (category) {
    case 'scalar-coercion': return 'scalar-coercion-drift'
    case 'merge-key': return 'merge-key-drift'
    case 'duplicate-key': return 'duplicate-key-drift'
    case 'alias': return 'alias-drift'
    case 'formatting': return 'formatting-drift'
  }
}

function preservesSurface(document: string, category: YamlCategory): boolean {
  switch (category) {
    case 'json-baseline': return false
    case 'scalar-coercion': return /(?:^|[:\s])(?:no|off|yes|010|0o10|1:20|1_000|\.nan)(?:$|\s)/m.test(document)
    case 'merge-key': return document.includes('<<:') && document.includes('*')
    case 'duplicate-key': {
      const keys = [...document.matchAll(/^\s*([^\s:#]+):/gm)].map(match => match[1])
      return keys.length > new Set(keys).size || /\{\s*([^:]+):[^,]+,\s*\1:/.test(document)
    }
    case 'alias': return document.includes('&') && document.includes('*')
    case 'formatting': return /\||>|\uFEFF|\t/.test(document)
  }
}

function caseResult(row: YamlCase, batches: ParserBatch[], index: number): YamlCaseResult {
  const decisions = batches.filter(batch => batch.status === 'available').map(batch => ({
    parser: batch.id, node: batch.results![index].node, error: batch.results![index].error,
  }))
  const partition = partitionFor(decisions.map(decision => decision.node))
  const baselineMismatch = row.category === 'json-baseline' && decisions.some(decision =>
    typedNodeKey(decision.node) !== typedNodeKey(normalizeYamlValue(JSON.parse(row.document))))
  return { ...row, classification: classify(row.category, partition, baselineMismatch), partition, decisions }
}

const ALL_CLASSIFICATIONS: YamlClassification[] = [
  'agreement', 'baseline-disagreement', 'scalar-coercion-drift',
  'merge-key-drift', 'duplicate-key-drift', 'alias-drift', 'formatting-drift',
]

export function buildYamlDifferentialReport(options: BuildYamlReportOptions = {}): YamlDifferentialReport {
  const seed = options.seed ?? DEFAULT_YAML_SEED
  const fuzzCount = options.fuzzCount ?? DEFAULT_YAML_FUZZ_COUNT
  const corpus = buildYamlCorpus(seed, fuzzCount)
  const batches = runYamlAdapters(corpus.map(row => row.document), options)
  const rows = corpus.map((row, index) => caseResult(row, batches, index))
  const classifications = Object.fromEntries(ALL_CLASSIFICATIONS.map(id => [id, 0])) as Record<YamlClassification, number>
  for (const row of rows) classifications[row.classification]++
  const baselineMismatches = rows.filter(row => row.classification === 'baseline-disagreement').length

  const minima: YamlMinimum[] = []
  if (options.shrink !== false) {
    for (const classification of ALL_CLASSIFICATIONS.filter(id => id !== 'agreement')) {
      const source = rows.find(row => row.classification === classification)
      if (!source) continue
      const target = source.partition.join(',')
      const cache = new Map<string, { partition: number[]; decisions: YamlCaseResult['decisions'] }>()
      const evaluate = (documents: string[]) => {
        const unknown = documents.filter(document => !cache.has(document))
        if (unknown.length > 0) {
          const candidateBatches = runYamlAdapters(unknown, options)
          for (let i = 0; i < unknown.length; i++) {
            const decisions = candidateBatches.filter(batch => batch.status === 'available').map(batch => ({
              parser: batch.id, node: batch.results![i].node, error: batch.results![i].error,
            }))
            cache.set(unknown[i], { partition: partitionFor(decisions.map(decision => decision.node)), decisions })
          }
        }
        return documents.map(document => cache.get(document)!)
      }
      const reduction = shrinkYamlWitness(source.document, documents => {
        const outcomes = evaluate(documents)
        return documents.map((document, i) =>
          preservesSurface(document, source.category) && outcomes[i].partition.join(',') === target)
      })
      const final = evaluate([reduction.witness])[0]
      minima.push({ classification, sourceCaseId: source.id, partition: final.partition,
        reduction, decisions: final.decisions })
    }
  }

  const baselineCases = rows.filter(row => row.category === 'json-baseline').length
  return {
    name: 'YAML typed-AST cross-runtime differential', seed, fuzzCount,
    provenance: {
      nodeVersion: process.version, platform: process.platform,
      parsers: batches.map(({ id, version, runtimeVersion, status, reason }) =>
        ({ id, version, runtimeVersion, status, reason })),
    },
    normalization: 'typed-ast-v1',
    totals: {
      curatedCases: corpus.filter(row => row.source === 'curated').length,
      seededCases: corpus.filter(row => row.source === 'seeded').length,
      totalCases: corpus.length, availableParsers: batches.filter(batch => batch.status === 'available').length,
      baselineCases, baselineMismatches, classifications,
    },
    nullResults: { strictJsonSubsetAgreement: baselineCases - baselineMismatches,
      strictJsonSubsetChecked: baselineCases },
    cases: rows, minima,
    limits: [
      'Agreement is measured over this deterministic corpus and available parser versions only.',
      'Parser errors are normalized to one error class; raw first-line messages remain in each decision.',
      'Mapping keys are limited to strings and numeric values are normalized from each parser API.',
      'A YAML drift class names the tested surface; it is not a correctness or security verdict.',
      'Reducer minimality is relative to the documented candidate neighborhood.',
    ],
  }
}

function md(value: string): string {
  return `\`${value.replaceAll('|', '\\|').replaceAll('`', '\\`').replaceAll('\n', '\\n')}\``
}

export function renderYamlMarkdown(report: YamlDifferentialReport): string {
  const lines = [
    '# YAML typed-AST cross-runtime differential', '',
    `- **Seed:** ${report.seed}`,
    `- **Cases:** ${report.totals.totalCases} (${report.totals.curatedCases} curated + ${report.totals.seededCases} seeded)`,
    `- **Available parsers:** ${report.totals.availableParsers}/5`,
    `- **Strict JSON subset baseline:** ${report.nullResults.strictJsonSubsetAgreement}/${report.nullResults.strictJsonSubsetChecked} agree with JSON.parse typed AST`,
    '', '## Parser provenance', '',
    '| Parser | Status | Version | Runtime | Reason |', '|---|---|---|---|---|',
    ...report.provenance.parsers.map(parser =>
      `| ${md(parser.id)} | ${parser.status} | ${parser.version ?? '—'} | ${parser.runtimeVersion ?? '—'} | ${parser.reason ? md(parser.reason) : '—'} |`),
    '', '## Classification', '',
    '| Class | Cases |', '|---|---:|',
    ...ALL_CLASSIFICATIONS.map(id => `| ${md(id)} | ${report.totals.classifications[id]} |`),
    '', '## Reduced witnesses', '',
    '| Class | Input | Reduced input | Partition | 1-minimal |', '|---|---|---|---|---|',
    ...report.minima.map(min =>
      `| ${md(min.classification)} | ${md(min.reduction.source)} | ${md(min.reduction.witness)} | ${md(min.partition.join(','))} | ${min.reduction.oneMinimal} |`),
    '', '## Limits', '',
    ...report.limits.map(limit => `- ${limit}`),
  ]
  return lines.join('\n')
}

export function renderYamlJson(report: YamlDifferentialReport): string {
  return JSON.stringify(report)
}

function main(): void {
  const args = process.argv.slice(2)
  const value = (name: string): string | undefined => {
    const index = args.indexOf(name)
    return index >= 0 ? args[index + 1] : undefined
  }
  const seed = value('--seed') === undefined ? DEFAULT_YAML_SEED : Number(value('--seed'))
  const fuzzCount = value('--fuzz-count') === undefined ? DEFAULT_YAML_FUZZ_COUNT : Number(value('--fuzz-count'))
  if (!Number.isInteger(seed) || !Number.isInteger(fuzzCount)) throw new Error('seed and fuzz-count must be integers')
  const report = buildYamlDifferentialReport({ seed, fuzzCount, skipExternal: args.includes('--skip-external') })
  process.stdout.write(`${args.includes('--json') ? renderYamlJson(report) : renderYamlMarkdown(report)}\n`)
}

if (require.main === module) main()
