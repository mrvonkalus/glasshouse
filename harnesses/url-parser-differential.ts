'use strict'

// URL parser AST differential. The strict core is a deliberately narrow,
// canonical ASCII HTTP(S) subset; outside it, differences are observations of
// distinct WHATWG/RFC/legacy contracts, not defect claims.
import { parse as legacyParse } from 'node:url'
import {
  runGoUrlBatch,
  runPythonUrlBatch,
  type ParserResult,
  type ProbeOptions,
  type UrlAst,
} from '../lib/url-cross-runtime'

const { URL: WhatwgPackageURL } = require('whatwg-url') as { URL: new (input: string) => URL }

const { makeRand } = require('../lib/rand') as {
  makeRand: (seed: number) => { int: (n: number) => number; pick: <T>(items: readonly T[]) => T }
}

export const DEFAULT_SEED = 6060
export const DEFAULT_FUZZ_COUNT = 500
export const PARSER_IDS = [
  'node-whatwg', 'node-legacy', 'whatwg-url', 'python-urllib', 'go-neturl',
] as const
export const AST_FIELDS = [
  'scheme', 'userinfo', 'host', 'port', 'path', 'query', 'fragment',
] as const
export type ParserId = (typeof PARSER_IDS)[number]
export type AstField = (typeof AST_FIELDS)[number]
export type DifferenceField = AstField | 'status'
export type CaseCategory =
  | 'strict-core' | 'host-case' | 'default-port' | 'dot-segments'
  | 'percent-encoding' | 'backslash' | 'userinfo' | 'empty-delimiter'
  | 'ipv6-authority' | 'unicode-host' | 'opaque-scheme'
  | 'relative-reference' | 'malformed' | 'empty-path'
export type Classification =
  | 'strict-core-agreement' | 'strict-core-drift'
  | 'out-of-core-agreement' | 'documented-dialect' | 'unclassified'

export interface CorpusCase {
  id: string
  input: string
  category: CaseCategory
  origin: 'curated' | 'fuzzed'
  strictCore: boolean
}

export interface CaseEvaluation extends CorpusCase {
  classification: Classification
  differentFields: DifferenceField[]
  results: Record<ParserId, ParserResult | { status: 'unavailable' }>
}

export interface ReducedWitness {
  sourceId: string
  category: CaseCategory
  sourceInput: string
  reducedInput: string
  preservedField: DifferenceField
  candidatesTested: number
  steps: number
  localParsers: ['node-whatwg', 'node-legacy', 'whatwg-url']
}

export interface UrlDifferentialReport {
  schemaVersion: 1
  name: string
  seed: number
  fuzzCount: number
  contract: {
    strictCore: string
    normalization: string
    comparison: string
  }
  provenance: {
    nodeVersion: string
    platform: string
    parsers: Record<ParserId, { status: 'available' | 'unavailable'; version: string | null; reason: string | null }>
  }
  totals: {
    curatedCases: number
    fuzzedCases: number
    totalCases: number
    parserEvaluations: number
    strictCoreCases: number
    strictCoreAgreements: number
    strictCoreDrifts: number
    outsideCoreCases: number
    documentedDialectCases: number
    outsideCoreAgreements: number
    unclassifiedCases: number
    categoryCounts: Record<CaseCategory, number>
    classificationCounts: Record<Classification, number>
  }
  fieldParity: Record<DifferenceField, { strictCoreDifferences: number; outsideCoreDifferences: number }>
  cases: CaseEvaluation[]
  reducedWitnesses: ReducedWitness[]
  nullResults: {
    strictCore: { checked: number; agreements: number; availableParsers: ParserId[] }
    outsideCoreAgreement: { checked: number; agreements: number }
  }
  limits: string[]
}

export interface BuildOptions extends ProbeOptions {
  seed?: number
  fuzzCount?: number
  skipExternalOracles?: boolean
}

const CATEGORIES: CaseCategory[] = [
  'strict-core', 'host-case', 'default-port', 'dot-segments',
  'percent-encoding', 'backslash', 'userinfo', 'empty-delimiter',
  'ipv6-authority', 'unicode-host', 'opaque-scheme',
  'relative-reference', 'malformed', 'empty-path',
]
const CLASSIFICATIONS: Classification[] = [
  'strict-core-agreement', 'strict-core-drift', 'out-of-core-agreement',
  'documented-dialect', 'unclassified',
]
const DIFFERENCE_FIELDS: DifferenceField[] = ['status', ...AST_FIELDS]
const EXPECTED_DIALECT_FIELDS: Record<Exclude<CaseCategory, 'strict-core'>, readonly DifferenceField[]> = {
  'host-case': ['scheme', 'host'],
  'default-port': ['port'],
  'dot-segments': ['path'],
  'percent-encoding': ['host', 'path', 'status'],
  backslash: ['host', 'path', 'status'],
  userinfo: ['userinfo', 'host', 'status'],
  'empty-delimiter': ['query', 'fragment'],
  'ipv6-authority': ['host', 'port', 'status'],
  'unicode-host': ['host', 'status'],
  'opaque-scheme': ['status', 'userinfo', 'host', 'path'],
  'relative-reference': ['status', 'host', 'path'],
  malformed: ['status', 'host', 'port', 'path'],
  'empty-path': ['path'],
}

function nullable(value: string | null | undefined): string | null {
  return value || null
}

function normalizedHost(value: string | null | undefined): string | null {
  if (!value) return null
  return value.startsWith('[') && value.endsWith(']') ? value.slice(1, -1) : value
}

function decodeUserinfoPart(value: string): string {
  try {
    return decodeURIComponent(value)
  } catch {
    return value
  }
}

function urlObjectToAst(url: URL): UrlAst {
  const userinfo = url.username || url.password
    ? `${decodeUserinfoPart(url.username)}${url.password ? `:${decodeUserinfoPart(url.password)}` : ''}`
    : null
  return {
    scheme: nullable(url.protocol.slice(0, -1)),
    userinfo,
    host: normalizedHost(url.hostname),
    port: nullable(url.port),
    path: url.pathname,
    query: nullable(url.search.startsWith('?') ? url.search.slice(1) : url.search),
    fragment: nullable(url.hash.startsWith('#') ? url.hash.slice(1) : url.hash),
  }
}

export function parseNodeWhatwg(input: string): ParserResult {
  try {
    return { status: 'ok', ast: urlObjectToAst(new URL(input)) }
  } catch (error) {
    return { status: 'error', error: error instanceof Error ? error.message : String(error) }
  }
}

export function parseNodeLegacy(input: string): ParserResult {
  try {
    const parsed = legacyParse(input)
    return {
      status: 'ok',
      ast: {
        scheme: nullable(parsed.protocol?.replace(/:$/, '')),
        userinfo: nullable(parsed.auth),
        host: normalizedHost(parsed.hostname),
        port: nullable(parsed.port),
        path: parsed.pathname ?? '',
        query: nullable(parsed.query),
        fragment: nullable(parsed.hash?.replace(/^#/, '')),
      },
    }
  } catch (error) {
    return { status: 'error', error: error instanceof Error ? error.message : String(error) }
  }
}

export function parseWhatwgPackage(input: string): ParserResult {
  try {
    return { status: 'ok', ast: urlObjectToAst(new WhatwgPackageURL(input)) }
  } catch (error) {
    return { status: 'error', error: error instanceof Error ? error.message : String(error) }
  }
}

function c(input: string, category: CaseCategory, id: string): CorpusCase {
  return { id, input, category, origin: 'curated', strictCore: category === 'strict-core' }
}

export function buildCuratedCorpus(): CorpusCase[] {
  const inputs: Array<[string, CaseCategory]> = [
    ['https://example.com/a', 'strict-core'],
    ['http://example.test/a/b', 'strict-core'],
    ['https://sub.example.test/v1/items?x=1', 'strict-core'],
    ['https://example.org/a-b_c?x=1&y=2#frag', 'strict-core'],
    ['http://localhost/index.html#top', 'strict-core'],
    ['https://EXAMPLE.com/a', 'host-case'],
    ['HTTP://EXAMPLE.COM/a', 'host-case'],
    ['http://example.com:80/a', 'default-port'],
    ['https://example.com:443/a', 'default-port'],
    ['https://example.com/a/../b', 'dot-segments'],
    ['https://example.com/a/./b', 'dot-segments'],
    ['https://example.com/a%20b', 'percent-encoding'],
    ['https://example.com/%2e%2e/b', 'percent-encoding'],
    ['https://example.com\\a\\b', 'backslash'],
    ['http:\\example.com\\a', 'backslash'],
    ['https://user:pass@example.com/a', 'userinfo'],
    ['https://user%40x@example.com/a', 'userinfo'],
    ['https://example.com/a?', 'empty-delimiter'],
    ['https://example.com/a#', 'empty-delimiter'],
    ['https://[2001:db8::1]/a', 'ipv6-authority'],
    ['http://[::1]:8080/a', 'ipv6-authority'],
    ['https://bücher.example/a', 'unicode-host'],
    ['https://éxample.test/a', 'unicode-host'],
    ['mailto:user@example.com', 'opaque-scheme'],
    ['data:text/plain,hello', 'opaque-scheme'],
    ['/relative/path?x=1', 'relative-reference'],
    ['../up/a', 'relative-reference'],
    ['http://example.com:abc/a', 'malformed'],
    ['http://[bad/a', 'malformed'],
    ['https://example.com', 'empty-path'],
    ['http://example.test?x=1', 'empty-path'],
  ]
  return inputs.map(([input, category], index) => c(input, category, `curated-${index + 1}`))
}

export function generateSeededCorpus(seed = DEFAULT_SEED, count = DEFAULT_FUZZ_COUNT): CorpusCase[] {
  if (!Number.isSafeInteger(count) || count < 0 || count > 10_000) {
    throw new RangeError('fuzzCount must be an integer from 0 to 10000')
  }
  const random = makeRand(seed)
  const segments = ['alpha', 'beta', 'item-1', 'x_y', 'v2', 'file.txt'] as const
  const out: CorpusCase[] = []
  for (let i = 0; i < count; i++) {
    const host = `h${random.int(100)}.example.test`
    const segment = random.pick(segments)
    const category = random.int(2) === 0 ? 'strict-core' : random.pick(CATEGORIES.slice(1))
    let input: string
    switch (category) {
      case 'strict-core': input = `https://${host}/${segment}/${random.pick(segments)}?k=${random.int(100)}`; break
      case 'host-case': input = `https://${host.toUpperCase()}/${segment}`; break
      case 'default-port': input = `http://${host}:80/${segment}`; break
      case 'dot-segments': input = `https://${host}/a/../${segment}`; break
      case 'percent-encoding': input = `https://${host}/%2e/${segment}`; break
      case 'backslash': input = `https://${host}\\${segment}`; break
      case 'userinfo': input = `https://u${random.int(10)}:p@${host}/${segment}`; break
      case 'empty-delimiter': input = `https://${host}/${segment}${random.int(2) ? '?' : '#'}`; break
      case 'ipv6-authority': input = `http://[2001:db8::${random.int(10) + 1}]/${segment}`; break
      case 'unicode-host': input = `https://bücher${random.int(10)}.example/${segment}`; break
      case 'opaque-scheme': input = `mailto:user${random.int(10)}@example.test`; break
      case 'relative-reference': input = `/${segment}/${random.pick(segments)}`; break
      case 'malformed': input = `http://${host}:bad/${segment}`; break
      case 'empty-path': input = `https://${host}`; break
    }
    out.push({ id: `fuzz-${i + 1}`, input, category, origin: 'fuzzed', strictCore: category === 'strict-core' })
  }
  return out
}

export function compareParserResults(results: Partial<Record<ParserId, ParserResult>>): DifferenceField[] {
  const available = Object.values(results)
  if (available.length < 2) return []
  const statuses = new Set(available.map((result) => result.status))
  const differences: DifferenceField[] = statuses.size > 1 ? ['status'] : []
  const successful = available.filter((result): result is Extract<ParserResult, { status: 'ok' }> => result.status === 'ok')
  if (successful.length >= 2) {
    for (const field of AST_FIELDS) {
      if (new Set(successful.map((result) => result.ast[field])).size > 1) differences.push(field)
    }
  }
  return differences
}

export function classifyCase(
  testCase: CorpusCase,
  differences: DifferenceField[],
  allAvailableParsersSucceeded: boolean
): Classification {
  if (testCase.strictCore) {
    return allAvailableParsersSucceeded && differences.length === 0
      ? 'strict-core-agreement' : 'strict-core-drift'
  }
  if (differences.length === 0) return 'out-of-core-agreement'
  const expected = EXPECTED_DIALECT_FIELDS[testCase.category as Exclude<CaseCategory, 'strict-core'>]
  return expected && differences.every((field) => expected.includes(field))
    ? 'documented-dialect'
    : 'unclassified'
}

export function categoryFeature(input: string, category: CaseCategory): boolean {
  switch (category) {
    case 'host-case': {
      const authority = input.match(/^https?:\/\/([^/?#]+)(?:\/|$)/i)?.[1]
      return authority !== undefined && /[A-Z]/.test(authority)
    }
    case 'default-port': return /:(?:80|443)(?:\/|$)/.test(input)
    case 'dot-segments': return /\/\.\.?\//.test(input)
    case 'percent-encoding': return /\/[^?#]*%[0-9a-fA-F]{2}/.test(input)
    case 'backslash': return input.includes('\\')
    case 'userinfo': return /@/.test(input)
    case 'empty-delimiter': return /[?#]$/.test(input)
    case 'ipv6-authority': return /\[[0-9a-fA-F:]+\]/.test(input)
    case 'unicode-host': return /[^\x00-\x7f]/.test(input)
    case 'opaque-scheme': return /^(?:mailto|data):/.test(input)
    case 'relative-reference': return !/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(input)
    case 'malformed': return /^https?:\/\/[^/?#]*(?::bad|:abc|\[bad)/.test(input)
    case 'empty-path': return /^https?:\/\/[^/?#]+(?:[?#].*)?$/.test(input)
    case 'strict-core': return false
  }
}

function preservesUrlProfile(source: string, candidate: string, category: CaseCategory): boolean {
  if (!categoryFeature(candidate, category)) return false
  if (category === 'relative-reference') {
    return source.startsWith('/') ? candidate.startsWith('/') : candidate.startsWith('../')
  }
  if (category === 'opaque-scheme') {
    return candidate.startsWith(source.slice(0, source.indexOf(':') + 1))
  }
  const scheme = source.match(/^https?:/i)?.[0]
  if (!scheme || !candidate.startsWith(scheme)) return false
  if (category === 'malformed') {
    return source.includes(':abc')
      ? /^https?:\/\/[a-zA-Z0-9.-]+:abc(?:\/|$)/.test(candidate)
      : /^https?:\/\/\[bad/.test(candidate)
  }
  if (category === 'backslash') {
    return /^https?:[\\/]{1,2}/i.test(candidate) && parseNodeWhatwg(candidate).status === 'ok'
  }
  const authorityIsWellFormed = category === 'userinfo'
    ? /^https?:\/\/[^/?#]+@[^/?#]+/.test(candidate)
    : category === 'ipv6-authority'
      ? /^https?:\/\/\[[0-9a-fA-F:]+\]/.test(candidate)
      : category === 'unicode-host'
        ? /^https?:\/\/[^/?#:@]+(?:\/|[?#]|$)/.test(candidate)
      : /^https?:\/\/[a-zA-Z0-9.-]+(?::[0-9]+)?(?:\/|[?#]|$)/.test(candidate)
  if (!authorityIsWellFormed) return false
  const parsed = parseNodeWhatwg(candidate)
  return parsed.status === 'ok' && /[a-z0-9]/i.test(parsed.ast.host ?? '')
}

function localResults(input: string): Partial<Record<ParserId, ParserResult>> {
  return {
    'node-whatwg': parseNodeWhatwg(input),
    'node-legacy': parseNodeLegacy(input),
    'whatwg-url': parseWhatwgPackage(input),
  }
}

export function shrinkUrlWitness(
  input: string,
  category: CaseCategory,
  preservedField: DifferenceField,
  maxCandidates = 240
): Omit<ReducedWitness, 'sourceId' | 'category' | 'sourceInput' | 'localParsers'> {
  const predicate = (candidate: string): boolean =>
    preservesUrlProfile(input, candidate, category) &&
    compareParserResults(localResults(candidate)).includes(preservedField)
  if (!predicate(input)) {
    throw new Error('source does not satisfy local reduction predicate')
  }
  let current = input
  let candidatesTested = 0
  let steps = 0
  while (candidatesTested < maxCandidates) {
    const candidates = new Set<string>()
    for (let width = Math.ceil(current.length / 2); width >= 1; width = Math.floor(width / 2)) {
      for (let start = 0; start + width <= current.length; start += Math.max(1, Math.floor(width / 2))) {
        candidates.add(current.slice(0, start) + current.slice(start + width))
      }
      if (width === 1) break
    }
    const ordered = [...candidates].filter((candidate) => candidate.length > 0 && candidate.length < current.length)
      .sort((a, b) => a.length - b.length || (a < b ? -1 : a > b ? 1 : 0))
    let next: string | null = null
    for (const candidate of ordered) {
      if (candidatesTested >= maxCandidates) break
      candidatesTested++
      if (predicate(candidate)) {
        next = candidate
        break
      }
    }
    if (!next) break
    current = next
    steps++
  }
  return { reducedInput: current, preservedField, candidatesTested, steps }
}

export function buildUrlDifferentialReport(options: BuildOptions = {}): UrlDifferentialReport {
  const seed = options.seed ?? DEFAULT_SEED
  const fuzzCount = options.fuzzCount ?? DEFAULT_FUZZ_COUNT
  if (!Number.isSafeInteger(seed) || seed < 1 || seed > 0xffffffff) {
    throw new RangeError('seed must be a nonzero uint32 integer')
  }
  const curated = buildCuratedCorpus()
  const fuzzed = generateSeededCorpus(seed, fuzzCount)
  const corpus = [...curated, ...fuzzed]
  const inputs = corpus.map((testCase) => testCase.input)
  const python = options.skipExternalOracles
    ? { status: 'unavailable' as const, version: null, reason: 'skipped by option', results: null }
    : runPythonUrlBatch(inputs, options)
  const go = options.skipExternalOracles
    ? { status: 'unavailable' as const, version: null, reason: 'skipped by option', results: null }
    : runGoUrlBatch(inputs, options)
  const packageVersion = (require('whatwg-url/package.json') as { version: string }).version
  const provenance: UrlDifferentialReport['provenance'] = {
    nodeVersion: process.version,
    platform: process.platform,
    parsers: {
      'node-whatwg': { status: 'available', version: process.version, reason: null },
      'node-legacy': { status: 'available', version: process.version, reason: null },
      'whatwg-url': { status: 'available', version: packageVersion, reason: null },
      'python-urllib': { status: python.status, version: python.version, reason: python.status === 'unavailable' ? python.reason : null },
      'go-neturl': { status: go.status, version: go.version, reason: go.status === 'unavailable' ? go.reason : null },
    },
  }
  const classificationCounts = Object.fromEntries(CLASSIFICATIONS.map((key) => [key, 0])) as Record<Classification, number>
  const categoryCounts = Object.fromEntries(CATEGORIES.map((key) => [key, 0])) as Record<CaseCategory, number>
  const fieldParity = Object.fromEntries(DIFFERENCE_FIELDS.map((key) => [key, { strictCoreDifferences: 0, outsideCoreDifferences: 0 }])) as UrlDifferentialReport['fieldParity']
  const cases = corpus.map((testCase, index): CaseEvaluation => {
    const results: CaseEvaluation['results'] = {
      'node-whatwg': parseNodeWhatwg(testCase.input),
      'node-legacy': parseNodeLegacy(testCase.input),
      'whatwg-url': parseWhatwgPackage(testCase.input),
      'python-urllib': python.status === 'available' ? python.results[index] : { status: 'unavailable' },
      'go-neturl': go.status === 'available' ? go.results[index] : { status: 'unavailable' },
    }
    const differences = compareParserResults(Object.fromEntries(
      PARSER_IDS.filter((id) => results[id].status !== 'unavailable').map((id) => [id, results[id]])
    ) as Partial<Record<ParserId, ParserResult>>)
    const allAvailableParsersSucceeded = PARSER_IDS.filter((id) => results[id].status !== 'unavailable')
      .every((id) => results[id].status === 'ok')
    const classification = classifyCase(testCase, differences, allAvailableParsersSucceeded)
    categoryCounts[testCase.category]++
    classificationCounts[classification]++
    for (const field of differences) {
      fieldParity[field][testCase.strictCore ? 'strictCoreDifferences' : 'outsideCoreDifferences']++
    }
    return { ...testCase, classification, differentFields: differences, results }
  })
  const reducedWitnesses: ReducedWitness[] = []
  const chosen = new Set<CaseCategory>()
  for (const row of cases) {
    if (row.strictCore || chosen.has(row.category) || row.differentFields.length === 0) continue
    const localDifferences = compareParserResults(localResults(row.input))
    const preservedField = row.differentFields.find((field) => localDifferences.includes(field))
    if (!preservedField || !categoryFeature(row.input, row.category)) continue
    const reduced = shrinkUrlWitness(row.input, row.category, preservedField)
    reducedWitnesses.push({
      sourceId: row.id, category: row.category, sourceInput: row.input,
      ...reduced, localParsers: ['node-whatwg', 'node-legacy', 'whatwg-url'],
    })
    chosen.add(row.category)
  }
  const strictCoreCases = categoryCounts['strict-core']
  const strictCoreAgreements = classificationCounts['strict-core-agreement']
  const availableParsers = PARSER_IDS.filter((id) => provenance.parsers[id].status === 'available')
  return {
    schemaVersion: 1,
    name: 'WHATWG / RFC 3986 URL parser AST differential',
    seed, fuzzCount,
    contract: {
      strictCore: 'Absolute ASCII http(s) URLs with lowercase scheme/host, explicit slash path, no userinfo, port, dot segments, percent escapes, or empty delimiters.',
      normalization: 'Compare scheme, decoded userinfo, host, port, path, query, and fragment as strings or null; null collapses absent and present-but-empty query/fragment. Error strings are provenance only.',
      comparison: 'All available parsers receive the same input. Strict-core rejection or field mismatch is unexpected; outside-core mismatches are categorized observations of different parser specifications.',
    },
    provenance,
    totals: {
      curatedCases: curated.length, fuzzedCases: fuzzed.length, totalCases: cases.length,
      parserEvaluations: cases.length * availableParsers.length,
      strictCoreCases, strictCoreAgreements,
      strictCoreDrifts: classificationCounts['strict-core-drift'],
      outsideCoreCases: cases.length - strictCoreCases,
      documentedDialectCases: classificationCounts['documented-dialect'],
      outsideCoreAgreements: classificationCounts['out-of-core-agreement'],
      unclassifiedCases: classificationCounts.unclassified,
      categoryCounts, classificationCounts,
    },
    fieldParity,
    cases,
    reducedWitnesses,
    nullResults: {
      strictCore: { checked: strictCoreCases, agreements: strictCoreAgreements, availableParsers },
      outsideCoreAgreement: {
        checked: cases.length - strictCoreCases,
        agreements: classificationCounts['out-of-core-agreement'],
      },
    },
    limits: [
      'Strict-core agreement is a finite seeded null result, not proof of parser equivalence.',
      'Outside-core differences are labeled by input feature and do not imply a parser defect.',
      'The reducer preserves one local parser field difference and source feature; it does not prove global minimality.',
      'Unavailable Python or Go probes are excluded from parity counts and shown in provenance.',
    ],
  }
}

function md(value: string): string {
  return value.replaceAll('|', '\\|').replaceAll('`', '\\`').replaceAll('\n', ' ')
}

export function renderMarkdown(report: UrlDifferentialReport): string {
  const lines = [
    `# ${report.name}`, '',
    `- **Seed:** ${report.seed}; fuzzed cases: ${report.fuzzCount}`,
    `- **Cases:** ${report.totals.totalCases} (${report.totals.curatedCases} curated + ${report.totals.fuzzedCases} fuzzed); ${report.totals.parserEvaluations} available parser evaluations`,
    `- **Strict canonical core:** ${report.totals.strictCoreAgreements}/${report.totals.strictCoreCases} agreements; ${report.totals.strictCoreDrifts} unexpected drifts`,
    `- **Outside core:** ${report.totals.documentedDialectCases} categorized differences, ${report.totals.outsideCoreAgreements} agreements, ${report.totals.unclassifiedCases} unclassified`,
    '', '## Parser provenance', '',
    '| Parser | Status | Version | Reason |', '|---|---|---|---|',
    ...PARSER_IDS.map((id) => {
      const p = report.provenance.parsers[id]
      return `| \`${id}\` | ${p.status} | ${md(p.version ?? '—')} | ${md(p.reason ?? '—')} |`
    }),
    '', '## Classification', '',
    '| Classification | Cases |', '|---|---:|',
    ...CLASSIFICATIONS.map((key) => `| \`${key}\` | ${report.totals.classificationCounts[key]} |`),
    '', '## AST field differences', '',
    '| Field | Strict core | Outside core |', '|---|---:|---:|',
    ...DIFFERENCE_FIELDS.map((field) => `| \`${field}\` | ${report.fieldParity[field].strictCoreDifferences} | ${report.fieldParity[field].outsideCoreDifferences} |`),
    '', '## Reduced local witnesses', '',
    '| Source category | Source input | Reduced input | Preserved field | Reduction steps |',
    '|---|---|---|---|---:|',
    ...report.reducedWitnesses.map((w) => `| ${w.category} | \`${md(w.sourceInput)}\` | \`${md(w.reducedInput)}\` | \`${w.preservedField}\` | ${w.steps} |`),
    '', '## Contract and limits', '',
    `- **Strict core:** ${report.contract.strictCore}`,
    `- **Normalization:** ${report.contract.normalization}`,
    ...report.limits.map((limit) => `- ${limit}`),
  ]
  return lines.join('\n')
}

export function renderCompactJson(report: UrlDifferentialReport): string {
  return JSON.stringify(report)
}

function cliOptions(args: string[]): { json: boolean; options: BuildOptions } {
  const options: BuildOptions = {}
  let json = false
  for (let index = 0; index < args.length; index++) {
    const arg = args[index]
    if (arg === '--json') json = true
    else if (arg === '--skip-external-oracles') options.skipExternalOracles = true
    else if (arg === '--seed' || arg === '--fuzz-count') {
      const value = Number(args[++index])
      if (!Number.isSafeInteger(value)) throw new Error(`${arg} requires an integer`)
      if (arg === '--seed') options.seed = value
      else options.fuzzCount = value
    } else {
      throw new Error(`unknown argument: ${arg}`)
    }
  }
  return { json, options }
}

if (require.main === module) {
  try {
    const { json, options } = cliOptions(process.argv.slice(2))
    const report = buildUrlDifferentialReport(options)
    process.stdout.write(`${json ? renderCompactJson(report) : renderMarkdown(report)}\n`)
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`)
    process.exitCode = 1
  }
}
