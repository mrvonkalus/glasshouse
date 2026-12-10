import fs from 'node:fs'
import path from 'node:path'
import {
  EXPERIMENT_SCHEMA_VERSION,
  classificationSummaryAnswer,
  manifestDigest,
  parseExperimentManifest,
  parseExperimentReport,
  runIdForManifest,
  type ClassificationCount,
  type Decision,
  type DifferentialWitness,
  type EvidenceItem,
  type ExperimentManifest,
  type ExperimentReport,
  type ExperimentRunner,
  type ExperimentSubject,
  type GuidedQuestion,
  type ReplaySpec,
  type RunEvent,
} from './experiment-contract'
import {
  DEFAULT_FUZZ_COUNT,
  DEFAULT_FUZZ_SEED,
  buildCidrDifferentialReport,
  buildCuratedMatrix,
  type CidrDifferentialReport,
} from '../harnesses/cidr-ip-differential'
import { evaluateContainment } from './ip-math-oracle'
import { loadIpParserAdapters, type IpParserAdapter } from './ip-parser-adapters'

export type BuiltinAdapterId = 'glob-middleware-drift' | 'cidr-ip-differential'

export interface GlobExperimentOptions {
  seed?: number
  cases?: number
}

export interface CidrExperimentOptions {
  seed?: number
  fuzzCount?: number
  skipExternalOracles?: boolean
}

type GlobRegex = { source: string; flags: string }
type GlobCompiledWitness = {
  pattern: string
  candidatePath: string
  dot: boolean
  policyMatches: boolean
  resolverDefaultMatches: boolean
  resolverPosixMatches: boolean
  defaultDrift: 'type-i' | 'type-ii'
  structuralClass: string
  minimatchRegex: GlobRegex
  picomatchDefaultRegex: GlobRegex
  picomatchPosixRegex: GlobRegex
  shrink: {
    seedPattern: string
    seedCandidatePath: string
    seedScore: number
    steps: number
    minimal: boolean
  }
}

type GlobSourceReport = {
  target: string
  checked: number
  sourceDisagreements: number
  bracketWitnesses: number
  matrix: Array<{ mode: 'default' | 'posix'; agreement: number; typeI: number; typeII: number; total: number }>
  disagreementPartition: {
    totalDisagreements: number
    bracketNegation: { count: number; resolvedByPosix: number; resolvedByStrictSlashes: number }
    nonBracketDialect: { count: number; trailingGlobstarCount: number; resolvedByPosix: number; resolvedByStrictSlashes: number }
    combinedPosixAndStrictSlashesAgreement: number
  }
  shrinkSummary: {
    minimalityScope: string
    totalWitnesses: number
    verifiedMinimal: number
    strictlyReduced: number
    maxSteps: number
  }
  minimalWitnesses: GlobCompiledWitness[]
  structuralMinima: Array<{
    structuralClass: string
    driftType: 'type-i' | 'type-ii'
    witnessCount: number
    witness: GlobCompiledWitness
  }>
}

type GlobSourceWitness = {
  pattern: string
  path: string
  minimatch: boolean
  picomatch: boolean
  dot: boolean
  bracketNegation: boolean
}

const globHarness = require('../harnesses/glob-middleware-drift') as {
  buildReport: (options?: GlobExperimentOptions) => GlobSourceReport
  ingestDifferentialWitnesses: (options?: GlobExperimentOptions) => {
    source: { checked: number; findings: GlobSourceWitness[] }
    witnesses: GlobSourceWitness[]
  }
}

function readPackageLock(): { packages: Record<string, { version: string }> } {
  let directory = __dirname
  for (let depth = 0; depth < 4; depth++) {
    const candidate = path.join(directory, 'package-lock.json')
    if (fs.existsSync(candidate)) {
      return JSON.parse(fs.readFileSync(candidate, 'utf8')) as { packages: Record<string, { version: string }> }
    }
    directory = path.dirname(directory)
  }
  throw new Error('Cannot locate package-lock.json for experiment provenance')
}

const packageLock = readPackageLock()

function versionOf(name: string): string {
  const version = packageLock.packages[`node_modules/${name}`]?.version
  if (!version) throw new Error(`Missing locked version for ${name}`)
  return version
}

function subject(id: string, version: string, role: string): ExperimentSubject {
  return { id, version, role }
}

function evidence(id: string, label: string, value: EvidenceItem['value'], detail?: string): EvidenceItem {
  return detail === undefined ? { id, label, value } : { id, label, value, detail }
}

function question(id: string, prompt: string, answer: string): GuidedQuestion {
  return { id, question: prompt, answer }
}

function replayCommand(adapter: BuiltinAdapterId, options: GlobExperimentOptions | CidrExperimentOptions): ReplaySpec {
  if (adapter === 'glob-middleware-drift') {
    const glob = options as GlobExperimentOptions
    return {
      command: `npm run workbench:report -- --adapter glob-middleware-drift --seed ${glob.seed ?? 3} --cases ${glob.cases ?? 20000}`,
      description: 'Rebuild the same saved-schema report from the pinned glob harness and options.',
    }
  }
  const cidr = options as CidrExperimentOptions
  return {
    command: `npm run workbench:report -- --adapter cidr-ip-differential --seed ${cidr.seed ?? DEFAULT_FUZZ_SEED} --fuzz-count ${cidr.fuzzCount ?? DEFAULT_FUZZ_COUNT}${cidr.skipExternalOracles ? ' --skip-external-oracles' : ''}`,
    description: 'Rebuild the same saved-schema report from the pinned CIDR harness and options.',
  }
}

export function globExperimentManifest(options: GlobExperimentOptions = {}): ExperimentManifest {
  const manifest: ExperimentManifest = {
    schemaVersion: EXPERIMENT_SCHEMA_VERSION,
    adapter: 'glob-middleware-drift',
    seed: options.seed ?? 3,
    iterations: options.cases ?? 20000,
    subjects: [
      subject('minimatch', versionOf('minimatch'), 'policy filter'),
      subject('picomatch-default', versionOf('picomatch'), 'route resolver'),
      subject('picomatch-posix', versionOf('picomatch'), 'route resolver with POSIX option'),
    ],
    options: { source: 'glob-brackets', modes: ['default', 'posix'] },
    reduction: { enabled: true, predicate: 'preserve-drift-class-and-shared-options' },
  }
  return parseExperimentManifest(manifest)
}

export function cidrExperimentManifest(options: CidrExperimentOptions = {}): ExperimentManifest {
  const manifest: ExperimentManifest = {
    schemaVersion: EXPERIMENT_SCHEMA_VERSION,
    adapter: 'cidr-ip-differential',
    seed: options.seed ?? DEFAULT_FUZZ_SEED,
    iterations: options.fuzzCount ?? DEFAULT_FUZZ_COUNT,
    subjects: [
      subject('strict-rfc-math', 'repository source', 'reference oracle'),
      ...(['ipaddr.js', 'netmask', 'ip-cidr', 'cidr-matcher', 'range_check'] as const)
        .map(id => subject(id, versionOf(id), 'library under comparison')),
    ],
    options: { corpus: 'curated-plus-seeded-fuzzer', skipExternalOracles: options.skipExternalOracles ?? false },
    reduction: { enabled: false, predicate: 'no-reducer-in-cidr-harness' },
  }
  return parseExperimentManifest(manifest)
}

function globWitness(source: GlobCompiledWitness, id: string, title: string, replay: ReplaySpec): DifferentialWitness {
  const decision = (actorId: string, label: string, matches: boolean): Decision => ({
    actorId,
    label,
    status: matches ? 'match' : 'no-match',
    value: matches,
  })
  return {
    id,
    title,
    classificationId: source.defaultDrift,
    reasonCode: `glob-bracket-negation-${source.defaultDrift}`,
    input: {
      pattern: source.pattern,
      candidatePath: source.candidatePath,
      dot: source.dot,
      structuralClass: source.structuralClass,
    },
    decisions: [
      decision('minimatch', 'Policy filter', source.policyMatches),
      decision('picomatch-default', 'Default resolver', source.resolverDefaultMatches),
      decision('picomatch-posix', 'POSIX resolver', source.resolverPosixMatches),
    ],
    compiler: [
      evidence('minimatch-regex', 'minimatch RegExp', source.minimatchRegex.source, `flags: ${source.minimatchRegex.flags || '(none)'}`),
      evidence('picomatch-default-regex', 'picomatch default RegExp', source.picomatchDefaultRegex.source, `flags: ${source.picomatchDefaultRegex.flags || '(none)'}`),
      evidence('picomatch-posix-regex', 'picomatch POSIX RegExp', source.picomatchPosixRegex.source, `flags: ${source.picomatchPosixRegex.flags || '(none)'}`),
    ],
    oracle: [
      evidence('comparison-oracle', 'Layer agreement invariant', source.policyMatches === source.resolverDefaultMatches),
    ],
    provenance: [
      evidence('seed-pattern', 'Reducer seed pattern', source.shrink.seedPattern),
      evidence('seed-input', 'Reducer seed input', source.shrink.seedCandidatePath),
      evidence('reduction-steps', 'Reduction steps', source.shrink.steps),
      evidence('reducer-minimal', 'Reducer-neighborhood fixed point', source.shrink.minimal),
    ],
    replay,
  }
}

export function runGlobExperiment(options: GlobExperimentOptions = {}): ExperimentReport {
  const manifest = globExperimentManifest(options)
  const raw = globHarness.buildReport({ seed: manifest.seed, cases: manifest.iterations })
  const defaults = raw.matrix.find(row => row.mode === 'default')
  const posix = raw.matrix.find(row => row.mode === 'posix')
  if (!defaults || !posix || defaults.total !== raw.bracketWitnesses ||
      raw.disagreementPartition.totalDisagreements !== raw.sourceDisagreements) {
    throw new Error('glob harness report has inconsistent matrix or partition counts')
  }
  const versionMinimatch = versionOf('minimatch')
  const versionPicomatch = versionOf('picomatch')
  const replay = replayCommand('glob-middleware-drift', options)
  const classes: ClassificationCount[] = [
    { id: 'type-i', label: 'Type I', count: defaults.typeI, description: 'Policy matches while the default resolver rejects.' },
    { id: 'type-ii', label: 'Type II', count: defaults.typeII, description: 'Policy rejects while the default resolver matches.' },
    { id: 'documented-dialect', label: 'Documented dialect', count: raw.disagreementPartition.nonBracketDialect.count, description: 'Trailing globstar behavior differs outside the bracket-negation subset.' },
  ]
  if (defaults.agreement > 0) {
    classes.push({ id: 'agreement', label: 'Agreement', count: defaults.agreement, description: 'The modeled policy and resolver agree.' })
  }
  const witnesses: DifferentialWitness[] = [
    ...raw.minimalWitnesses.map((witness, index) =>
      globWitness(witness, `glob-minimal-${index + 1}`, `Reducer-canonical ${witness.defaultDrift} witness`, replay)),
    ...raw.structuralMinima.map((group, index) => {
      const witness = globWitness(group.witness, `glob-structure-${index + 1}`, `${group.driftType} in ${group.structuralClass}`, replay)
      witness.provenance?.push(evidence('structural-group-count', 'Witnesses in structural class', group.witnessCount))
      return witness
    }),
  ]
  if (raw.disagreementPartition.nonBracketDialect.count > 0) {
    const source = globHarness.ingestDifferentialWitnesses({ seed: manifest.seed, cases: manifest.iterations })
    if (source.source.checked !== raw.checked || source.witnesses.length !== raw.sourceDisagreements) {
      throw new Error('glob source witness stream changed between report and sample extraction')
    }
    const dialect = source.witnesses.find(witness => !witness.bracketNegation)
    if (!dialect) throw new Error('glob report counted a dialect witness but none was found')
    witnesses.push({
      id: 'glob-dialect-example',
      title: 'Documented trailing-globstar dialect sample',
      classificationId: 'documented-dialect',
      reasonCode: 'trailing-globstar-dialect',
      input: { pattern: dialect.pattern, candidatePath: dialect.path, dot: dialect.dot },
      decisions: [
        { actorId: 'minimatch', label: 'Policy filter', status: dialect.minimatch ? 'match' : 'no-match', value: dialect.minimatch },
        { actorId: 'picomatch-default', label: 'Default resolver', status: dialect.picomatch ? 'match' : 'no-match', value: dialect.picomatch },
      ],
      oracle: [evidence('comparison-oracle', 'Layer agreement invariant', dialect.minimatch === dialect.picomatch)],
      provenance: [evidence('source', 'Source', 'glob-brackets deterministic generator')],
      replay,
    })
  }
  const summary: ExperimentReport['summary'] = {
    casesChecked: raw.checked,
    evaluations: raw.sourceDisagreements,
    classificationBasis: 'Unique source disagreements. Type I and II are the bracket-negation subset in the default resolver; documented dialect counts the remainder.',
    classifications: classes,
    witnessSamples: witnesses.length,
  }
  const report: ExperimentReport = {
    schemaVersion: EXPERIMENT_SCHEMA_VERSION,
    runId: runIdForManifest(manifest),
    manifest,
    manifestDigest: manifestDigest(manifest),
    domain: {
      id: 'glob-middleware-drift',
      title: 'Middleware route matching drift',
      description: 'Compare a minimatch policy filter with picomatch route resolution over deterministic pattern and path pairs.',
    },
    provenance: {
      runtime: process.version,
      platform: process.platform,
      dependencies: manifest.subjects,
      notes: [raw.target, 'Source generator: harnesses/glob-brackets.js', `Seed ${manifest.seed}; ${manifest.iterations} cases per dot profile.`],
    },
    summary,
    guidedQuestions: [
      question('subjects', 'Which subjects are being compared?', `minimatch@${versionMinimatch} acts as a policy filter; picomatch@${versionPicomatch} resolves the route. picomatch POSIX mode is also checked.`),
      question('invariant', 'What invariant should they satisfy in the modeled architecture?', 'For the same pattern, path, and shared options, the policy and route resolver should make the same match decision.'),
      question('divergence', 'Where did their decisions diverge?', classificationSummaryAnswer(summary)),
      question('reducer', 'How did the reducer obtain the small witness?', `${raw.shrinkSummary.verifiedMinimal}/${raw.shrinkSummary.totalWitnesses} bracket witnesses reached a fixed point under the classification- and option-preserving reducer; ${raw.shrinkSummary.strictlyReduced} took at least one step. Minimality is relative to its candidate neighborhood.`),
      question('replay', 'What exact command and versions reproduce the result?', `${replay.command}. Versions: minimatch@${versionMinimatch}, picomatch@${versionPicomatch}; Node ${process.version}.`),
    ],
    witnesses,
    evidence: {
      compiler: [
        evidence('minimal-count', 'Reducer-canonical compiler witnesses', raw.minimalWitnesses.length),
        evidence('structural-count', 'Structural minima', raw.structuralMinima.length),
      ],
      oracle: [
        evidence('default-disagreements', 'Default resolver disagreements in bracket subset', defaults.typeI + defaults.typeII),
        evidence('posix-convergence', 'POSIX resolver agreements in bracket subset', posix.agreement),
      ],
      nullResults: [
        evidence('posix-agreement', 'POSIX convergence', `${posix.agreement}/${posix.total}`, 'This is a seeded-corpus observation, not a universal equivalence proof.'),
        evidence('combined-agreement', 'POSIX plus strict-slashes convergence', `${raw.disagreementPartition.combinedPosixAndStrictSlashesAgreement}/${raw.sourceDisagreements}`),
      ],
      provenance: [
        evidence('generator-seed', 'Generator seed', manifest.seed),
        evidence('generator-cases', 'Cases per dot profile', manifest.iterations),
        evidence('reducer-scope', 'Minimality scope', raw.shrinkSummary.minimalityScope),
      ],
      limits: [
        'The generated corpus is finite and does not prove universal matcher equivalence.',
        'Reducer fixed points are minimal only within the reducer candidate neighborhood.',
        'Type II describes a consistency risk in the modeled layered architecture, not demonstrated exploitability.',
      ],
      claims: [
        { id: 'observed-drift', statement: `${raw.sourceDisagreements} source disagreements were observed.`, scope: 'Deterministic generated corpus and pinned options only.' },
        { id: 'modeled-impact', statement: 'A policy/resolver mismatch can change which layer accepts a route.', scope: 'The modeled two-layer route architecture.' },
      ],
    },
    replay,
  }
  return parseExperimentReport(report)
}

function strictOracleStatus(ip: string, cidr: string): { status: string; value: boolean | null; detail: string } {
  const result = evaluateContainment(ip, cidr)
  if (!result.cidr.ok) return { status: 'invalid-cidr', value: null, detail: result.cidr.code }
  if (result.nonCanonicalHostBits) return { status: 'non-canonical-cidr', value: null, detail: 'strict mode rejects host bits' }
  if (!result.ip.ok) return { status: 'invalid-ip', value: null, detail: result.ip.code }
  if (result.zonedIpv6) return { status: 'zoned-ipv6', value: false, detail: 'strict mode rejects zone containment' }
  return { status: result.strictContains ? 'match' : 'no-match', value: result.strictContains, detail: 'strict RFC math oracle' }
}

function cidrWitness(
  id: string,
  title: string,
  classificationId: string,
  reasonCode: string,
  sample: { caseId?: string; id?: string; category: string; ip: string; cidr: string },
  actors: IpParserAdapter[],
  replay: ReplaySpec,
  rule?: { totalCount: number; summary: string; reference: string },
): DifferentialWitness {
  const caseId = sample.caseId ?? sample.id
  if (!caseId) throw new Error('CIDR witness is missing a corpus case ID')
  const oracle = strictOracleStatus(sample.ip, sample.cidr)
  const decisions: Decision[] = [
    { actorId: 'strict-rfc-math', label: 'Strict RFC math oracle', status: oracle.status, value: oracle.value, detail: oracle.detail },
    ...actors.map(actor => {
      const result = actor.contains(sample.ip, sample.cidr)
      const detail = [result.error, result.metadata ? JSON.stringify(result.metadata) : null].filter(Boolean).join(' · ')
      const decision: Decision = {
        actorId: actor.id,
        label: `${actor.id}@${actor.version}`,
        status: result.status,
        value: result.value,
      }
      if (detail) decision.detail = detail
      return decision
    }),
  ]
  return {
    id,
    title,
    classificationId,
    reasonCode,
    input: { caseId, category: sample.category, ip: sample.ip, cidr: sample.cidr },
    decisions,
    oracle: [evidence('strict-status', 'Strict oracle status', oracle.status, oracle.detail)],
    provenance: [
      evidence('case-id', 'Corpus case', caseId),
      evidence('category', 'Corpus category', sample.category),
      ...(rule ? [
        evidence('cluster-size', 'Evaluations in rule cluster', rule.totalCount),
        evidence('classification-summary', 'Classification rule', rule.summary),
        evidence('upstream-reference', 'Upstream reference', rule.reference),
      ] : []),
    ],
    replay,
  }
}

function agreementCount(raw: CidrDifferentialReport): number {
  return Object.values(raw.perLibrarySummary).reduce((sum, library) => sum + library.agreements, 0)
}

export async function runCidrExperiment(options: CidrExperimentOptions = {}): Promise<ExperimentReport> {
  const manifest = cidrExperimentManifest(options)
  const skipExternalOracles = Boolean(manifest.options.skipExternalOracles)
  const raw = await buildCidrDifferentialReport({
    seed: manifest.seed,
    fuzzCount: manifest.iterations,
    skipExternalOracles,
  })
  const adapters = await loadIpParserAdapters()
  const replay = replayCommand('cidr-ip-differential', {
    seed: manifest.seed,
    fuzzCount: manifest.iterations,
    skipExternalOracles,
  })
  const classes: ClassificationCount[] = [
    { id: 'agreement', label: 'Agreement', count: agreementCount(raw), description: 'The library outcome agrees with the strict RFC reference under the harness taxonomy.' },
    { id: 'documented-dialect', label: 'Documented dialect', count: raw.taxonomyCounts.documentedDialect, description: 'An intentional or documented parsing or containment choice.' },
    { id: 'known-upstream', label: 'Known upstream', count: raw.taxonomyCounts.knownUpstream, description: 'A defect already tracked or fixed upstream.' },
    { id: 'candidate-novel-correctness-drift', label: 'Candidate novel correctness drift', count: raw.taxonomyCounts.candidateNovelCorrectnessDrift, description: 'A correctness difference requiring upstream adjudication.' },
    { id: 'unclassified', label: 'Unclassified', count: raw.taxonomyCounts.unclassified, description: 'A disagreement with no matching taxonomy rule.' },
  ]
  if (classes.reduce((sum, item) => sum + item.count, 0) !== raw.totals.totalAdapterEvaluations) {
    throw new Error('CIDR harness report has inconsistent taxonomy counts')
  }
  const witnesses = raw.ruleSummaries.map((rule, index) => {
    const actor = adapters.find(adapter => adapter.id === rule.sample.library)
    if (!actor) throw new Error(`Missing CIDR adapter ${rule.sample.library}`)
    const witness = cidrWitness(
      `cidr-rule-${index + 1}`,
      `${rule.sample.library}: ${rule.ruleId}`,
      rule.bucket,
      rule.ruleId,
      rule.sample,
      [actor],
      replay,
      { totalCount: rule.totalCount, summary: rule.summary, reference: rule.reference },
    )
    if (witness.decisions[1].status !== rule.sample.libraryStatus) {
      throw new Error(`CIDR sample ${rule.sample.caseId} changed between report and witness extraction`)
    }
    witness.oracle?.push(evidence('harness-expected', 'Harness oracle label', rule.sample.oracleExpected))
    return witness
  })
  const curated = buildCuratedMatrix()
  const canonicalExample = curated.find(item => item.category === 'canonical-core' &&
    adapters.every(adapter => {
      const oracle = strictOracleStatus(item.ip, item.cidr)
      return adapter.contains(item.ip, item.cidr).status === oracle.status
    }))
  if (canonicalExample) {
    witnesses.unshift(cidrWitness(
      'cidr-canonical-baseline',
      'Canonical core agreement sample',
      'agreement',
      'canonical-core-agreement',
      canonicalExample,
      adapters,
      replay,
    ))
  }
  const provenanceSubjects = [
    manifest.subjects[0],
    ...raw.provenance.libraries.map(library => subject(library.id, library.version, 'library under comparison')),
  ]
  const summary: ExperimentReport['summary'] = {
    casesChecked: raw.totals.totalCases,
    evaluations: raw.totals.totalAdapterEvaluations,
    classificationBasis: 'One evaluation per corpus case and library; five library outcomes per case.',
    classifications: classes,
    witnessSamples: witnesses.length,
  }
  const report: ExperimentReport = {
    schemaVersion: EXPERIMENT_SCHEMA_VERSION,
    runId: runIdForManifest(manifest),
    manifest,
    manifestDigest: manifestDigest(manifest),
    domain: {
      id: 'cidr-ip-differential',
      title: 'CIDR and IP containment differential',
      description: 'Compare five IP libraries with a strict RFC math oracle over curated and seeded cases.',
    },
    provenance: {
      runtime: raw.provenance.nodeVersion,
      platform: raw.provenance.platform,
      dependencies: provenanceSubjects,
      notes: [
        `Python oracle: ${raw.provenance.pythonOracle.status}${raw.provenance.pythonOracle.version ? ` (${raw.provenance.pythonOracle.version})` : ''}`,
        `Go oracle: ${raw.provenance.goOracle.status}${raw.provenance.goOracle.version ? ` (${raw.provenance.goOracle.version})` : ''}`,
        `Input length cap: ${raw.maxInputLength} characters`,
      ],
    },
    summary,
    guidedQuestions: [
      question('subjects', 'Which subjects are being compared?', `A strict RFC math oracle is compared with ${raw.provenance.libraries.map(library => `${library.id}@${library.version}`).join(', ')}.`),
      question('invariant', 'What invariant should they satisfy in the modeled architecture?', 'For a canonical IP and CIDR pair, each library should agree with the strict RFC containment result; non-canonical inputs are classified by documented dialect and upstream status.'),
      question('divergence', 'Where did their decisions diverge?', classificationSummaryAnswer(summary)),
      question('reducer', 'How did the reducer obtain the small witness?', 'This CIDR harness does not run a reducer. The witness explorer shows original curated or seeded examples from each classification rule.'),
      question('replay', 'What exact command and versions reproduce the result?', `${replay.command}. Versions: ${raw.provenance.libraries.map(library => `${library.id}@${library.version}`).join(', ')}; Node ${raw.provenance.nodeVersion}.`),
    ],
    witnesses,
    evidence: {
      compiler: [],
      oracle: [
        evidence('reference', 'Reference oracle', 'Strict BigInt RFC math'),
        evidence('python-status', 'Python cross-runtime oracle', raw.provenance.pythonOracle.status, raw.provenance.pythonOracle.reason ?? undefined),
        evidence('go-status', 'Go cross-runtime oracle', raw.provenance.goOracle.status, raw.provenance.goOracle.reason ?? undefined),
        evidence('unexpected-oracle-mismatches', 'Unexpected external oracle mismatches', raw.oracleParity.unexpectedOracleMismatches.length),
      ],
      nullResults: [
        evidence('canonical-core-agreement', 'Canonical core unanimous agreement', `${raw.canonicalCoreBaseline.combinedUnanimousAgreement}/${raw.canonicalCoreBaseline.combinedCanonicalCases}`),
        evidence('canonical-core-disagreements', 'Canonical core disagreements', raw.canonicalCoreBaseline.combinedDisagreements),
      ],
      provenance: [
        evidence('curated-cases', 'Curated cases', raw.totals.curatedCases),
        evidence('fuzzed-cases', 'Seeded fuzzer cases', raw.totals.fuzzedCases),
        evidence('fuzz-seed', 'Fuzzer seed', raw.seed),
        evidence('max-input-length', 'Maximum input length', raw.maxInputLength),
      ],
      limits: [
        'Classification follows the strict RFC reference and the harness taxonomy; documented dialects are not automatically defects.',
        'Candidate novel correctness drift is a triage category, not an exploitability claim.',
        'Unavailable or skipped Python and Go oracles provide no external parity evidence for this run.',
        'The corpus is finite; a zero count is a scoped null result, not a universal guarantee.',
      ],
      claims: [
        { id: 'observed-drift', statement: `${raw.totals.totalAdapterEvaluations - agreementCount(raw)} library evaluations disagreed with the strict oracle.`, scope: 'This curated and seeded corpus with installed library versions.' },
        { id: 'canonical-null-result', statement: `${raw.canonicalCoreBaseline.combinedUnanimousAgreement} canonical-core cases had unanimous library agreement.`, scope: 'Canonical cases in this run only.' },
      ],
    },
    replay,
  }
  return parseExperimentReport(report)
}

export async function buildExperimentReport(
  adapter: BuiltinAdapterId,
  options: GlobExperimentOptions | CidrExperimentOptions = {},
): Promise<ExperimentReport> {
  if (adapter === 'glob-middleware-drift') return runGlobExperiment(options as GlobExperimentOptions)
  if (adapter === 'cidr-ip-differential') return runCidrExperiment(options as CidrExperimentOptions)
  throw new Error(`Unknown experiment adapter: ${String(adapter)}`)
}

/** Legacy harnesses are batched, so progress and witness events follow computation. */
export async function* runExperiment(manifestInput: ExperimentManifest, signal?: AbortSignal): AsyncIterable<RunEvent> {
  const manifest = parseExperimentManifest(manifestInput)
  const runId = runIdForManifest(manifest)
  yield { schemaVersion: EXPERIMENT_SCHEMA_VERSION, type: 'run-started', runId, sequence: 0, manifest }
  if (signal?.aborted) {
    yield { schemaVersion: EXPERIMENT_SCHEMA_VERSION, type: 'run-failed', runId, sequence: 1, error: { code: 'ABORTED', message: 'Run aborted before execution' } }
    return
  }
  try {
    let report: ExperimentReport
    if (manifest.adapter === 'glob-middleware-drift') {
      const expected = globExperimentManifest({ seed: manifest.seed, cases: manifest.iterations })
      if (manifestDigest(expected) !== manifestDigest(manifest)) throw new Error('Unsupported glob manifest options')
      report = runGlobExperiment({ seed: manifest.seed, cases: manifest.iterations })
    } else if (manifest.adapter === 'cidr-ip-differential') {
      const options = {
        seed: manifest.seed,
        fuzzCount: manifest.iterations,
        skipExternalOracles: manifest.options.skipExternalOracles === true,
      }
      const expected = cidrExperimentManifest(options)
      if (manifestDigest(expected) !== manifestDigest(manifest)) throw new Error('Unsupported CIDR manifest options')
      report = await runCidrExperiment(options)
    } else {
      throw new Error(`Unknown experiment adapter: ${manifest.adapter}`)
    }
    let sequence = 1
    if (signal?.aborted) {
      yield { schemaVersion: EXPERIMENT_SCHEMA_VERSION, type: 'run-failed', runId, sequence, error: { code: 'ABORTED', message: 'Run aborted after execution' } }
      return
    }
    yield {
      schemaVersion: EXPERIMENT_SCHEMA_VERSION,
      type: 'progress',
      runId,
      sequence: sequence++,
      checked: report.summary.casesChecked,
      total: report.summary.casesChecked,
    }
    for (const witness of report.witnesses.slice(0, 100)) {
      if (signal?.aborted) {
        yield { schemaVersion: EXPERIMENT_SCHEMA_VERSION, type: 'run-failed', runId, sequence, error: { code: 'ABORTED', message: 'Run aborted after witness delivery' } }
        return
      }
      yield { schemaVersion: EXPERIMENT_SCHEMA_VERSION, type: 'witness-found', runId, sequence: sequence++, witness }
    }
    if (signal?.aborted) {
      yield { schemaVersion: EXPERIMENT_SCHEMA_VERSION, type: 'run-failed', runId, sequence, error: { code: 'ABORTED', message: 'Run aborted after witness delivery' } }
    } else {
      yield { schemaVersion: EXPERIMENT_SCHEMA_VERSION, type: 'run-completed', runId, sequence, report }
    }
  } catch (error) {
    yield { schemaVersion: EXPERIMENT_SCHEMA_VERSION, type: 'run-failed', runId, sequence: 1, error: { code: 'RUN_FAILED', message: error instanceof Error ? error.message : String(error) } }
  }
}

export const builtinExperimentRunner: ExperimentRunner = { run: runExperiment }
