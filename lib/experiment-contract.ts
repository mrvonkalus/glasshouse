import { createHash } from 'node:crypto'

/** Stage A wire format. Bump this number before changing the meaning of a field. */
export const EXPERIMENT_SCHEMA_VERSION = 1 as const

export type JsonValue =
  | null
  | boolean
  | number
  | string
  | JsonValue[]
  | { [key: string]: JsonValue }

export type JsonObject = { [key: string]: JsonValue }

export interface ExperimentSubject {
  id: string
  version: string
  role: string
}

/** Requested, replayable work. Runtime observations belong in ExperimentReport. */
export interface ExperimentManifest {
  schemaVersion: typeof EXPERIMENT_SCHEMA_VERSION
  adapter: string
  seed: number
  iterations: number
  subjects: ExperimentSubject[]
  options: JsonObject
  reduction: {
    enabled: boolean
    predicate: string
  }
}

export interface ClassificationCount {
  id: string
  label: string
  count: number
  description: string
}

export interface EvidenceItem {
  id: string
  label: string
  value: string | number | boolean | null
  detail?: string
}

export interface GuidedQuestion {
  id: string
  question: string
  answer: string
}

export interface Decision {
  actorId: string
  label: string
  status: string
  value: JsonValue
  detail?: string
}

export interface ReplaySpec {
  command: string
  description: string
}

export interface DifferentialWitness {
  id: string
  title: string
  classificationId: string
  reasonCode: string
  input: JsonObject
  decisions: Decision[]
  compiler?: EvidenceItem[]
  oracle?: EvidenceItem[]
  provenance?: EvidenceItem[]
  replay?: ReplaySpec
}

export interface ExperimentReport {
  schemaVersion: typeof EXPERIMENT_SCHEMA_VERSION
  runId: string
  manifest: ExperimentManifest
  manifestDigest: string
  domain: {
    id: string
    title: string
    description: string
  }
  provenance: {
    runtime: string
    platform: string
    dependencies: ExperimentSubject[]
    notes: string[]
  }
  summary: {
    casesChecked: number
    evaluations: number
    classificationBasis: string
    classifications: ClassificationCount[]
    witnessSamples: number
  }
  guidedQuestions: GuidedQuestion[]
  witnesses: DifferentialWitness[]
  evidence: {
    compiler: EvidenceItem[]
    oracle: EvidenceItem[]
    nullResults: EvidenceItem[]
    provenance: EvidenceItem[]
    limits: string[]
    claims: Array<{ id: string; statement: string; scope: string }>
  }
  replay: ReplaySpec
}

/** The guided divergence answer is a projection of the same counts shown everywhere else. */
export function classificationSummaryAnswer(summary: ExperimentReport['summary']): string {
  const breakdown = summary.classifications.length > 0
    ? `Breakdown: ${summary.classifications.map(item => `${item.count} ${item.label}`).join('; ')}.`
    : 'No classifications were recorded.'
  return `The run checked ${summary.casesChecked} cases and classified ${summary.evaluations} evaluations. ${breakdown} Basis: ${summary.classificationBasis}`
}

export type RunEvent =
  | {
      schemaVersion: typeof EXPERIMENT_SCHEMA_VERSION
      type: 'run-started'
      runId: string
      sequence: number
      manifest: ExperimentManifest
    }
  | {
      schemaVersion: typeof EXPERIMENT_SCHEMA_VERSION
      type: 'progress'
      runId: string
      sequence: number
      checked: number
      total?: number
    }
  | {
      schemaVersion: typeof EXPERIMENT_SCHEMA_VERSION
      type: 'witness-found'
      runId: string
      sequence: number
      witness: DifferentialWitness
    }
  | {
      schemaVersion: typeof EXPERIMENT_SCHEMA_VERSION
      type: 'run-completed'
      runId: string
      sequence: number
      report: ExperimentReport
    }
  | {
      schemaVersion: typeof EXPERIMENT_SCHEMA_VERSION
      type: 'run-failed'
      runId: string
      sequence: number
      error: { code: string; message: string }
    }

export interface ExperimentRunner {
  run(manifest: ExperimentManifest, signal?: AbortSignal): AsyncIterable<RunEvent>
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isNonemptyString(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0
}

function isCount(value: unknown): value is number {
  return Number.isSafeInteger(value) && Number(value) >= 0
}

function isJsonValue(value: unknown, depth = 0): value is JsonValue {
  if (depth > 32) return false
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return true
  if (typeof value === 'number') return Number.isFinite(value)
  if (Array.isArray(value)) return value.every(item => isJsonValue(item, depth + 1))
  if (isObject(value)) return Object.values(value).every(item => isJsonValue(item, depth + 1))
  return false
}

function fail(message: string): never {
  throw new Error(`Invalid experiment schema: ${message}`)
}

function validateSubject(value: unknown, location: string): asserts value is ExperimentSubject {
  if (!isObject(value) || !isNonemptyString(value.id) ||
      !isNonemptyString(value.version) || !isNonemptyString(value.role)) {
    fail(`${location} must have nonempty id, version and role`)
  }
}

function hasUniqueIds(items: Array<{ id: string }>): boolean {
  return new Set(items.map(item => item.id)).size === items.length
}

function canonicalJson(value: JsonValue): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`
  if (value !== null && typeof value === 'object') {
    const entries = Object.keys(value).sort().map(key =>
      `${JSON.stringify(key)}:${canonicalJson(value[key])}`)
    return `{${entries.join(',')}}`
  }
  return JSON.stringify(value)
}

export function manifestDigest(manifest: ExperimentManifest): string {
  return createHash('sha256').update(canonicalJson(manifest as unknown as JsonValue)).digest('hex')
}

export function runIdForManifest(manifest: ExperimentManifest): string {
  return `${manifest.adapter}-${manifestDigest(manifest).slice(0, 16)}`
}

export function parseExperimentManifest(value: unknown): ExperimentManifest {
  if (!isObject(value)) fail('manifest must be an object')
  if (value.schemaVersion !== EXPERIMENT_SCHEMA_VERSION) {
    fail(`manifest schemaVersion must be ${EXPERIMENT_SCHEMA_VERSION}`)
  }
  if (!isNonemptyString(value.adapter)) fail('manifest adapter is required')
  if (!isCount(value.seed) || !isCount(value.iterations)) {
    fail('manifest seed and iterations must be nonnegative safe integers')
  }
  if (!Array.isArray(value.subjects) || value.subjects.length < 2) {
    fail('manifest subjects must contain at least two actors')
  }
  for (const [index, subject] of value.subjects.entries()) {
    validateSubject(subject, `manifest subjects[${index}]`)
  }
  if (!hasUniqueIds(value.subjects as ExperimentSubject[])) fail('manifest subject IDs must be unique')
  if (!isObject(value.options) || !isJsonValue(value.options)) {
    fail('manifest options must be a JSON object')
  }
  if (!isObject(value.reduction) || typeof value.reduction.enabled !== 'boolean' ||
      !isNonemptyString(value.reduction.predicate)) {
    fail('manifest reduction must have enabled and predicate')
  }
  return value as unknown as ExperimentManifest
}

function validateEvidence(items: unknown, location: string): asserts items is EvidenceItem[] {
  if (!Array.isArray(items)) fail(`${location} must be an array`)
  for (const item of items) {
    if (!isObject(item) || !isNonemptyString(item.id) || !isNonemptyString(item.label) ||
        !(item.value === null || typeof item.value === 'string' ||
          typeof item.value === 'boolean' || (typeof item.value === 'number' && Number.isFinite(item.value))) ||
        (item.detail !== undefined && typeof item.detail !== 'string')) {
      fail(`${location} has an invalid evidence item`)
    }
  }
  if (!hasUniqueIds(items as EvidenceItem[])) fail(`${location} IDs must be unique`)
}

function validateReplay(value: unknown, location: string): asserts value is ReplaySpec {
  if (!isObject(value) || !isNonemptyString(value.command) || !isNonemptyString(value.description)) {
    fail(`${location} must have command and description`)
  }
}

/** Validate persisted JSON at the CLI and viewer boundary. No schema migration is implicit. */
export function parseExperimentReport(value: unknown): ExperimentReport {
  if (!isObject(value)) fail('report must be an object')
  if (value.schemaVersion !== EXPERIMENT_SCHEMA_VERSION) {
    fail(`report schemaVersion must be ${EXPERIMENT_SCHEMA_VERSION}`)
  }
  if (!isNonemptyString(value.runId)) fail('report runId is required')
  const manifest = parseExperimentManifest(value.manifest)
  if (value.runId !== runIdForManifest(manifest)) fail('runId does not match manifest')
  if (value.manifestDigest !== manifestDigest(manifest)) fail('manifestDigest does not match manifest')
  if (!isObject(value.domain) || !isNonemptyString(value.domain.id) ||
      !isNonemptyString(value.domain.title) || !isNonemptyString(value.domain.description) ||
      value.domain.id !== manifest.adapter) fail('domain metadata must match adapter')
  if (!isObject(value.provenance) || !isNonemptyString(value.provenance.runtime) ||
      !isNonemptyString(value.provenance.platform) ||
      !Array.isArray(value.provenance.dependencies) || !Array.isArray(value.provenance.notes) ||
      !value.provenance.notes.every(isNonemptyString)) fail('provenance is invalid')
  for (const subject of value.provenance.dependencies) validateSubject(subject, 'provenance dependency')
  if (!isObject(value.summary) || !isCount(value.summary.casesChecked) ||
      !isCount(value.summary.evaluations) || !isCount(value.summary.witnessSamples) ||
      !isNonemptyString(value.summary.classificationBasis) ||
      !Array.isArray(value.summary.classifications)) fail('summary is invalid')
  const classes = value.summary.classifications
  for (const item of classes) {
    if (!isObject(item) || !isNonemptyString(item.id) || !isNonemptyString(item.label) ||
        !isCount(item.count) || !isNonemptyString(item.description)) fail('classification is invalid')
  }
  if (!hasUniqueIds(classes as ClassificationCount[])) fail('classification IDs must be unique')
  if (classes.reduce((sum: number, item: ClassificationCount) => sum + item.count, 0) !== value.summary.evaluations) {
    fail('classification counts must sum to evaluations')
  }
  if (!Array.isArray(value.guidedQuestions) || value.guidedQuestions.length !== 5) {
    fail('guidedQuestions must have five entries')
  }
  for (const item of value.guidedQuestions) {
    if (!isObject(item) || !isNonemptyString(item.id) ||
        !isNonemptyString(item.question) || !isNonemptyString(item.answer)) fail('guided question is invalid')
  }
  if (!hasUniqueIds(value.guidedQuestions as GuidedQuestion[])) fail('guided question IDs must be unique')
  if (value.guidedQuestions[2].id !== 'divergence' ||
      value.guidedQuestions[2].answer !== classificationSummaryAnswer(value.summary as ExperimentReport['summary'])) {
    fail('guided divergence answer does not match summary classifications')
  }
  if (!Array.isArray(value.witnesses) || value.witnesses.length !== value.summary.witnessSamples) {
    fail('witnessSamples must match witnesses length')
  }
  const classCounts = new Map((classes as ClassificationCount[]).map(item => [item.id, item.count]))
  const actorIds = new Set(manifest.subjects.map(item => item.id))
  for (const witness of value.witnesses) {
    if (!isObject(witness) || !isNonemptyString(witness.id) || !isNonemptyString(witness.title) ||
        !isNonemptyString(witness.classificationId) || !classCounts.has(witness.classificationId) ||
        !isNonemptyString(witness.reasonCode) || !isObject(witness.input) ||
        !isJsonValue(witness.input) || !Array.isArray(witness.decisions) || witness.decisions.length < 2) {
      fail('witness is invalid or references an unknown classification')
    }
    if (classCounts.get(witness.classificationId) === 0) {
      fail('witness references a zero-count classification')
    }
    for (const decision of witness.decisions) {
      if (!isObject(decision) || !isNonemptyString(decision.actorId) ||
          !actorIds.has(decision.actorId) || !isNonemptyString(decision.label) ||
          !isNonemptyString(decision.status) || !isJsonValue(decision.value) ||
          (decision.detail !== undefined && typeof decision.detail !== 'string')) {
        fail('witness decision is invalid or references an unknown actor')
      }
    }
    if (witness.compiler !== undefined) validateEvidence(witness.compiler, 'witness compiler')
    if (witness.oracle !== undefined) validateEvidence(witness.oracle, 'witness oracle')
    if (witness.provenance !== undefined) validateEvidence(witness.provenance, 'witness provenance')
    if (witness.replay !== undefined) validateReplay(witness.replay, 'witness replay')
  }
  if (!hasUniqueIds(value.witnesses as DifferentialWitness[])) fail('witness IDs must be unique')
  if (!isObject(value.evidence)) fail('evidence is required')
  for (const field of ['compiler', 'oracle', 'nullResults', 'provenance'] as const) {
    validateEvidence(value.evidence[field], `evidence ${field}`)
  }
  if (!Array.isArray(value.evidence.limits) || !value.evidence.limits.every(isNonemptyString) ||
      !Array.isArray(value.evidence.claims)) fail('evidence limits and claims are invalid')
  for (const claim of value.evidence.claims) {
    if (!isObject(claim) || !isNonemptyString(claim.id) ||
        !isNonemptyString(claim.statement) || !isNonemptyString(claim.scope)) fail('evidence claim is invalid')
  }
  validateReplay(value.replay, 'report replay')
  return value as unknown as ExperimentReport
}

/** Validate each worker message before the local service publishes it. */
export function parseRunEvent(value: unknown): RunEvent {
  if (!isObject(value) || value.schemaVersion !== EXPERIMENT_SCHEMA_VERSION ||
      !isNonemptyString(value.runId) || !isCount(value.sequence) ||
      !isNonemptyString(value.type)) {
    fail('run event has invalid version, runId, sequence or type')
  }
  switch (value.type) {
    case 'run-started': {
      const manifest = parseExperimentManifest(value.manifest)
      if (value.runId !== runIdForManifest(manifest)) fail('run-started ID does not match manifest')
      break
    }
    case 'progress':
      if (!isCount(value.checked) ||
          (value.total !== undefined && (!isCount(value.total) || value.checked > value.total))) {
        fail('progress counts are invalid')
      }
      break
    case 'witness-found':
      if (!isObject(value.witness) || !isNonemptyString(value.witness.id) ||
          !isNonemptyString(value.witness.title) ||
          !isNonemptyString(value.witness.classificationId) ||
          !isNonemptyString(value.witness.reasonCode) ||
          !isObject(value.witness.input) || !isJsonValue(value.witness.input) ||
          !Array.isArray(value.witness.decisions) || value.witness.decisions.length < 2 ||
          !value.witness.decisions.every(decision => isObject(decision) &&
            isNonemptyString(decision.actorId) && isNonemptyString(decision.label) &&
            isNonemptyString(decision.status) && isJsonValue(decision.value) &&
            (decision.detail === undefined || typeof decision.detail === 'string'))) {
        fail('witness-found payload is invalid')
      }
      if (value.witness.compiler !== undefined) validateEvidence(value.witness.compiler, 'witness compiler')
      if (value.witness.oracle !== undefined) validateEvidence(value.witness.oracle, 'witness oracle')
      if (value.witness.provenance !== undefined) validateEvidence(value.witness.provenance, 'witness provenance')
      if (value.witness.replay !== undefined) validateReplay(value.witness.replay, 'witness replay')
      break
    case 'run-completed': {
      const report = parseExperimentReport(value.report)
      if (report.runId !== value.runId) fail('run-completed ID does not match report')
      break
    }
    case 'run-failed':
      if (!isObject(value.error) || !isNonemptyString(value.error.code) ||
          !isNonemptyString(value.error.message) || value.error.message.length > 1000) fail('run-failed error is invalid')
      break
    default:
      fail(`unknown run event type ${value.type}`)
  }
  return value as unknown as RunEvent
}
