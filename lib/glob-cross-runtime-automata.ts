'use strict'

// Cross-runtime Symbolic Automata equivalence engine across:
//   1. minimatch@10.2.6
//   2. picomatch@4.0.5
//   3. Node.js built-in path.posix.matchesGlob (POSIX subset)
//   4. Python 3.12 stdlib fnmatch (via fnmatch.translate + lib/python-regex-adapter.ts)
//
// Computes globally shortest ≺-minimal Type I & Type II witnesses over selectable
// Domain DFAs (including `normalized-posix-path`, `single-segment-posix`,
// `nonempty-segments`, `unrestricted-ascii`) and live-verifies every emitted
// witness against each available runtime.

import type { MinimatchOptions } from 'minimatch'

import {
  type AlphabetProfile,
  type CharSet,
  type MintermPartition,
  partitionMinterms,
  resolveAlphabet,
  singleChar,
} from './char-intervals'
import {
  type FaithfulCompileResult,
  type GlobMatcherOptions,
  buildPreparedMinimatchDfa,
  collectStringCharSets,
  compileMinimatchFaithful,
  compilePicomatchFaithful,
  findShortestWitnesses,
  prepareMinimatchFaithful,
  prepareMinimatchInternal,
  validatePicomatchOptions,
} from './glob-equivalence'
import {
  type PythonOracleOptions,
  type PythonRuntimeDetection,
  detectPython,
  evaluatePythonFnmatchBatch,
  parsePythonRegex,
  python312FnmatchTranslate,
  translatePythonFnmatchBatch,
} from './python-regex-adapter'
import {
  DEFAULT_MAX_AST_NODES,
  DEFAULT_MAX_QUANTIFIER_EXPANSION,
  type OutOfFragmentReason,
  type ParseRegexOptions,
  parseRegex,
} from './regex-ast'
import {
  DEFAULT_MAX_DERIVATIVE_STEPS,
  DEFAULT_MAX_DFA_STATES,
  DEFAULT_MAX_FORMULA_NODES,
  type DfaBudget,
  type DomainName,
  type SymbolicDfa,
  buildDomainDfa,
  compileRegexToDfa,
  dfaAccepts,
  dfaComplement,
  dfaEpsilon,
  dfaIntersect,
  dfaLiteral,
  dfaUnion,
  getDomainCharSets,
} from './symbolic-dfa'

const pathMod = require('node:path') as typeof import('node:path') & {
  posix: typeof import('node:path').posix & {
    matchesGlob?: (candidatePath: string, pattern: string) => boolean
  }
}
const { minimatch } = require('minimatch') as typeof import('minimatch')
const picomatch = require('picomatch') as ((
  glob: string,
  options?: Record<string, unknown>
) => (input: string) => boolean) & {
  makeRe: (glob: string, options?: Record<string, unknown>) => RegExp
}

export type RuntimeId =
  | 'minimatch'
  | 'picomatch'
  | 'node-matches-glob'
  | 'python-fnmatch'

export type CrossRuntimeDomainName = DomainName | 'single-segment-posix'

export type RuntimeCompileOptions = {
  readonly minimatchOptions?: GlobMatcherOptions
  readonly picomatchOptions?: GlobMatcherOptions
  readonly alphabetProfile?: AlphabetProfile
  readonly includeLineTerminators?: boolean
  readonly allowUnicodeProperties?: boolean
  readonly maxQuantifierExpansion?: number
  readonly maxAstNodes?: number
  readonly maxDfaStates?: number
  readonly maxFormulaNodes?: number
  readonly maxDerivativeSteps?: number
  readonly pythonOptions?: PythonOracleOptions
  readonly pythonTranslationCache?: ReadonlyMap<string, string>
  readonly pythonDetection?: PythonRuntimeDetection
  readonly allowPythonOfflineModel?: boolean
}

export type CrossRuntimeCompileResult = FaithfulCompileResult & {
  readonly runtime: RuntimeId
  readonly provenance?: {
    readonly translationSource: 'js-matcher' | 'live-python3' | 'python312-reference-model'
    readonly pythonAvailable?: boolean
    readonly pythonVersion?: string | null
  }
}

export type CrossRuntimeWitnessEvidence = {
  readonly witness: string
  readonly length: number
  readonly leftDfa: boolean
  readonly rightDfa: boolean
  readonly leftLive: boolean | null
  readonly rightLive: boolean | null
  readonly liveVerified: boolean
}

export type CrossRuntimeEquivalenceOptions = RuntimeCompileOptions & {
  readonly domain?: CrossRuntimeDomainName
  readonly maxProductStates?: number
}

export type CrossRuntimeEquivalenceResult =
  | {
      readonly status: 'equivalent' | 'non-equivalent'
      readonly pattern: string
      readonly leftRuntime: RuntimeId
      readonly rightRuntime: RuntimeId
      readonly domain: CrossRuntimeDomainName
      readonly alphabetProfile: AlphabetProfile
      readonly includeLineTerminators: boolean
      readonly allowUnicodeProperties: boolean
      readonly pythonStatus: 'available' | 'unavailable' | 'not-applicable'
      readonly pythonVersion: string | null
      readonly pythonTranslationSource: 'live-python3' | 'python312-reference-model' | 'not-applicable'
      readonly typeIWitness: CrossRuntimeWitnessEvidence | null
      readonly typeIIWitness: CrossRuntimeWitnessEvidence | null
      readonly liveVerified: boolean
      readonly metrics: {
        readonly mintermCount: number
        readonly leftDfaStates: number
        readonly rightDfaStates: number
        readonly domainDfaStates: number
        readonly productStatesExplored: number
      }
    }
  | {
      readonly status: 'out-of-fragment'
      readonly pattern: string
      readonly leftRuntime: RuntimeId
      readonly rightRuntime: RuntimeId
      readonly domain: CrossRuntimeDomainName
      readonly alphabetProfile: AlphabetProfile
      readonly includeLineTerminators: boolean
      readonly allowUnicodeProperties: boolean
      readonly pythonStatus: 'available' | 'unavailable' | 'not-applicable'
      readonly pythonVersion: string | null
      readonly side: 'left' | 'right' | 'both' | 'product'
      readonly reason: OutOfFragmentReason
      readonly detail: string
    }

const DEFAULT_MAX_PRODUCT_STATES = 8192
const SLASH_CHARSET = singleChar(0x2f)
const DOT_CHARSET = singleChar(0x2e)

export function getCrossRuntimeDomainCharSets (domain: CrossRuntimeDomainName): readonly CharSet[] {
  if (domain === 'single-segment-posix') {
    return [SLASH_CHARSET, DOT_CHARSET]
  }
  return getDomainCharSets(domain)
}

export function buildCrossRuntimeDomainDfa (
  domain: CrossRuntimeDomainName,
  partition: MintermPartition
): SymbolicDfa {
  if (domain !== 'single-segment-posix') {
    return buildDomainDfa(domain, partition)
  }
  const mCount = partition.minterms.length
  const slashMinterm = partition.codeUnitToMinterm(0x2f)
  const dotMinterm = partition.codeUnitToMinterm(0x2e)

  // 0: start (reject)
  // 1: "." (reject)
  // 2: ".." (reject)
  // 3: valid single segment != "", ".", ".." (accept)
  // 4: dead on '/' (reject)
  const transitions = new Int32Array(5 * mCount)
  for (let m = 0; m < mCount; m++) {
    const isSlash = m === slashMinterm
    const isDot = m === dotMinterm
    transitions[0 * mCount + m] = isSlash ? 4 : isDot ? 1 : 3
    transitions[1 * mCount + m] = isSlash ? 4 : isDot ? 2 : 3
    transitions[2 * mCount + m] = isSlash ? 4 : 3
    transitions[3 * mCount + m] = isSlash ? 4 : 3
    transitions[4 * mCount + m] = 4
  }
  return {
    numMinterms: mCount,
    startState: 0,
    numStates: 5,
    accept: new Uint8Array([0, 0, 0, 1, 0]),
    transitions,
  }
}

export function isNodeMatchesGlobAvailable (): boolean {
  return typeof pathMod.posix.matchesGlob === 'function'
}

function nodeMatchesGlobInternalOptions (): GlobMatcherOptions {
  return {
    platform: 'linux',
    nonegate: true,
    nocomment: true,
    windowsPathsNoEscape: true,
    optimizationLevel: 2,
    nocase: process.platform === 'darwin' || process.platform === 'win32',
  }
}

/**
 * Compiles Node.js `path.posix.matchesGlob`'s documented POSIX subset into an
 * exact Symbolic DFA over `alphabet` (excluding surrogates when Unicode
 * properties are enabled).
 *
 * Note: `path.posix.matchesGlob` applies `optimizationLevel: 2` path
 * normalization (`..` parent-traversal cancellation), which is exact on
 * `D_posix_norm`, `single-segment-posix`, and all dot-segment-free paths, and
 * rejects malformed `/u` POSIX-class escapes (e.g. Node #67322 `[[:alpha:]]-`)
 * cleanly as `regex-compilation-failed`.
 */
export function compileNodeMatchesGlobFaithful (
  pattern: string,
  options: RuntimeCompileOptions = {}
): CrossRuntimeCompileResult {
  if (!isNodeMatchesGlobAvailable()) {
    return {
      ok: false,
      runtime: 'node-matches-glob',
      reason: 'runtime-unavailable',
      detail: 'path.posix.matchesGlob requires Node >= 20.17.0 / 22.5.0',
    }
  }

  // Probe live path.posix.matchesGlob compilation upfront (catches Node #67322 SyntaxError cleanly)
  try {
    pathMod.posix.matchesGlob!('', pattern)
  } catch (err) {
    return {
      ok: false,
      runtime: 'node-matches-glob',
      reason: 'regex-compilation-failed',
      detail: err instanceof Error ? err.message : String(err),
    }
  }

  const allowUnicodeProperties = options.allowUnicodeProperties ?? true
  const alphabet = resolveAlphabet({
    profile: options.alphabetProfile ?? 'printable-ascii',
    includeLineTerminators: options.includeLineTerminators ?? false,
    excludeSurrogates: allowUnicodeProperties,
  })
  const parseOpts: ParseRegexOptions = {
    alphabet,
    allowUnicodeProperties,
    maxQuantifierExpansion: options.maxQuantifierExpansion ?? DEFAULT_MAX_QUANTIFIER_EXPANSION,
    maxAstNodes: options.maxAstNodes ?? DEFAULT_MAX_AST_NODES,
  }
  const budget: DfaBudget = {
    maxDfaStates: options.maxDfaStates ?? DEFAULT_MAX_DFA_STATES,
    maxFormulaNodes: options.maxFormulaNodes ?? DEFAULT_MAX_FORMULA_NODES,
    maxDerivativeSteps: options.maxDerivativeSteps ?? DEFAULT_MAX_DERIVATIVE_STEPS,
  }

  const nodeOpts = nodeMatchesGlobInternalOptions()
  const prep = prepareMinimatchInternal(pattern, nodeOpts, parseOpts)
  if (!prep.ok) {
    return { ...prep, runtime: 'node-matches-glob' }
  }
  const partition = partitionMinterms(prep.charSets, alphabet)
  const built = buildPreparedMinimatchDfa(prep, partition, budget)
  if (!built.ok) {
    return { ...built, runtime: 'node-matches-glob' }
  }
  return {
    ok: true,
    runtime: 'node-matches-glob',
    dfa: built.dfa,
    partition,
    regexSource: prep.makeReObj instanceof RegExp ? prep.makeReObj.source : null,
    regexFlags: prep.makeReObj instanceof RegExp ? prep.makeReObj.flags : null,
    provenance: {
      translationSource: 'js-matcher',
    },
  }
}

export function compilePythonFnmatchDfa (
  pattern: string,
  options: RuntimeCompileOptions = {}
): CrossRuntimeCompileResult {
  const allowUnicodeProperties = Boolean(options.allowUnicodeProperties)
  const alphabet = resolveAlphabet({
    profile: options.alphabetProfile ?? 'printable-ascii',
    includeLineTerminators: options.includeLineTerminators ?? false,
    excludeSurrogates: allowUnicodeProperties,
  })
  const parseOpts: ParseRegexOptions = {
    alphabet,
    allowUnicodeProperties,
    maxQuantifierExpansion: options.maxQuantifierExpansion ?? DEFAULT_MAX_QUANTIFIER_EXPANSION,
    maxAstNodes: options.maxAstNodes ?? DEFAULT_MAX_AST_NODES,
  }
  const budget: DfaBudget = {
    maxDfaStates: options.maxDfaStates ?? DEFAULT_MAX_DFA_STATES,
    maxFormulaNodes: options.maxFormulaNodes ?? DEFAULT_MAX_FORMULA_NODES,
    maxDerivativeSteps: options.maxDerivativeSteps ?? DEFAULT_MAX_DERIVATIVE_STEPS,
  }

  let pyRegex: string | undefined = options.pythonTranslationCache?.get(pattern)
  let translationSource: 'live-python3' | 'python312-reference-model' = 'live-python3'
  let pythonAvailable = true
  let pythonVersion: string | null = null

  if (pyRegex === undefined) {
    const det = options.pythonDetection ?? detectPython(options.pythonOptions)
    pythonAvailable = det.available
    pythonVersion = det.version

    if (det.available) {
      const batch = translatePythonFnmatchBatch([pattern], options.pythonOptions)
      if (batch.status === 'available' && batch.translations[pattern] !== undefined) {
        pyRegex = batch.translations[pattern]
      } else {
        pythonAvailable = false
        pythonVersion = batch.version
      }
    }

    if (pyRegex === undefined) {
      if (options.allowPythonOfflineModel) {
        pyRegex = python312FnmatchTranslate(pattern)
        translationSource = 'python312-reference-model'
      } else {
        return {
          ok: false,
          runtime: 'python-fnmatch',
          reason: 'runtime-unavailable',
          detail: det.reason ?? 'python3 is unavailable for live fnmatch.translate()',
        }
      }
    }
  } else {
    pythonAvailable = options.pythonDetection?.available ?? true
    pythonVersion = options.pythonDetection?.version ?? null
  }

  const parsed = parsePythonRegex(pyRegex, {
    ...parseOpts,
    implicitMatchAnchor: true,
    wrapUnanchored: true,
  })
  if (!parsed.ok) {
    return {
      ok: false,
      runtime: 'python-fnmatch',
      reason: parsed.reason,
      detail: parsed.detail,
    }
  }

  const partition = partitionMinterms(parsed.charSets, alphabet)
  const compiled = compileRegexToDfa(parsed, partition, budget)
  if (!compiled.ok) {
    return {
      ok: false,
      runtime: 'python-fnmatch',
      reason: compiled.reason,
      detail: compiled.detail,
    }
  }

  return {
    ok: true,
    runtime: 'python-fnmatch',
    dfa: compiled.dfa,
    partition,
    regexSource: pyRegex,
    regexFlags: 'py',
    provenance: {
      translationSource,
      pythonAvailable,
      pythonVersion,
    },
  }
}

export function compileRuntimeGlobDfa (
  runtime: RuntimeId,
  pattern: string,
  options: RuntimeCompileOptions = {}
): CrossRuntimeCompileResult {
  const allowUnicodeProperties = options.allowUnicodeProperties ?? false
  switch (runtime) {
    case 'minimatch': {
      const r = compileMinimatchFaithful(pattern, options.minimatchOptions ?? {}, {
        alphabetProfile: options.alphabetProfile,
        includeLineTerminators: options.includeLineTerminators,
        allowUnicodeProperties,
        maxQuantifierExpansion: options.maxQuantifierExpansion,
        maxAstNodes: options.maxAstNodes,
        maxDfaStates: options.maxDfaStates,
        maxFormulaNodes: options.maxFormulaNodes,
        maxDerivativeSteps: options.maxDerivativeSteps,
      })
      return {
        ...r,
        runtime,
        ...(r.ok ? { provenance: { translationSource: 'js-matcher' as const } } : {}),
      }
    }
    case 'picomatch': {
      const r = compilePicomatchFaithful(pattern, options.picomatchOptions ?? {}, {
        alphabetProfile: options.alphabetProfile,
        includeLineTerminators: options.includeLineTerminators,
        allowUnicodeProperties,
        maxQuantifierExpansion: options.maxQuantifierExpansion,
        maxAstNodes: options.maxAstNodes,
        maxDfaStates: options.maxDfaStates,
        maxFormulaNodes: options.maxFormulaNodes,
        maxDerivativeSteps: options.maxDerivativeSteps,
      })
      return {
        ...r,
        runtime,
        ...(r.ok ? { provenance: { translationSource: 'js-matcher' as const } } : {}),
      }
    }
    case 'node-matches-glob':
      return compileNodeMatchesGlobFaithful(pattern, {
        ...options,
        allowUnicodeProperties,
      })
    case 'python-fnmatch':
      return compilePythonFnmatchDfa(pattern, {
        ...options,
        allowUnicodeProperties,
      })
  }
}

type PreparedSide =
  | {
      readonly ok: true
      readonly charSets: readonly CharSet[]
      readonly buildDfa: (partition: MintermPartition, budget: DfaBudget) =>
        | { readonly ok: true; readonly dfa: SymbolicDfa }
        | { readonly ok: false; readonly reason: OutOfFragmentReason; readonly detail: string }
      readonly translationSource: 'js-matcher' | 'live-python3' | 'python312-reference-model'
    }
  | {
      readonly ok: false
      readonly reason: OutOfFragmentReason
      readonly detail: string
    }

function prepareRuntimeSide (
  runtime: RuntimeId,
  pattern: string,
  options: RuntimeCompileOptions,
  parseOpts: ParseRegexOptions,
  pythonInfo: {
    readonly detection: PythonRuntimeDetection
    readonly pyRegex: string | null
    readonly translationSource: 'live-python3' | 'python312-reference-model' | 'not-applicable'
  }
): PreparedSide {
  if (runtime === 'minimatch') {
    const mmOpts = options.minimatchOptions ?? {}
    const prep = prepareMinimatchFaithful(pattern, mmOpts, parseOpts)
    if (!prep.ok) return prep
    return {
      ok: true,
      charSets: prep.charSets,
      buildDfa: (partition, budget) => buildPreparedMinimatchDfa(prep, partition, budget),
      translationSource: 'js-matcher',
    }
  }

  if (runtime === 'node-matches-glob') {
    if (!isNodeMatchesGlobAvailable()) {
      return {
        ok: false,
        reason: 'runtime-unavailable',
        detail: 'path.posix.matchesGlob requires Node >= 20.17.0 / 22.5.0',
      }
    }
    try {
      pathMod.posix.matchesGlob!('', pattern)
    } catch (err) {
      return {
        ok: false,
        reason: 'regex-compilation-failed',
        detail: err instanceof Error ? err.message : String(err),
      }
    }
    const prep = prepareMinimatchInternal(pattern, nodeMatchesGlobInternalOptions(), parseOpts)
    if (!prep.ok) return prep
    return {
      ok: true,
      charSets: prep.charSets,
      buildDfa: (partition, budget) => buildPreparedMinimatchDfa(prep, partition, budget),
      translationSource: 'js-matcher',
    }
  }

  if (runtime === 'picomatch') {
    const pmOpts = options.picomatchOptions ?? {}
    const optCheck = validatePicomatchOptions(pmOpts)
    if (!optCheck.ok) {
      return { ok: false, reason: 'unsupported-option', detail: optCheck.detail }
    }
    let pmRe: RegExp
    try {
      pmRe = picomatch.makeRe(pattern, pmOpts)
    } catch (err) {
      return {
        ok: false,
        reason: 'regex-compilation-failed',
        detail: err instanceof Error ? err.message : String(err),
      }
    }
    const parsed = parseRegex(pmRe, parseOpts)
    if (!parsed.ok) return parsed
    const cs: CharSet[] = [...parsed.charSets]
    collectStringCharSets(pattern, cs)
    return {
      ok: true,
      charSets: cs,
      buildDfa: (partition, budget) => {
        const reDfaRes = compileRegexToDfa(parsed, partition, budget)
        if (!reDfaRes.ok) return reDfaRes
        const maxStates = budget.maxDfaStates ?? DEFAULT_MAX_DFA_STATES
        const litRes = dfaLiteral(partition, pattern, maxStates)
        if (!litRes.ok) return litRes
        const unionRes = dfaUnion(reDfaRes.dfa, litRes.dfa, maxStates)
        if (!unionRes.ok) return unionRes
        const nonEmpty = dfaComplement(dfaEpsilon(partition.minterms.length))
        return dfaIntersect(unionRes.dfa, nonEmpty, maxStates)
      },
      translationSource: 'js-matcher',
    }
  }

  // 'python-fnmatch'
  if (pythonInfo.pyRegex === null) {
    return {
      ok: false,
      reason: 'runtime-unavailable',
      detail: pythonInfo.detection.reason ?? 'python3 is unavailable',
    }
  }
  const parsed = parsePythonRegex(pythonInfo.pyRegex, {
    ...parseOpts,
    implicitMatchAnchor: true,
    wrapUnanchored: true,
  })
  if (!parsed.ok) {
    return { ok: false, reason: parsed.reason, detail: parsed.detail }
  }
  return {
    ok: true,
    charSets: parsed.charSets,
    buildDfa: (partition, budget) => compileRegexToDfa(parsed, partition, budget),
    translationSource: pythonInfo.translationSource === 'python312-reference-model'
      ? 'python312-reference-model'
      : 'live-python3',
  }
}

export function evaluateLiveRuntime (
  runtime: RuntimeId,
  pattern: string,
  candidatePath: string,
  options: RuntimeCompileOptions = {}
): boolean | null {
  switch (runtime) {
    case 'minimatch':
      return minimatch(candidatePath, pattern, {
        platform: 'linux',
        ...(options.minimatchOptions ?? {}),
      } as MinimatchOptions)
    case 'picomatch':
      return picomatch(pattern, options.picomatchOptions ?? {})(candidatePath)
    case 'node-matches-glob':
      return isNodeMatchesGlobAvailable()
        ? pathMod.posix.matchesGlob!(candidatePath, pattern)
        : null
    case 'python-fnmatch': {
      const det = options.pythonDetection ?? detectPython(options.pythonOptions)
      if (!det.available) return null
      const res = evaluatePythonFnmatchBatch([{ pattern, path: candidatePath }], options.pythonOptions)
      if (res.status !== 'available') return null
      return res.results[0].fnmatchcase
    }
  }
}

/**
 * Decides formal equivalence and computes globally shortest `≺`-minimal
 * Type I and Type II witnesses between any two of the 4 runtimes:
 *   `minimatch`, `picomatch`, `node-matches-glob`, `python-fnmatch`.
 *
 * Every emitted witness is live-verified against both runtimes (when available).
 */
export function checkCrossRuntimeEquivalence (
  pattern: string,
  leftRuntime: RuntimeId,
  rightRuntime: RuntimeId,
  options: CrossRuntimeEquivalenceOptions = {}
): CrossRuntimeEquivalenceResult {
  const domain: CrossRuntimeDomainName = options.domain ?? 'normalized-posix-path'
  const alphabetProfile: AlphabetProfile = options.alphabetProfile ?? 'printable-ascii'
  const includeLineTerminators = Boolean(options.includeLineTerminators)
  const allowUnicodeProperties = options.allowUnicodeProperties ?? false

  const usesPython = leftRuntime === 'python-fnmatch' || rightRuntime === 'python-fnmatch'
  const pythonDetection = usesPython
    ? (options.pythonDetection ?? detectPython(options.pythonOptions))
    : { available: false, version: null, reason: null }

  let pyRegex: string | null = null
  let pythonStatus: 'available' | 'unavailable' | 'not-applicable' = usesPython
    ? (pythonDetection.available ? 'available' : 'unavailable')
    : 'not-applicable'
  let pythonVersion: string | null = usesPython ? pythonDetection.version : null
  let pythonTranslationSource: 'live-python3' | 'python312-reference-model' | 'not-applicable' = 'not-applicable'

  if (usesPython) {
    const cached = options.pythonTranslationCache?.get(pattern)
    if (cached !== undefined) {
      pyRegex = cached
      pythonTranslationSource = pythonDetection.available ? 'live-python3' : 'python312-reference-model'
    } else if (pythonDetection.available) {
      const batch = translatePythonFnmatchBatch([pattern], options.pythonOptions)
      if (batch.status === 'available' && batch.translations[pattern] !== undefined) {
        pyRegex = batch.translations[pattern]
        pythonStatus = 'available'
        pythonVersion = batch.version
        pythonTranslationSource = 'live-python3'
      } else {
        pythonStatus = 'unavailable'
      }
    }
    if (pyRegex === null && options.allowPythonOfflineModel) {
      pyRegex = python312FnmatchTranslate(pattern)
      pythonTranslationSource = 'python312-reference-model'
    }
  }

  const makeOut = (
    side: 'left' | 'right' | 'both' | 'product',
    reason: OutOfFragmentReason,
    detail: string
  ): CrossRuntimeEquivalenceResult => ({
    status: 'out-of-fragment',
    pattern,
    leftRuntime,
    rightRuntime,
    domain,
    alphabetProfile,
    includeLineTerminators,
    allowUnicodeProperties,
    pythonStatus,
    pythonVersion,
    side,
    reason,
    detail,
  })

  const alphabet = resolveAlphabet({
    profile: alphabetProfile,
    includeLineTerminators,
    excludeSurrogates: allowUnicodeProperties,
  })
  const parseOpts: ParseRegexOptions = {
    alphabet,
    allowUnicodeProperties,
    maxQuantifierExpansion: options.maxQuantifierExpansion ?? DEFAULT_MAX_QUANTIFIER_EXPANSION,
    maxAstNodes: options.maxAstNodes ?? DEFAULT_MAX_AST_NODES,
  }
  const budget: DfaBudget = {
    maxDfaStates: options.maxDfaStates ?? DEFAULT_MAX_DFA_STATES,
    maxFormulaNodes: options.maxFormulaNodes ?? DEFAULT_MAX_FORMULA_NODES,
    maxDerivativeSteps: options.maxDerivativeSteps ?? DEFAULT_MAX_DERIVATIVE_STEPS,
  }
  const maxProductStates = options.maxProductStates ?? DEFAULT_MAX_PRODUCT_STATES

  const pyCtx = {
    detection: pythonDetection,
    pyRegex,
    translationSource: pythonTranslationSource,
  }

  const leftSide = prepareRuntimeSide(leftRuntime, pattern, options, parseOpts, pyCtx)
  const rightSide = prepareRuntimeSide(rightRuntime, pattern, options, parseOpts, pyCtx)

  if (!leftSide.ok && !rightSide.ok) {
    return makeOut('both', leftSide.reason, `left: ${leftSide.detail}; right: ${rightSide.detail}`)
  }
  if (!leftSide.ok) {
    return makeOut('left', leftSide.reason, leftSide.detail)
  }
  if (!rightSide.ok) {
    return makeOut('right', rightSide.reason, rightSide.detail)
  }

  const allCharSets: CharSet[] = [
    ...leftSide.charSets,
    ...rightSide.charSets,
    ...getCrossRuntimeDomainCharSets(domain),
  ]
  const partition = partitionMinterms(allCharSets, alphabet)
  const dfaD = buildCrossRuntimeDomainDfa(domain, partition)

  const leftBuilt = leftSide.buildDfa(partition, budget)
  if (!leftBuilt.ok) {
    return makeOut('left', leftBuilt.reason, leftBuilt.detail)
  }
  const rightBuilt = rightSide.buildDfa(partition, budget)
  if (!rightBuilt.ok) {
    return makeOut('right', rightBuilt.reason, rightBuilt.detail)
  }

  const bfs = findShortestWitnesses(leftBuilt.dfa, rightBuilt.dfa, dfaD, partition, maxProductStates)
  if (!bfs.ok) {
    return makeOut('product', bfs.reason, bfs.detail)
  }

  // Domain soundness guard for Node `path.posix.matchesGlob` `optimizationLevel: 2`
  // (`..` path normalization is context-free on domains permitting `.`/`..` segments).
  const involvesNodeMatchesGlob = leftRuntime === 'node-matches-glob' || rightRuntime === 'node-matches-glob'
  const domainAllowsDotSegments = domain === 'nonempty-segments' || domain === 'unrestricted-ascii'
  if (
    involvesNodeMatchesGlob &&
    domainAllowsDotSegments &&
    leftRuntime !== rightRuntime &&
    bfs.typeIWitness === null &&
    bfs.typeIIWitness === null
  ) {
    return makeOut(
      'product',
      'unsupported-option',
      `Node path.posix.matchesGlob uses unbounded '..' parent-traversal normalization on '${domain}'; use 'normalized-posix-path' or 'single-segment-posix' for sound equivalence proofs`
    )
  }

  // Live verify witnesses (using batch Python call if both Type I & II need Python)
  const witnessesRaw = [bfs.typeIWitness, bfs.typeIIWitness].filter((w): w is string => w !== null)
  let pyLiveMap: Map<string, boolean> | null = null
  if (usesPython && pythonDetection.available && witnessesRaw.length > 0) {
    const pyBatch = evaluatePythonFnmatchBatch(
      witnessesRaw.map((w) => ({ pattern, path: w })),
      options.pythonOptions
    )
    if (pyBatch.status === 'available') {
      pyLiveMap = new Map()
      for (let i = 0; i < witnessesRaw.length; i++) {
        pyLiveMap.set(witnessesRaw[i], pyBatch.results[i].fnmatchcase)
      }
    }
  }

  const evalLiveSide = (runtime: RuntimeId, w: string): boolean | null => {
    if (runtime === 'python-fnmatch') {
      return pyLiveMap ? (pyLiveMap.get(w) ?? null) : null
    }
    return evaluateLiveRuntime(runtime, pattern, w, options)
  }

  const buildWitnessEvidence = (w: string | null): CrossRuntimeWitnessEvidence | null => {
    if (w === null) return null
    const leftDfa = dfaAccepts(leftBuilt.dfa, partition, w)
    const rightDfa = dfaAccepts(rightBuilt.dfa, partition, w)
    const leftLive = evalLiveSide(leftRuntime, w)
    const rightLive = evalLiveSide(rightRuntime, w)

    if (leftLive !== null && leftLive !== leftDfa) {
      throw new Error(
        `Cross-runtime DFA soundness mismatch on ${leftRuntime} pattern=${JSON.stringify(pattern)} ` +
        `witness=${JSON.stringify(w)}: dfa=${leftDfa}, live=${leftLive}`
      )
    }
    if (rightLive !== null && rightLive !== rightDfa) {
      throw new Error(
        `Cross-runtime DFA soundness mismatch on ${rightRuntime} pattern=${JSON.stringify(pattern)} ` +
        `witness=${JSON.stringify(w)}: dfa=${rightDfa}, live=${rightLive}`
      )
    }
    if (leftLive !== null && rightLive !== null && leftLive === rightLive) {
      throw new Error(
        `Cross-runtime witness verification failed: ${leftRuntime} and ${rightRuntime} agreed (${leftLive}) ` +
        `on witness=${JSON.stringify(w)} for pattern=${JSON.stringify(pattern)}`
      )
    }

    const liveVerified =
      (leftRuntime !== 'python-fnmatch' || leftLive !== null) &&
      (rightRuntime !== 'python-fnmatch' || rightLive !== null) &&
      (leftLive === null || leftLive === leftDfa) &&
      (rightLive === null || rightLive === rightDfa)

    return {
      witness: w,
      length: w.length,
      leftDfa,
      rightDfa,
      leftLive,
      rightLive,
      liveVerified,
    }
  }

  const typeIWitness = buildWitnessEvidence(bfs.typeIWitness)
  const typeIIWitness = buildWitnessEvidence(bfs.typeIIWitness)
  const nonNullWitnesses = [typeIWitness, typeIIWitness].filter(
    (x): x is CrossRuntimeWitnessEvidence => x !== null
  )
  const liveVerified = nonNullWitnesses.every((w) => w.liveVerified)

  return {
    status: nonNullWitnesses.length === 0 ? 'equivalent' : 'non-equivalent',
    pattern,
    leftRuntime,
    rightRuntime,
    domain,
    alphabetProfile,
    includeLineTerminators,
    allowUnicodeProperties,
    pythonStatus,
    pythonVersion,
    pythonTranslationSource,
    typeIWitness,
    typeIIWitness,
    liveVerified,
    metrics: {
      mintermCount: partition.minterms.length,
      leftDfaStates: leftBuilt.dfa.numStates,
      rightDfaStates: rightBuilt.dfa.numStates,
      domainDfaStates: dfaD.numStates,
      productStatesExplored: bfs.productStatesExplored,
    },
  }
}

export type NodeFidelityFuzzReport = {
  readonly available: boolean
  readonly seed: number
  readonly patternsCompiled: number
  readonly totalChecks: number
  readonly mismatches: number
  readonly compilationErrors: number
}

/**
 * Deterministic seeded fuzz cross-check verifying `compileNodeMatchesGlobFaithful`
 * against live `path.posix.matchesGlob` across >= 10,000 `(pattern, path)` pairs
 * inside Node's documented POSIX subset (including backslashes, globstars,
 * extglobs, brace expansion, brackets, and POSIX character classes).
 */
export function runNodeMatchesGlobFidelityFuzz (
  options: {
    readonly seed?: number
    readonly targetPatterns?: number
  } = {}
): NodeFidelityFuzzReport {
  const seed = options.seed ?? 20261208
  if (!isNodeMatchesGlobAvailable()) {
    return {
      available: false,
      seed,
      patternsCompiled: 0,
      totalChecks: 0,
      mismatches: 0,
      compilationErrors: 0,
    }
  }

  const { makeRand } = require('./rand') as {
    makeRand: (seed?: number) => {
      rnd: () => number
      int: (n: number) => number
      pick: <T>(arr: readonly T[]) => T
    }
  }
  const { int, pick } = makeRand(seed)

  const patSegs = [
    'a', 'b', 'ab', '*', '**', '?', 'a*', '*b', '*.', '*..', '*.*', '.*',
    '[ab]', '[!a]', '[^a]', '[]a]', '[!]]', '[a-]', '[-a]', '[a-c]',
    '[[:alpha:]]', '[[:digit:]]', '[[:alnum:]]', '[[:xdigit:]]', '[[:punct:]]', '[[:space:]]',
    '{a,b}', '{a,}', '@(a|b)', '?(a)', '+(a)', '*(a)', '!(a)',
    'a\\b', '\\*', '!a', '#comment',
  ]

  const curatedPatterns = [
    'a', '*', '**', '?', '*.*', '.*', '[!a]', '[^a]', '[]a]', '[!]]', '[a-]', '[-a]',
    '[[:alpha:]]', '[[:digit:]]', '[[:alnum:]]', '[[:xdigit:]]', '[[:punct:]]', '[[:space:]]',
    '[[:lower:]]', '[[:upper:]]', '[[:graph:]]', '[[:word:]]',
    'a/**', 'a/**/', '**/b', 'a/**/b', 'a/**/b/**/c', '**/a/**/b/**',
    'a\\b', '\\*', 'a\\*', '{a,b}', 'a/{b,}', '!(a)', '?(a)', '+(a)', '*(a)', '@(a|b)',
    '!a', '#comment', '/', 'a/', '/a', '',
  ]

  const patterns = new Set<string>(curatedPatterns)
  const targetPatterns = options.targetPatterns ?? 240
  while (patterns.size < targetPatterns) {
    const segCount = 1 + int(3)
    const segs: string[] = []
    for (let i = 0; i < segCount; i++) segs.push(pick(patSegs))
    let pat = segs.join('/')
    const roll = int(10)
    if (roll === 0) pat = `/${pat}`
    else if (roll === 1) pat = `${pat}/`
    patterns.add(pat)
  }

  const asciiPaths = [
    '', '/', '//', 'a', 'b', 'c', 'ab', 'A', 'Z', '0', '1', '9', 'f', 'F',
    '.a', '.b', 'a.', 'a..', 'a.b',
    '/a', 'a/', 'a//', 'a/b', 'a//b', 'a/b/', 'a/.b', 'a/.x', 'a/.x/',
    'a/b/c', 'a/x/b', 'a/x/b/c', 'a/x/.a/b', 'a/b/c/d',
    '!a', '#comment', '[a', '[]', '[!a]', ']', '-', '^', '!', '$', ' ', '\n', '\r',
    '\\', 'a\\b', 'a\\*', '\\*', 'a\\', 'a/\\b', 'a/b\\c',
  ]

  const bmpExtraPaths = ['\t', 'é', 'α', '٥', '\u00a0', 'a/é', 'α/٥']

  let patternsCompiled = 0
  let totalChecks = 0
  let mismatches = 0
  let compilationErrors = 0

  let idx = 0
  for (const pat of patterns) {
    const useFullBmp = idx % 4 === 0
    idx++
    const comp = compileNodeMatchesGlobFaithful(pat, {
      alphabetProfile: useFullBmp ? 'full-bmp' : 'printable-ascii',
      includeLineTerminators: true,
      allowUnicodeProperties: true,
    })
    if (!comp.ok) {
      compilationErrors++
      continue
    }
    patternsCompiled++
    const pathsForPat = useFullBmp ? [...asciiPaths, ...bmpExtraPaths, pat] : [...asciiPaths, pat]
    for (const p of pathsForPat) {
      const live = pathMod.posix.matchesGlob!(p, pat)
      const dfa = dfaAccepts(comp.dfa, comp.partition, p)
      totalChecks++
      if (live !== dfa) {
        mismatches++
        throw new Error(
          `Node matchesGlob fidelity mismatch: pattern=${JSON.stringify(pat)} path=${JSON.stringify(p)} dfa=${dfa} live=${live}`
        )
      }
    }
  }

  return {
    available: true,
    seed,
    patternsCompiled,
    totalChecks,
    mismatches,
    compilationErrors,
  }
}
