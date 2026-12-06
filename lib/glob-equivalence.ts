'use strict'

// Product Automaton FIFO BFS equivalence engine & dual-layer glob compiler:
// - 'regex-level': minimatch.makeRe(p, opts) vs picomatch.makeRe(p, opts) on D
// - 'matcher-faithful': exact Minimatch.set segment automaton vs picomatch
//   (L(makeRe) ∪ {p}) \ {""} on D
// - 'minimatch-self-audit': DFA(Minimatch.set) vs DFA(minimatch.makeRe) on D
//
// Every emitted witness undergoes mandatory live JS RegExp.prototype.test()
// (hard soundness invariant) and live minimatch()/picomatch() verification.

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
  DEFAULT_MAX_QUANTIFIER_EXPANSION,
  type OutOfFragmentReason,
  type ParseRegexOptions,
  type ParseResult,
  parseRegex,
} from './regex-ast'
import {
  DEFAULT_MAX_DFA_STATES,
  DEFAULT_MAX_FORMULA_NODES,
  type DfaBudget,
  type DomainName,
  type SymbolicDfa,
  buildDomainDfa,
  compileRegexToDfa,
  dfaAccepts,
  dfaCharMinterms,
  dfaComplement,
  dfaConcat,
  dfaDifference,
  dfaEmpty,
  dfaEpsilon,
  dfaIntersect,
  dfaLiteral,
  dfaMinimize,
  dfaPlus,
  dfaStar,
  dfaUnion,
  getDomainCharSets,
} from './symbolic-dfa'

const minimatchMod = require('minimatch') as typeof import('minimatch')
const { minimatch, Minimatch, GLOBSTAR } = minimatchMod

type PicomatchFn = ((
  glob: string,
  options?: Record<string, unknown>
) => (input: string) => boolean) & {
  makeRe: (glob: string, options?: Record<string, unknown>) => RegExp
}
const picomatch = require('picomatch') as PicomatchFn

export type EquivalenceLayer =
  | 'regex-level'
  | 'matcher-faithful'
  | 'minimatch-self-audit'

export type GlobMatcherOptions = Record<string, unknown>

export type EquivalenceOptions = {
  readonly options?: GlobMatcherOptions
  readonly minimatchOptions?: GlobMatcherOptions
  readonly picomatchOptions?: GlobMatcherOptions
  readonly layer?: EquivalenceLayer
  readonly domain?: DomainName
  readonly alphabetProfile?: AlphabetProfile
  readonly includeLineTerminators?: boolean
  readonly maxQuantifierExpansion?: number
  readonly maxDfaStates?: number
  readonly maxFormulaNodes?: number
  readonly maxProductStates?: number
}

export type WitnessEvidence = {
  readonly witness: string
  readonly length: number
  readonly leftDfa: boolean
  readonly rightDfa: boolean
  readonly leftRegex: boolean | null
  readonly rightRegex: boolean | null
  readonly leftLiveMatcher: boolean | null
  readonly rightLiveMatcher: boolean | null
  readonly regexVerified: boolean
  readonly liveMatcherVerified: boolean
  readonly regexVsMatcherDrift: boolean
}

export type EquivalenceMetrics = {
  readonly mintermCount: number
  readonly leftDfaStates: number
  readonly rightDfaStates: number
  readonly domainDfaStates: number
  readonly productStatesExplored: number
}

export type EquivalenceResult =
  | {
      readonly status: 'equivalent' | 'non-equivalent'
      readonly pattern: string
      readonly layer: EquivalenceLayer
      readonly domain: DomainName
      readonly alphabetProfile: AlphabetProfile
      readonly includeLineTerminators: boolean
      readonly leftLabel: string
      readonly rightLabel: string
      readonly leftRegexSource: string | null
      readonly leftRegexFlags: string | null
      readonly rightRegexSource: string | null
      readonly rightRegexFlags: string | null
      readonly typeIWitness: WitnessEvidence | null
      readonly typeIIWitness: WitnessEvidence | null
      readonly regexVerified: boolean
      readonly liveMatcherVerified: boolean
      readonly regexVsMatcherDrift: boolean
      readonly metrics: EquivalenceMetrics
    }
  | {
      readonly status: 'out-of-fragment'
      readonly pattern: string
      readonly layer: EquivalenceLayer
      readonly domain: DomainName
      readonly alphabetProfile: AlphabetProfile
      readonly includeLineTerminators: boolean
      readonly side: 'left' | 'right' | 'both' | 'product'
      readonly reason: OutOfFragmentReason
      readonly detail: string
      readonly leftRegexSource: string | null
      readonly leftRegexFlags: string | null
      readonly rightRegexSource: string | null
      readonly rightRegexFlags: string | null
    }

export type ProductWitnessSearchResult =
  | {
      readonly ok: true
      readonly typeIWitness: string | null
      readonly typeIIWitness: string | null
      readonly productStatesExplored: number
    }
  | {
      readonly ok: false
      readonly reason: OutOfFragmentReason
      readonly detail: string
      readonly productStatesExplored: number
    }

export type FaithfulCompileResult =
  | {
      readonly ok: true
      readonly dfa: SymbolicDfa
      readonly partition: MintermPartition
      readonly regexSource: string | null
      readonly regexFlags: string | null
    }
  | {
      readonly ok: false
      readonly reason: OutOfFragmentReason
      readonly detail: string
    }

export const DEFAULT_MAX_PRODUCT_STATES = 8192

const SLASH_CHARSET = singleChar(0x2f)
const DOT_CHARSET = singleChar(0x2e)

// Minimatch fastTest matchers mirroring minimatch@10.2.6/dist/commonjs/index.js:19-68
const MM_STAR_RE = /^\*+$/
const MM_STAR_DOT_EXT_RE = /^\*+([^+@!?*[(]*)$/
const MM_QMARKS_RE = /^\?+([^+@!?*[(]*)?$/
const MM_STAR_DOT_STAR_RE = /^\*+\.\*+$/
const MM_DOT_STAR_RE = /^\.\*+$/

function escapeRegexLiteral (s: string): string {
  return s.replace(/[-[\]{}()*+?.,\\^$|#\s/]/g, '\\$&')
}

function collectStringCharSets (text: string, out: CharSet[]): void {
  for (let i = 0; i < text.length; i++) {
    out.push(singleChar(text.charCodeAt(i)))
  }
}

const ALLOWED_MINIMATCH_OPTION_KEYS = new Set([
  'dot',
  'nocase',
  'nobrace',
  'noglobstar',
  'noext',
  'nonegate',
  'nocomment',
  'platform',
  'optimizationLevel',
])

const ALLOWED_PICOMATCH_OPTION_KEYS = new Set([
  'dot',
  'nocase',
  'nobrace',
  'noglobstar',
  'noext',
  'nonegate',
  'posix',
  'strictSlashes',
  'fastpaths',
  'bash',
  'strictBrackets',
  'literalBrackets',
  'nobracket',
  'keepQuotes',
  'unescape',
])

function validateMinimatchOptions (
  opts: GlobMatcherOptions
): { ok: true } | { ok: false; detail: string } {
  for (const [key, value] of Object.entries(opts)) {
    if (value === undefined) continue
    if (!ALLOWED_MINIMATCH_OPTION_KEYS.has(key)) {
      if (value === false && key !== 'allowWindowsEscape') {
        continue
      }
      return {
        ok: false,
        detail: `Minimatch option '${key}=${JSON.stringify(value)}' is outside the supported POSIX fragment`,
      }
    }
    if (key === 'platform' && value !== 'posix' && value !== 'linux' && value !== 'darwin') {
      return {
        ok: false,
        detail: `Minimatch option 'platform=${JSON.stringify(value)}' is outside the POSIX fragment`,
      }
    }
    if (key === 'optimizationLevel' && typeof value === 'number' && value >= 2) {
      return {
        ok: false,
        detail: `Minimatch option 'optimizationLevel=${value}' alters input path normalization and is outside the supported fragment`,
      }
    }
  }
  return { ok: true }
}

function validatePicomatchOptions (
  opts: GlobMatcherOptions
): { ok: true } | { ok: false; detail: string } {
  for (const [key, value] of Object.entries(opts)) {
    if (value === undefined) continue
    if (!ALLOWED_PICOMATCH_OPTION_KEYS.has(key)) {
      if (value === false) continue
      return {
        ok: false,
        detail: `Picomatch option '${key}=${JSON.stringify(value)}' is outside the supported POSIX fragment`,
      }
    }
  }
  return { ok: true }
}

/**
 * Product Automaton FIFO BFS over `(qA, qB, qD)` with minterms ordered strictly
 * by ascending `rep(M_j)` under `≺`. Finds BOTH:
 * - Type I globally shortest `≺`-minimal witness in (L(A) \ L(B)) ∩ D
 * - Type II globally shortest `≺`-minimal witness in (L(B) \ L(A)) ∩ D
 *
 * Returns `state-limit-exceeded` if `maxProductStates` is reached before both
 * witness directions are decided, preserving 100% soundness of `null` proofs.
 */
export function findShortestWitnesses (
  dfaA: SymbolicDfa,
  dfaB: SymbolicDfa,
  dfaD: SymbolicDfa,
  partition: MintermPartition,
  maxProductStates: number = DEFAULT_MAX_PRODUCT_STATES
): ProductWitnessSearchResult {
  const mCount = partition.minterms.length
  const numB = dfaB.numStates
  const numD = dfaD.numStates

  const visited = new Map<number, number>()
  const queueA: number[] = []
  const queueB: number[] = []
  const queueD: number[] = []
  const parentIdx: number[] = []
  const parentMinterm: number[] = []

  const reconstruct = (idx: number): string => {
    const chars: string[] = []
    let cur = idx
    while (cur > 0) {
      chars.push(partition.minterms[parentMinterm[cur]].representativeChar)
      cur = parentIdx[cur]
    }
    chars.reverse()
    return chars.join('')
  }

  let typeIWitness: string | null = null
  let typeIIWitness: string | null = null

  const enqueue = (
    qA: number,
    qB: number,
    qD: number,
    pIdx: number,
    pMin: number
  ): boolean => {
    const key = (qA * numB + qB) * numD + qD
    if (visited.has(key)) {
      return true
    }
    const idx = queueA.length
    if (idx >= maxProductStates) {
      return false
    }
    visited.set(key, idx)
    queueA.push(qA)
    queueB.push(qB)
    queueD.push(qD)
    parentIdx.push(pIdx)
    parentMinterm.push(pMin)

    if (dfaD.accept[qD] === 1) {
      const accA = dfaA.accept[qA] === 1
      const accB = dfaB.accept[qB] === 1
      if (accA && !accB && typeIWitness === null) {
        typeIWitness = reconstruct(idx)
      } else if (!accA && accB && typeIIWitness === null) {
        typeIIWitness = reconstruct(idx)
      }
    }
    return true
  }

  if (!enqueue(dfaA.startState, dfaB.startState, dfaD.startState, -1, -1)) {
    return {
      ok: false,
      reason: 'state-limit-exceeded',
      detail: `Product automaton exceeded maxProductStates=${maxProductStates}`,
      productStatesExplored: queueA.length,
    }
  }

  if (typeIWitness !== null && typeIIWitness !== null) {
    return {
      ok: true,
      typeIWitness,
      typeIIWitness,
      productStatesExplored: queueA.length,
    }
  }

  for (let head = 0; head < queueA.length; head++) {
    const qA = queueA[head]
    const qB = queueB[head]
    const qD = queueD[head]
    const baseA = qA * mCount
    const baseB = qB * mCount
    const baseD = qD * mCount

    for (let m = 0; m < mCount; m++) {
      const nA = dfaA.transitions[baseA + m]
      const nB = dfaB.transitions[baseB + m]
      const nD = dfaD.transitions[baseD + m]
      if (!enqueue(nA, nB, nD, head, m)) {
        return {
          ok: false,
          reason: 'state-limit-exceeded',
          detail: `Product automaton exceeded maxProductStates=${maxProductStates} while exploring difference languages`,
          productStatesExplored: queueA.length,
        }
      }
      if (typeIWitness !== null && typeIIWitness !== null) {
        return {
          ok: true,
          typeIWitness,
          typeIIWitness,
          productStatesExplored: queueA.length,
        }
      }
    }
  }

  return {
    ok: true,
    typeIWitness,
    typeIIWitness,
    productStatesExplored: queueA.length,
  }
}

// Reconstruct exact RegExp equivalent for minimatch's own-property fastTest
// functions (`index.js:19-68, 910-942`) when present on a segment RegExp.
function reconstructMinimatchFastTestRegex (
  rawSeg: string,
  dot: boolean,
  nocase: boolean
): RegExp | null {
  let m: RegExpMatchArray | null
  if (MM_STAR_RE.test(rawSeg)) {
    return dot ? /^(?!\.\.?$)[^/]+$/ : /^(?!\.)[^/]+$/
  }
  if ((m = rawSeg.match(MM_STAR_DOT_EXT_RE))) {
    const ext = escapeRegexLiteral(m[1])
    const flags = nocase ? 'i' : ''
    return dot
      ? new RegExp(`^[^/]*${ext}$`, flags)
      : new RegExp(`^(?!\\.)[^/]*${ext}$`, flags)
  }
  if ((m = rawSeg.match(MM_QMARKS_RE))) {
    const extRaw = m[1] ?? ''
    const qCount = m[0].length - extRaw.length
    const ext = escapeRegexLiteral(extRaw)
    const flags = nocase ? 'i' : ''
    return dot
      ? new RegExp(`^(?!\\.\\.?$)[^/]{${qCount}}${ext}$`, flags)
      : new RegExp(`^(?!\\.)[^/]{${qCount}}${ext}$`, flags)
  }
  if (MM_STAR_DOT_STAR_RE.test(rawSeg)) {
    return dot ? /^(?!\.\.?$)[^/]*\.[^/]*$/ : /^(?!\.)[^/]*\.[^/]*$/
  }
  if (MM_DOT_STAR_RE.test(rawSeg)) {
    return /^(?!\.\.?$)\.[^/]*$/
  }
  return null
}

type PreparedMinimatchSeg =
  | { readonly kind: 'globstar' }
  | { readonly kind: 'literal'; readonly text: string }
  | { readonly kind: 'regex'; readonly parsed: Extract<ParseResult, { ok: true }>; readonly rawRe: RegExp }

type PreparedMinimatch =
  | {
      readonly ok: true
      readonly mode: 'comment' | 'empty'
      readonly negate: boolean
      readonly dot: boolean
      readonly rows: readonly (readonly PreparedMinimatchSeg[])[]
      readonly charSets: readonly CharSet[]
      readonly makeReObj: RegExp | false
    }
  | {
      readonly ok: true
      readonly mode: 'set'
      readonly negate: boolean
      readonly dot: boolean
      readonly rows: readonly (readonly PreparedMinimatchSeg[])[]
      readonly charSets: readonly CharSet[]
      readonly makeReObj: RegExp | false
    }
  | {
      readonly ok: false
      readonly reason: OutOfFragmentReason
      readonly detail: string
    }

function prepareMinimatchFaithful (
  pattern: string,
  mmOpts: GlobMatcherOptions,
  parseOpts: ParseRegexOptions
): PreparedMinimatch {
  const optCheck = validateMinimatchOptions(mmOpts)
  if (!optCheck.ok) {
    return { ok: false, reason: 'unsupported-option', detail: optCheck.detail }
  }

  let mm: InstanceType<typeof Minimatch>
  try {
    mm = new Minimatch(pattern, { platform: 'linux', ...mmOpts } as MinimatchOptions)
  } catch (err) {
    return {
      ok: false,
      reason: 'regex-compilation-failed',
      detail: err instanceof Error ? err.message : String(err),
    }
  }

  const makeReObj = mm.makeRe()
  const charSets: CharSet[] = [SLASH_CHARSET, DOT_CHARSET]

  if (mm.comment) {
    return { ok: true, mode: 'comment', negate: false, dot: Boolean(mm.options.dot), rows: [], charSets, makeReObj }
  }
  if (mm.empty) {
    return { ok: true, mode: 'empty', negate: false, dot: Boolean(mm.options.dot), rows: [], charSets, makeReObj }
  }

  const dot = Boolean(mm.options.dot)
  const nocase = Boolean(mm.options.nocase)
  const globParts = mm.globParts as unknown as string[][]
  const rows: PreparedMinimatchSeg[][] = []

  for (const rawRow of globParts) {
    const parsedParts = rawRow.map((seg) => mm.parse(seg))
    if (parsedParts.includes(false)) {
      continue
    }

    // Enforce minimatch's globstar recursion cap
    let gsCount = 0
    for (const part of parsedParts) {
      if (part === GLOBSTAR) gsCount++
    }
    if (gsCount >= (mm.maxGlobstarRecursion ?? 200)) {
      return {
        ok: false,
        reason: 'state-limit-exceeded',
        detail: `Pattern contains ${gsCount} globstars, exceeding minimatch maxGlobstarRecursion`,
      }
    }

    const rowSegs: PreparedMinimatchSeg[] = []
    for (let i = 0; i < parsedParts.length; i++) {
      const part = parsedParts[i]
      const rawSeg = rawRow[i]
      if (part === GLOBSTAR) {
        rowSegs.push({ kind: 'globstar' })
      } else if (typeof part === 'string') {
        collectStringCharSets(part, charSets)
        rowSegs.push({ kind: 'literal', text: part })
      } else if (part instanceof RegExp) {
        const hasFastTest = Object.prototype.hasOwnProperty.call(part, 'test')
        const effectiveRe = hasFastTest
          ? (reconstructMinimatchFastTestRegex(rawSeg, dot, nocase) ?? new RegExp(part.source, part.flags))
          : new RegExp(part.source, part.flags)
        const parsed = parseRegex(effectiveRe, parseOpts)
        if (!parsed.ok) {
          return { ok: false, reason: parsed.reason, detail: parsed.detail }
        }
        for (const cs of parsed.charSets) {
          charSets.push(cs)
        }
        rowSegs.push({ kind: 'regex', parsed, rawRe: effectiveRe })
      }
    }
    rows.push(rowSegs)
  }

  return {
    ok: true,
    mode: 'set',
    negate: mm.negate,
    dot,
    rows,
    charSets,
    makeReObj,
  }
}

function buildPreparedMinimatchDfa (
  prep: Extract<PreparedMinimatch, { ok: true }>,
  partition: MintermPartition,
  budget: DfaBudget
): { ok: true; dfa: SymbolicDfa } | { ok: false; reason: OutOfFragmentReason; detail: string } {
  const mCount = partition.minterms.length
  const maxStates = budget.maxDfaStates ?? DEFAULT_MAX_DFA_STATES

  if (prep.mode === 'comment') {
    return { ok: true, dfa: dfaEmpty(mCount) }
  }
  if (prep.mode === 'empty') {
    return { ok: true, dfa: dfaEpsilon(mCount) }
  }

  const slashMinterm = partition.codeUnitToMinterm(0x2f)
  const nonSlashMinterms: number[] = []
  for (let m = 0; m < mCount; m++) {
    if (m !== slashMinterm) nonSlashMinterms.push(m)
  }

  const nonSlashChar = dfaCharMinterms(mCount, nonSlashMinterms)
  const segUniverseRes = dfaStar(nonSlashChar, maxStates)
  if (!segUniverseRes.ok) return segUniverseRes
  const segUniverse = segUniverseRes.dfa

  const slashChar = slashMinterm >= 0 ? dfaCharMinterms(mCount, [slashMinterm]) : dfaEmpty(mCount)
  const sepRes = dfaPlus(slashChar, maxStates)
  if (!sepRes.ok) return sepRes
  const sepDfa = sepRes.dfa // /+

  const optTrailingSepRes = dfaUnion(dfaEpsilon(mCount), sepDfa, maxStates)
  if (!optTrailingSepRes.ok) return optTrailingSepRes
  const optTrailingSep = optTrailingSepRes.dfa // ε | /+

  // Valid globstar-skipped segment in (Σ \ {'/'})*:
  //   dot: false -> !f.startsWith('.')  (note: '' is permitted!)
  //   dot: true  -> f !== '.' && f !== '..' (note: '' is permitted!)
  let gsSegDfa: SymbolicDfa
  if (prep.dot) {
    const dotLit = dfaLiteral(partition, '.', maxStates)
    if (!dotLit.ok) return dotLit
    const dotDotLit = dfaLiteral(partition, '..', maxStates)
    if (!dotDotLit.ok) return dotDotLit
    const badDots = dfaUnion(dotLit.dfa, dotDotLit.dfa, maxStates)
    if (!badDots.ok) return badDots
    const diff = dfaDifference(segUniverse, badDots.dfa, maxStates)
    if (!diff.ok) return diff
    gsSegDfa = diff.dfa
  } else {
    const dotLit = dfaLiteral(partition, '.', maxStates)
    if (!dotLit.ok) return dotLit
    const dotPrefixed = dfaConcat(dotLit.dfa, segUniverse, maxStates)
    if (!dotPrefixed.ok) return dotPrefixed
    const diff = dfaDifference(segUniverse, dotPrefixed.dfa, maxStates)
    if (!diff.ok) return diff
    gsSegDfa = diff.dfa
  }

  // (GS_SEG · SEP)*
  const gsSepRes = dfaConcat(gsSegDfa, sepDfa, maxStates)
  if (!gsSepRes.ok) return gsSepRes
  const gsSepStarRes = dfaStar(gsSepRes.dfa, maxStates)
  if (!gsSepStarRes.ok) return gsSepStarRes
  const gsSepStar = gsSepStarRes.dfa

  // GS_SEG · (SEP · GS_SEG)*  (>= 1 valid globstar segment)
  const sepGsRes = dfaConcat(sepDfa, gsSegDfa, maxStates)
  if (!sepGsRes.ok) return sepGsRes
  const sepGsStarRes = dfaStar(sepGsRes.dfa, maxStates)
  if (!sepGsStarRes.ok) return sepGsStarRes
  const gsOneOrMoreRes = dfaConcat(gsSegDfa, sepGsStarRes.dfa, maxStates)
  if (!gsOneOrMoreRes.ok) return gsOneOrMoreRes
  const gsOneOrMore = gsOneOrMoreRes.dfa

  const compileSeg = (
    seg: Exclude<PreparedMinimatchSeg, { kind: 'globstar' }>,
    restrictToGsSeg: boolean
  ): { ok: true; dfa: SymbolicDfa } | { ok: false; reason: OutOfFragmentReason; detail: string } => {
    let baseDfa: SymbolicDfa
    if (seg.kind === 'literal') {
      const litRes = dfaLiteral(partition, seg.text, maxStates)
      if (!litRes.ok) return litRes
      baseDfa = litRes.dfa
    } else {
      const compRes = compileRegexToDfa(seg.parsed, partition, budget)
      if (!compRes.ok) return compRes
      const clipped = dfaIntersect(compRes.dfa, segUniverse, maxStates)
      if (!clipped.ok) return clipped
      baseDfa = clipped.dfa
    }
    if (restrictToGsSeg) {
      return dfaIntersect(baseDfa, gsSegDfa, maxStates)
    }
    return { ok: true, dfa: baseDfa }
  }

  const concatChain = (
    parts: readonly SymbolicDfa[]
  ): { ok: true; dfa: SymbolicDfa } | { ok: false; reason: OutOfFragmentReason; detail: string } => {
    if (parts.length === 0) return { ok: true, dfa: dfaEpsilon(mCount) }
    let acc = parts[0]
    for (let i = 1; i < parts.length; i++) {
      const next = dfaConcat(acc, parts[i], maxStates)
      if (!next.ok) return next
      acc = next.dfa
    }
    return { ok: true, dfa: acc }
  }

  const compileSegmentSeq = (
    segs: readonly Exclude<PreparedMinimatchSeg, { kind: 'globstar' }>[],
    restrictToGsSeg: boolean
  ): { ok: true; dfa: SymbolicDfa } | { ok: false; reason: OutOfFragmentReason; detail: string } => {
    const pieces: SymbolicDfa[] = []
    for (let i = 0; i < segs.length; i++) {
      if (i > 0) pieces.push(sepDfa)
      const c = compileSeg(segs[i], restrictToGsSeg)
      if (!c.ok) return c
      pieces.push(c.dfa)
    }
    return concatChain(pieces)
  }

  let unionDfa: SymbolicDfa = dfaEmpty(mCount)

  for (const row of prep.rows) {
    const firstGs = row.findIndex((s) => s.kind === 'globstar')
    let rowDfa: SymbolicDfa

    if (firstGs === -1) {
      const nonGsRow = row as readonly Exclude<PreparedMinimatchSeg, { kind: 'globstar' }>[]
      const seqRes = compileSegmentSeq(nonGsRow, false)
      if (!seqRes.ok) return seqRes
      const withTrail = dfaConcat(seqRes.dfa, optTrailingSep, maxStates)
      if (!withTrail.ok) return withTrail
      rowDfa = withTrail.dfa
    } else {
      let lastGs = firstGs
      for (let i = row.length - 1; i >= firstGs; i--) {
        if (row[i].kind === 'globstar') {
          lastGs = i
          break
        }
      }

      const head = row.slice(0, firstGs) as Exclude<PreparedMinimatchSeg, { kind: 'globstar' }>[]
      const bodyRaw = row.slice(firstGs + 1, lastGs)
      const tail = row.slice(lastGs + 1) as Exclude<PreparedMinimatchSeg, { kind: 'globstar' }>[]

      // Split body into non-globstar chunks between GLOBSTAR markers
      const bodyChunks: Exclude<PreparedMinimatchSeg, { kind: 'globstar' }>[][] = []
      if (bodyRaw.length > 0) {
        let cur: Exclude<PreparedMinimatchSeg, { kind: 'globstar' }>[] = []
        for (const s of bodyRaw) {
          if (s.kind === 'globstar') {
            bodyChunks.push(cur)
            cur = []
          } else {
            cur.push(s)
          }
        }
        bodyChunks.push(cur)
      }

      const pieces: SymbolicDfa[] = []

      if (bodyChunks.length === 0) {
        // Single GLOBSTAR: head / ** / tail
        if (head.length === 0 && tail.length === 0) {
          pieces.push(gsOneOrMore)
        } else if (head.length > 0 && tail.length === 0) {
          const headRes = compileSegmentSeq(head, false)
          if (!headRes.ok) return headRes
          pieces.push(headRes.dfa, sepDfa, gsOneOrMore)
        } else if (head.length === 0 && tail.length > 0) {
          const tailRes = compileSegmentSeq(tail, false)
          if (!tailRes.ok) return tailRes
          pieces.push(gsSepStar, tailRes.dfa, optTrailingSep)
        } else {
          const headRes = compileSegmentSeq(head, false)
          if (!headRes.ok) return headRes
          const tailRes = compileSegmentSeq(tail, false)
          if (!tailRes.ok) return tailRes
          pieces.push(headRes.dfa, sepDfa, gsSepStar, tailRes.dfa, optTrailingSep)
        }
      } else {
        // Multiple GLOBSTARs: mirrors minimatch@10.2.6 #matchGlobStarBodySections
        // (including line 791 where tail segments after the last body chunk are
        // also checked against GS_SEG).
        if (head.length > 0) {
          const headRes = compileSegmentSeq(head, false)
          if (!headRes.ok) return headRes
          pieces.push(headRes.dfa, sepDfa)
        }
        pieces.push(gsSepStar)
        for (let cIdx = 0; cIdx < bodyChunks.length; cIdx++) {
          if (cIdx > 0) {
            pieces.push(sepDfa, gsSepStar)
          }
          const chunkRes = compileSegmentSeq(bodyChunks[cIdx], false)
          if (!chunkRes.ok) return chunkRes
          pieces.push(chunkRes.dfa)
        }
        if (tail.length === 0) {
          // Pattern ends in ** -> requires >= 1 valid globstar segment after last chunk
          pieces.push(sepDfa, gsOneOrMore)
        } else {
          const tailRes = compileSegmentSeq(tail, true)
          if (!tailRes.ok) return tailRes
          pieces.push(sepDfa, gsSepStar, tailRes.dfa, optTrailingSep)
        }
      }

      const chainRes = concatChain(pieces)
      if (!chainRes.ok) return chainRes
      rowDfa = chainRes.dfa
    }

    const merged = dfaUnion(unionDfa, rowDfa, maxStates)
    if (!merged.ok) return merged
    unionDfa = merged.dfa
  }

  const finalDfa = prep.negate ? dfaMinimize(dfaComplement(unionDfa)) : unionDfa
  return { ok: true, dfa: finalDfa }
}

/**
 * Standalone helper compiling `new Minimatch(pattern, opts).set` into an exact
 * Symbolic DFA over its own minterm partition (used for standalone verification
 * and matcher-faithful differential fuzzing).
 */
export function compileMinimatchFaithful (
  pattern: string,
  mmOpts: GlobMatcherOptions = {},
  options: {
    readonly alphabetProfile?: AlphabetProfile
    readonly includeLineTerminators?: boolean
    readonly maxQuantifierExpansion?: number
    readonly maxDfaStates?: number
    readonly maxFormulaNodes?: number
  } = {}
): FaithfulCompileResult {
  const alphabet = resolveAlphabet({
    profile: options.alphabetProfile ?? 'printable-ascii',
    includeLineTerminators: options.includeLineTerminators ?? false,
  })
  const parseOpts: ParseRegexOptions = {
    alphabet,
    maxQuantifierExpansion: options.maxQuantifierExpansion ?? DEFAULT_MAX_QUANTIFIER_EXPANSION,
  }
  const budget: DfaBudget = {
    maxDfaStates: options.maxDfaStates ?? DEFAULT_MAX_DFA_STATES,
    maxFormulaNodes: options.maxFormulaNodes ?? DEFAULT_MAX_FORMULA_NODES,
  }
  const prep = prepareMinimatchFaithful(pattern, mmOpts, parseOpts)
  if (!prep.ok) {
    return prep
  }
  const partition = partitionMinterms(prep.charSets, alphabet)
  const built = buildPreparedMinimatchDfa(prep, partition, budget)
  if (!built.ok) {
    return built
  }
  return {
    ok: true,
    dfa: built.dfa,
    partition,
    regexSource: prep.makeReObj instanceof RegExp ? prep.makeReObj.source : null,
    regexFlags: prep.makeReObj instanceof RegExp ? prep.makeReObj.flags : null,
  }
}

/**
 * Standalone helper compiling `picomatch(pattern, opts)` faithfully as
 * `(L(picomatch.makeRe(pattern, opts)) ∪ {pattern}) \ {""}`.
 */
export function compilePicomatchFaithful (
  pattern: string,
  pmOpts: GlobMatcherOptions = {},
  options: {
    readonly alphabetProfile?: AlphabetProfile
    readonly includeLineTerminators?: boolean
    readonly maxQuantifierExpansion?: number
    readonly maxDfaStates?: number
    readonly maxFormulaNodes?: number
  } = {}
): FaithfulCompileResult {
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

  const alphabet = resolveAlphabet({
    profile: options.alphabetProfile ?? 'printable-ascii',
    includeLineTerminators: options.includeLineTerminators ?? false,
  })
  const parseOpts: ParseRegexOptions = {
    alphabet,
    maxQuantifierExpansion: options.maxQuantifierExpansion ?? DEFAULT_MAX_QUANTIFIER_EXPANSION,
  }
  const budget: DfaBudget = {
    maxDfaStates: options.maxDfaStates ?? DEFAULT_MAX_DFA_STATES,
    maxFormulaNodes: options.maxFormulaNodes ?? DEFAULT_MAX_FORMULA_NODES,
  }

  const parsed = parseRegex(pmRe, parseOpts)
  if (!parsed.ok) {
    return { ok: false, reason: parsed.reason, detail: parsed.detail }
  }

  const charSets: CharSet[] = [...parsed.charSets]
  collectStringCharSets(pattern, charSets)
  const partition = partitionMinterms(charSets, alphabet)

  const reDfaRes = compileRegexToDfa(parsed, partition, budget)
  if (!reDfaRes.ok) {
    return { ok: false, reason: reDfaRes.reason, detail: reDfaRes.detail }
  }

  const maxStates = budget.maxDfaStates ?? DEFAULT_MAX_DFA_STATES
  const litRes = dfaLiteral(partition, pattern, maxStates)
  if (!litRes.ok) return litRes
  const unionRes = dfaUnion(reDfaRes.dfa, litRes.dfa, maxStates)
  if (!unionRes.ok) return unionRes
  const nonEmpty = dfaComplement(dfaEpsilon(partition.minterms.length))
  const finalRes = dfaIntersect(unionRes.dfa, nonEmpty, maxStates)
  if (!finalRes.ok) return finalRes

  return {
    ok: true,
    dfa: finalRes.dfa,
    partition,
    regexSource: pmRe.source,
    regexFlags: pmRe.flags,
  }
}

/**
 * Direct RegExp-vs-RegExp equivalence check over a selectable Domain DFA and
 * alphabet profile, with mandatory live V8 RegExp.prototype.test verification.
 */
export function checkRegexEquivalence (
  leftRe: RegExp,
  rightRe: RegExp,
  options: {
    readonly domain?: DomainName
    readonly alphabetProfile?: AlphabetProfile
    readonly includeLineTerminators?: boolean
    readonly maxQuantifierExpansion?: number
    readonly maxDfaStates?: number
    readonly maxFormulaNodes?: number
    readonly maxProductStates?: number
  } = {}
):
  | {
      readonly status: 'equivalent' | 'non-equivalent'
      readonly typeIWitness: string | null
      readonly typeIIWitness: string | null
      readonly metrics: EquivalenceMetrics
    }
  | {
      readonly status: 'out-of-fragment'
      readonly side: 'left' | 'right' | 'both' | 'product'
      readonly reason: OutOfFragmentReason
      readonly detail: string
    } {
  const domain = options.domain ?? 'normalized-posix-path'
  const alphabet = resolveAlphabet({
    profile: options.alphabetProfile ?? 'printable-ascii',
    includeLineTerminators: options.includeLineTerminators ?? false,
  })
  const parseOpts: ParseRegexOptions = {
    alphabet,
    maxQuantifierExpansion: options.maxQuantifierExpansion ?? DEFAULT_MAX_QUANTIFIER_EXPANSION,
  }
  const budget: DfaBudget = {
    maxDfaStates: options.maxDfaStates ?? DEFAULT_MAX_DFA_STATES,
    maxFormulaNodes: options.maxFormulaNodes ?? DEFAULT_MAX_FORMULA_NODES,
  }
  const maxProductStates = options.maxProductStates ?? DEFAULT_MAX_PRODUCT_STATES

  const parsedLeft = parseRegex(leftRe, parseOpts)
  const parsedRight = parseRegex(rightRe, parseOpts)
  if (!parsedLeft.ok && !parsedRight.ok) {
    return {
      status: 'out-of-fragment',
      side: 'both',
      reason: parsedLeft.reason,
      detail: `left: ${parsedLeft.detail}; right: ${parsedRight.detail}`,
    }
  }
  if (!parsedLeft.ok) {
    return { status: 'out-of-fragment', side: 'left', reason: parsedLeft.reason, detail: parsedLeft.detail }
  }
  if (!parsedRight.ok) {
    return { status: 'out-of-fragment', side: 'right', reason: parsedRight.reason, detail: parsedRight.detail }
  }

  const allCharSets: CharSet[] = [
    ...parsedLeft.charSets,
    ...parsedRight.charSets,
    ...getDomainCharSets(domain),
  ]
  const partition = partitionMinterms(allCharSets, alphabet)
  const dfaD = buildDomainDfa(domain, partition)

  const compLeft = compileRegexToDfa(parsedLeft, partition, budget)
  if (!compLeft.ok) {
    return { status: 'out-of-fragment', side: 'left', reason: compLeft.reason, detail: compLeft.detail }
  }
  const compRight = compileRegexToDfa(parsedRight, partition, budget)
  if (!compRight.ok) {
    return { status: 'out-of-fragment', side: 'right', reason: compRight.reason, detail: compRight.detail }
  }

  const bfs = findShortestWitnesses(compLeft.dfa, compRight.dfa, dfaD, partition, maxProductStates)
  if (!bfs.ok) {
    return { status: 'out-of-fragment', side: 'product', reason: bfs.reason, detail: bfs.detail }
  }

  for (const w of [bfs.typeIWitness, bfs.typeIIWitness]) {
    if (w === null) continue
    const lDfa = dfaAccepts(compLeft.dfa, partition, w)
    const rDfa = dfaAccepts(compRight.dfa, partition, w)
    const lRe = leftRe.test(w)
    const rRe = rightRe.test(w)
    if (lDfa !== lRe || rDfa !== rRe) {
      throw new Error(
        `Internal DFA soundness violation on witness ${JSON.stringify(w)}: ` +
        `left(dfa=${lDfa}, re=${lRe}) right(dfa=${rDfa}, re=${rRe})`
      )
    }
  }

  return {
    status: bfs.typeIWitness === null && bfs.typeIIWitness === null ? 'equivalent' : 'non-equivalent',
    typeIWitness: bfs.typeIWitness,
    typeIIWitness: bfs.typeIIWitness,
    metrics: {
      mintermCount: partition.minterms.length,
      leftDfaStates: compLeft.dfa.numStates,
      rightDfaStates: compRight.dfa.numStates,
      domainDfaStates: dfaD.numStates,
      productStatesExplored: bfs.productStatesExplored,
    },
  }
}

/**
 * Full glob equivalence decision procedure & globally shortest `≺`-minimal
 * witness finder across `regex-level`, `matcher-faithful`, and
 * `minimatch-self-audit` layers, with mandatory live JS empirical verification.
 */
export function checkGlobEquivalence (
  pattern: string,
  options: EquivalenceOptions = {}
): EquivalenceResult {
  const layer: EquivalenceLayer = options.layer ?? 'regex-level'
  const domain: DomainName = options.domain ?? 'normalized-posix-path'
  const alphabetProfile: AlphabetProfile = options.alphabetProfile ?? 'printable-ascii'
  const includeLineTerminators = Boolean(options.includeLineTerminators)
  const shared = options.options ?? {}
  const mmOpts: GlobMatcherOptions = { ...shared, ...(options.minimatchOptions ?? {}) }
  const pmOpts: GlobMatcherOptions = { ...shared, ...(options.picomatchOptions ?? {}) }

  const alphabet = resolveAlphabet({ profile: alphabetProfile, includeLineTerminators })
  const parseOpts: ParseRegexOptions = {
    alphabet,
    maxQuantifierExpansion: options.maxQuantifierExpansion ?? DEFAULT_MAX_QUANTIFIER_EXPANSION,
  }
  const budget: DfaBudget = {
    maxDfaStates: options.maxDfaStates ?? DEFAULT_MAX_DFA_STATES,
    maxFormulaNodes: options.maxFormulaNodes ?? DEFAULT_MAX_FORMULA_NODES,
  }
  const maxStates = budget.maxDfaStates ?? DEFAULT_MAX_DFA_STATES
  const maxProductStates = options.maxProductStates ?? DEFAULT_MAX_PRODUCT_STATES

  const makeOutOfFragment = (
    side: 'left' | 'right' | 'both' | 'product',
    reason: OutOfFragmentReason,
    detail: string,
    leftRe: RegExp | null = null,
    rightRe: RegExp | null = null
  ): EquivalenceResult => ({
    status: 'out-of-fragment',
    pattern,
    layer,
    domain,
    alphabetProfile,
    includeLineTerminators,
    side,
    reason,
    detail,
    leftRegexSource: leftRe ? leftRe.source : null,
    leftRegexFlags: leftRe ? leftRe.flags : null,
    rightRegexSource: rightRe ? rightRe.source : null,
    rightRegexFlags: rightRe ? rightRe.flags : null,
  })

  // Validate option fragments upfront
  const mmOptCheck = validateMinimatchOptions(mmOpts)
  const pmOptCheck = layer === 'minimatch-self-audit'
    ? ({ ok: true } as const)
    : validatePicomatchOptions(pmOpts)

  if (!mmOptCheck.ok && !pmOptCheck.ok) {
    return makeOutOfFragment('both', 'unsupported-option', `${mmOptCheck.detail}; ${pmOptCheck.detail}`)
  }
  if (!mmOptCheck.ok) {
    return makeOutOfFragment('left', 'unsupported-option', mmOptCheck.detail)
  }
  if (!pmOptCheck.ok) {
    return makeOutOfFragment('right', 'unsupported-option', pmOptCheck.detail)
  }

  let leftLabel: string
  let rightLabel: string
  let leftRe: RegExp | null = null
  let rightRe: RegExp | null = null
  let dfaLeft: SymbolicDfa
  let dfaRight: SymbolicDfa
  let partition: MintermPartition
  let dfaD: SymbolicDfa
  // Underlying regex DFAs (when applicable) for hard RegExp soundness verification
  let leftReDfaForVerify: SymbolicDfa | null = null
  let rightReDfaForVerify: SymbolicDfa | null = null

  if (layer === 'regex-level') {
    leftLabel = 'minimatch.makeRe'
    rightLabel = 'picomatch.makeRe'

    let mmRe: RegExp | false = false
    let mmErr: string | null = null
    try {
      mmRe = minimatch.makeRe(pattern, { platform: 'linux', ...mmOpts } as MinimatchOptions)
    } catch (err) {
      mmErr = err instanceof Error ? err.message : String(err)
    }
    if (mmRe instanceof RegExp) {
      leftRe = mmRe
    }

    let pmRe: RegExp | null = null
    let pmErr: string | null = null
    try {
      pmRe = picomatch.makeRe(pattern, pmOpts)
    } catch (err) {
      pmErr = err instanceof Error ? err.message : String(err)
    }
    if (pmRe instanceof RegExp) {
      rightRe = pmRe
    }

    if (!leftRe && !rightRe) {
      return makeOutOfFragment(
        'both',
        'regex-compilation-failed',
        `minimatch.makeRe failed (${mmErr ?? 'returned false'}); picomatch.makeRe failed (${pmErr ?? 'null'})`
      )
    }
    if (!leftRe) {
      return makeOutOfFragment(
        'left',
        'regex-compilation-failed',
        mmErr ?? 'minimatch.makeRe() returned false',
        null,
        rightRe
      )
    }
    if (!rightRe) {
      return makeOutOfFragment(
        'right',
        'regex-compilation-failed',
        pmErr ?? 'picomatch.makeRe() failed',
        leftRe,
        null
      )
    }

    const parsedLeft = parseRegex(leftRe, parseOpts)
    const parsedRight = parseRegex(rightRe, parseOpts)
    if (!parsedLeft.ok && !parsedRight.ok) {
      return makeOutOfFragment(
        'both',
        parsedLeft.reason,
        `left: ${parsedLeft.detail}; right: ${parsedRight.detail}`,
        leftRe,
        rightRe
      )
    }
    if (!parsedLeft.ok) {
      return makeOutOfFragment('left', parsedLeft.reason, parsedLeft.detail, leftRe, rightRe)
    }
    if (!parsedRight.ok) {
      return makeOutOfFragment('right', parsedRight.reason, parsedRight.detail, leftRe, rightRe)
    }

    const allCharSets: CharSet[] = [
      ...parsedLeft.charSets,
      ...parsedRight.charSets,
      ...getDomainCharSets(domain),
    ]
    partition = partitionMinterms(allCharSets, alphabet)
    dfaD = buildDomainDfa(domain, partition)

    const compLeft = compileRegexToDfa(parsedLeft, partition, budget)
    if (!compLeft.ok) {
      return makeOutOfFragment('left', compLeft.reason, compLeft.detail, leftRe, rightRe)
    }
    const compRight = compileRegexToDfa(parsedRight, partition, budget)
    if (!compRight.ok) {
      return makeOutOfFragment('right', compRight.reason, compRight.detail, leftRe, rightRe)
    }

    dfaLeft = compLeft.dfa
    dfaRight = compRight.dfa
    leftReDfaForVerify = dfaLeft
    rightReDfaForVerify = dfaRight
  } else if (layer === 'matcher-faithful') {
    leftLabel = 'minimatch(set)'
    rightLabel = 'picomatch(faithful)'

    const prepMm = prepareMinimatchFaithful(pattern, mmOpts, parseOpts)
    let pmRe: RegExp | null = null
    let pmErr: string | null = null
    try {
      pmRe = picomatch.makeRe(pattern, pmOpts)
    } catch (err) {
      pmErr = err instanceof Error ? err.message : String(err)
    }
    if (pmRe instanceof RegExp) {
      rightRe = pmRe
    }
    if (prepMm.ok && prepMm.makeReObj instanceof RegExp) {
      leftRe = prepMm.makeReObj
    }

    if (!prepMm.ok && !rightRe) {
      return makeOutOfFragment(
        'both',
        prepMm.reason,
        `left: ${prepMm.detail}; right: ${pmErr ?? 'picomatch.makeRe failed'}`,
        leftRe,
        rightRe
      )
    }
    if (!prepMm.ok) {
      return makeOutOfFragment('left', prepMm.reason, prepMm.detail, leftRe, rightRe)
    }
    if (!rightRe) {
      return makeOutOfFragment(
        'right',
        'regex-compilation-failed',
        pmErr ?? 'picomatch.makeRe failed',
        leftRe,
        null
      )
    }

    const parsedPm = parseRegex(rightRe, parseOpts)
    if (!parsedPm.ok) {
      return makeOutOfFragment('right', parsedPm.reason, parsedPm.detail, leftRe, rightRe)
    }

    const allCharSets: CharSet[] = [
      ...prepMm.charSets,
      ...parsedPm.charSets,
      ...getDomainCharSets(domain),
    ]
    collectStringCharSets(pattern, allCharSets)
    partition = partitionMinterms(allCharSets, alphabet)
    dfaD = buildDomainDfa(domain, partition)

    const builtMm = buildPreparedMinimatchDfa(prepMm, partition, budget)
    if (!builtMm.ok) {
      return makeOutOfFragment('left', builtMm.reason, builtMm.detail, leftRe, rightRe)
    }
    const compPmRe = compileRegexToDfa(parsedPm, partition, budget)
    if (!compPmRe.ok) {
      return makeOutOfFragment('right', compPmRe.reason, compPmRe.detail, leftRe, rightRe)
    }
    rightReDfaForVerify = compPmRe.dfa

    const litRes = dfaLiteral(partition, pattern, maxStates)
    if (!litRes.ok) {
      return makeOutOfFragment('right', litRes.reason, litRes.detail, leftRe, rightRe)
    }
    const pmUnion = dfaUnion(compPmRe.dfa, litRes.dfa, maxStates)
    if (!pmUnion.ok) {
      return makeOutOfFragment('right', pmUnion.reason, pmUnion.detail, leftRe, rightRe)
    }
    const nonEmpty = dfaComplement(dfaEpsilon(partition.minterms.length))
    const pmFinal = dfaIntersect(pmUnion.dfa, nonEmpty, maxStates)
    if (!pmFinal.ok) {
      return makeOutOfFragment('right', pmFinal.reason, pmFinal.detail, leftRe, rightRe)
    }

    dfaLeft = builtMm.dfa
    dfaRight = pmFinal.dfa
  } else {
    // 'minimatch-self-audit': DFA(Minimatch.set) vs DFA(minimatch.makeRe)
    leftLabel = 'minimatch(set)'
    rightLabel = 'minimatch.makeRe'

    const prepMm = prepareMinimatchFaithful(pattern, mmOpts, parseOpts)
    if (!prepMm.ok) {
      return makeOutOfFragment('left', prepMm.reason, prepMm.detail)
    }
    if (!(prepMm.makeReObj instanceof RegExp)) {
      return makeOutOfFragment(
        'right',
        'regex-compilation-failed',
        'minimatch.makeRe() returned false'
      )
    }
    leftRe = prepMm.makeReObj
    rightRe = prepMm.makeReObj

    const parsedRe = parseRegex(rightRe, parseOpts)
    if (!parsedRe.ok) {
      return makeOutOfFragment('right', parsedRe.reason, parsedRe.detail, leftRe, rightRe)
    }

    const allCharSets: CharSet[] = [
      ...prepMm.charSets,
      ...parsedRe.charSets,
      ...getDomainCharSets(domain),
    ]
    partition = partitionMinterms(allCharSets, alphabet)
    dfaD = buildDomainDfa(domain, partition)

    const builtMm = buildPreparedMinimatchDfa(prepMm, partition, budget)
    if (!builtMm.ok) {
      return makeOutOfFragment('left', builtMm.reason, builtMm.detail, leftRe, rightRe)
    }
    const compRe = compileRegexToDfa(parsedRe, partition, budget)
    if (!compRe.ok) {
      return makeOutOfFragment('right', compRe.reason, compRe.detail, leftRe, rightRe)
    }

    dfaLeft = builtMm.dfa
    dfaRight = compRe.dfa
    rightReDfaForVerify = dfaRight
  }

  // Run Product Automaton FIFO BFS
  const bfs = findShortestWitnesses(dfaLeft, dfaRight, dfaD, partition, maxProductStates)
  if (!bfs.ok) {
    return makeOutOfFragment('product', bfs.reason, bfs.detail, leftRe, rightRe)
  }

  // Live JS matchers for empirical cross-verification gate
  const mmLive = (w: string): boolean =>
    minimatch(w, pattern, { platform: 'linux', ...mmOpts } as MinimatchOptions)
  const pmLiveFn = layer === 'minimatch-self-audit'
    ? null
    : picomatch(pattern, pmOpts)

  const verifyWitness = (w: string | null): WitnessEvidence | null => {
    if (w === null) return null

    const leftDfaVal = dfaAccepts(dfaLeft, partition, w)
    const rightDfaVal = dfaAccepts(dfaRight, partition, w)
    const domainVal = dfaAccepts(dfaD, partition, w)

    if (!domainVal) {
      throw new Error(
        `Internal domain soundness violation: witness ${JSON.stringify(w)} is not accepted by domain '${domain}'`
      )
    }

    const leftRegexVal = leftRe ? leftRe.test(w) : null
    const rightRegexVal = rightRe ? rightRe.test(w) : null

    // HARD INVARIANT: Any RegExp compiled to a Symbolic DFA MUST agree with V8 RegExp.prototype.test(w)!
    if (leftRe && leftReDfaForVerify) {
      const dfaReVal = dfaAccepts(leftReDfaForVerify, partition, w)
      if (dfaReVal !== leftRegexVal) {
        throw new Error(
          `Internal DFA-vs-RegExp soundness violation on left /${leftRe.source}/${leftRe.flags} ` +
          `for witness ${JSON.stringify(w)}: dfa=${dfaReVal}, re.test=${leftRegexVal}`
        )
      }
    }
    if (rightRe && rightReDfaForVerify) {
      const dfaReVal = dfaAccepts(rightReDfaForVerify, partition, w)
      if (dfaReVal !== rightRegexVal) {
        throw new Error(
          `Internal DFA-vs-RegExp soundness violation on right /${rightRe.source}/${rightRe.flags} ` +
          `for witness ${JSON.stringify(w)}: dfa=${dfaReVal}, re.test=${rightRegexVal}`
        )
      }
    }

    const leftLiveVal = mmLive(w)
    const rightLiveVal = layer === 'minimatch-self-audit'
      ? rightRegexVal
      : (pmLiveFn ? pmLiveFn(w) : null)

    // HARD INVARIANT for matcher-faithful & minimatch-self-audit: faithful DFA MUST agree with live JS matcher!
    if (layer === 'matcher-faithful') {
      if (leftDfaVal !== leftLiveVal) {
        throw new Error(
          `Internal minimatch-faithful DFA violation on pattern ${JSON.stringify(pattern)} ` +
          `witness ${JSON.stringify(w)}: dfa=${leftDfaVal}, minimatch()=${leftLiveVal}`
        )
      }
      if (rightDfaVal !== rightLiveVal) {
        throw new Error(
          `Internal picomatch-faithful DFA violation on pattern ${JSON.stringify(pattern)} ` +
          `witness ${JSON.stringify(w)}: dfa=${rightDfaVal}, picomatch()=${rightLiveVal}`
        )
      }
    } else if (layer === 'minimatch-self-audit') {
      if (leftDfaVal !== leftLiveVal) {
        throw new Error(
          `Internal minimatch-faithful DFA violation in self-audit on pattern ${JSON.stringify(pattern)} ` +
          `witness ${JSON.stringify(w)}: dfa=${leftDfaVal}, minimatch()=${leftLiveVal}`
        )
      }
      if (rightDfaVal !== rightRegexVal) {
        throw new Error(
          `Internal minimatch.makeRe DFA violation in self-audit on pattern ${JSON.stringify(pattern)} ` +
          `witness ${JSON.stringify(w)}: dfa=${rightDfaVal}, makeRe.test()=${rightRegexVal}`
        )
      }
    }

    const regexVerified = layer === 'regex-level'
      ? (leftRegexVal === leftDfaVal && rightRegexVal === rightDfaVal)
      : layer === 'minimatch-self-audit'
        ? (rightRegexVal === rightDfaVal)
        : (rightReDfaForVerify !== null && rightRegexVal !== null
            ? dfaAccepts(rightReDfaForVerify, partition, w) === rightRegexVal
            : true)

    const liveMatcherVerified = layer === 'minimatch-self-audit'
      ? (leftLiveVal === leftDfaVal && rightRegexVal === rightDfaVal)
      : (leftLiveVal === leftDfaVal && rightLiveVal === rightDfaVal)

    const regexVsMatcherDrift = layer === 'minimatch-self-audit'
      ? (leftLiveVal !== rightRegexVal)
      : ((leftRegexVal !== null && leftRegexVal !== leftLiveVal) ||
         (rightRegexVal !== null && rightRegexVal !== rightLiveVal))

    return {
      witness: w,
      length: w.length,
      leftDfa: leftDfaVal,
      rightDfa: rightDfaVal,
      leftRegex: leftRegexVal,
      rightRegex: rightRegexVal,
      leftLiveMatcher: leftLiveVal,
      rightLiveMatcher: rightLiveVal,
      regexVerified,
      liveMatcherVerified,
      regexVsMatcherDrift,
    }
  }

  const typeIWitness = verifyWitness(bfs.typeIWitness)
  const typeIIWitness = verifyWitness(bfs.typeIIWitness)

  const witnesses = [typeIWitness, typeIIWitness].filter(
    (x): x is WitnessEvidence => x !== null
  )
  const regexVerified = witnesses.every((w) => w.regexVerified)
  const liveMatcherVerified = witnesses.every((w) => w.liveMatcherVerified)
  const regexVsMatcherDrift = witnesses.some((w) => w.regexVsMatcherDrift)

  return {
    status: witnesses.length === 0 ? 'equivalent' : 'non-equivalent',
    pattern,
    layer,
    domain,
    alphabetProfile,
    includeLineTerminators,
    leftLabel,
    rightLabel,
    leftRegexSource: leftRe ? leftRe.source : null,
    leftRegexFlags: leftRe ? leftRe.flags : null,
    rightRegexSource: rightRe ? rightRe.source : null,
    rightRegexFlags: rightRe ? rightRe.flags : null,
    typeIWitness,
    typeIIWitness,
    regexVerified,
    liveMatcherVerified,
    regexVsMatcherDrift,
    metrics: {
      mintermCount: partition.minterms.length,
      leftDfaStates: dfaLeft.numStates,
      rightDfaStates: dfaRight.numStates,
      domainDfaStates: dfaD.numStates,
      productStatesExplored: bfs.productStatesExplored,
    },
  }
}
