'use strict'

export {}

// Stage 4 Symbolic Automata Equivalence & Globally Shortest Witness Finder.
//
// Evaluates `minimatch@10.2.6` vs `picomatch@4.0.5` over an explicitly defined
// regular-plus-lookahead-and-anchor fragment (`docs/GLOB-AUTOMATA-FRAGMENT.md`):
//   1. All unique disagreement patterns from `harnesses/glob-brackets.js` across
//      4 shared option profiles (`default`, `dot`, `posix`, `posix-strict`)
//      under BOTH `regex-level` and `matcher-faithful` layers on D_posix_norm.
//   2. Targeted formal probe catalog covering equivalence proofs, globally
//      shortest witnesses across D_posix_norm / D_segments / D_ascii,
//      line-terminator probes, extglobs, and out-of-fragment classification.
//   3. Internal `minimatch.set` vs `minimatch.makeRe` parity self-audit.
//
// Every emitted witness is empirically verified against live JS RegExp and
// live JS matchers. Zero copied constants.

import { type AlphabetProfile, resolveAlphabet } from '../lib/char-intervals'
import {
  type EquivalenceLayer,
  type EquivalenceResult,
  type GlobMatcherOptions,
  type WitnessEvidence,
  checkGlobEquivalence,
} from '../lib/glob-equivalence'
import { type OutOfFragmentReason, parseRegex } from '../lib/regex-ast'
import {
  type DomainName,
  compileRegexToDfa,
} from '../lib/symbolic-dfa'
import { partitionMinterms } from '../lib/char-intervals'

type GlobBracketsResult = {
  findings: Array<{
    pattern: string
    path: string
    minimatch: boolean
    picomatch: boolean
    dot: boolean
    bracketNegation: boolean
  }>
}

const globBrackets = require('./glob-brackets') as {
  run: (opts?: { seed?: number; cases?: number }) => GlobBracketsResult
}
const minimatchPkg = require('minimatch/package.json') as { version: string }
const picomatchPkg = require('picomatch/package.json') as { version: string }

export type OptionProfileSpec = {
  readonly id: 'default' | 'dot' | 'posix' | 'posix-strict'
  readonly label: string
  readonly minimatchOptions: GlobMatcherOptions
  readonly picomatchOptions: GlobMatcherOptions
}

export const OPTION_PROFILES: readonly OptionProfileSpec[] = [
  {
    id: 'default',
    label: 'default ({})',
    minimatchOptions: {},
    picomatchOptions: {},
  },
  {
    id: 'dot',
    label: '{ dot: true }',
    minimatchOptions: { dot: true },
    picomatchOptions: { dot: true },
  },
  {
    id: 'posix',
    label: 'picomatch { posix: true }',
    minimatchOptions: {},
    picomatchOptions: { posix: true },
  },
  {
    id: 'posix-strict',
    label: 'picomatch { posix: true, strictSlashes: true }',
    minimatchOptions: {},
    picomatchOptions: { posix: true, strictSlashes: true },
  },
]

export type CorpusWitnessSample = {
  readonly pattern: string
  readonly witness: string
  readonly length: number
  readonly regexVerified: boolean
  readonly liveMatcherVerified: boolean
  readonly regexVsMatcherDrift: boolean
}

export type CorpusMatrixRow = {
  readonly layer: Exclude<EquivalenceLayer, 'minimatch-self-audit'>
  readonly profileId: OptionProfileSpec['id']
  readonly label: string
  readonly minimatchOptions: GlobMatcherOptions
  readonly picomatchOptions: GlobMatcherOptions
  readonly totalPatterns: number
  readonly equivalentCount: number
  readonly nonEquivalentCount: number
  readonly outOfFragmentCount: number
  readonly typeICount: number
  readonly typeIICount: number
  readonly bothDirectionsCount: number
  readonly regexVerifiedCount: number
  readonly liveVerifiedNonEqCount: number
  readonly regexVsMatcherDriftCount: number
  readonly maxLeftDfaStates: number
  readonly maxRightDfaStates: number
  readonly maxProductStatesExplored: number
  readonly shortestTypeISample: CorpusWitnessSample | null
  readonly shortestTypeIISample: CorpusWitnessSample | null
  readonly equivalentSamples: readonly string[]
}

export type TargetedProbeEntry = {
  readonly id: string
  readonly description: string
  readonly upstreamNote: string
  readonly result: EquivalenceResult
}

export type OutOfFragmentProbeEntry = {
  readonly id: string
  readonly kind: 'regex' | 'dfa-budget' | 'glob-option'
  readonly input: string
  readonly expectedReason: OutOfFragmentReason
  readonly actualReason: OutOfFragmentReason | null
  readonly matched: boolean
  readonly detail: string
}

export type SelfAuditSample = {
  readonly pattern: string
  readonly status: 'equivalent' | 'non-equivalent' | 'out-of-fragment'
  readonly typeIWitness: string | null
  readonly typeIIWitness: string | null
  readonly regexVerified: boolean
  readonly liveMatcherVerified: boolean
  readonly note?: string
}

export type MinimatchSelfAuditSummary = {
  readonly corpusTotal: number
  readonly equivalentCount: number
  readonly nonEquivalentCount: number
  readonly outOfFragmentCount: number
  readonly typeICount: number
  readonly typeIICount: number
  readonly corpusSamples: readonly SelfAuditSample[]
  readonly targetedProbes: readonly SelfAuditSample[]
}

export type AutomataEquivalenceReport = {
  readonly name: string
  readonly provenance: {
    readonly minimatchVersion: string
    readonly picomatchVersion: string
    readonly nodeVersion: string
    readonly platform: string
    readonly alphabetProfile: AlphabetProfile
    readonly defaultDomain: DomainName
    readonly corpusSource: string
    readonly corpusSeed: number
    readonly corpusCasesPerOption: number
    readonly uniqueCorpusPatterns: number
  }
  readonly corpusMatrix: readonly CorpusMatrixRow[]
  readonly targetedProbes: readonly TargetedProbeEntry[]
  readonly outOfFragmentProbes: readonly OutOfFragmentProbeEntry[]
  readonly minimatchSelfAudit: MinimatchSelfAuditSummary
  readonly soundness: {
    readonly totalEquivalenceChecks: number
    readonly totalWitnessesVerified: number
    readonly internalRegexMismatches: number
    readonly matcherFaithfulMismatches: number
  }
}

function pickBetterSample (
  current: CorpusWitnessSample | null,
  pattern: string,
  ev: WitnessEvidence | null
): CorpusWitnessSample | null {
  if (!ev) return current
  const candidate: CorpusWitnessSample = {
    pattern,
    witness: ev.witness,
    length: ev.length,
    regexVerified: ev.regexVerified,
    liveMatcherVerified: ev.liveMatcherVerified,
    regexVsMatcherDrift: ev.regexVsMatcherDrift,
  }
  if (!current) return candidate
  if (candidate.length !== current.length) {
    return candidate.length < current.length ? candidate : current
  }
  if (candidate.pattern.length !== current.pattern.length) {
    return candidate.pattern.length < current.pattern.length ? candidate : current
  }
  if (candidate.pattern !== current.pattern) {
    return candidate.pattern < current.pattern ? candidate : current
  }
  return candidate.witness < current.witness ? candidate : current
}

function buildTargetedProbes (): TargetedProbeEntry[] {
  const specs: Array<{
    id: string
    description: string
    upstreamNote: string
    pattern: string
    options: Parameters<typeof checkGlobEquivalence>[1]
  }> = [
    {
      id: 'bracket-negation-default-regex',
      description: '[!a] default options (regex-level, D_posix_norm)',
      upstreamNote: 'picomatch#187 / merged PR #196 (unreleased through npm 4.0.7)',
      pattern: '[!a]',
      options: { layer: 'regex-level', domain: 'normalized-posix-path' },
    },
    {
      id: 'bracket-negation-posix-strict-regex',
      description: '[!a] { posix: true, strictSlashes: true } (regex-level, D_posix_norm)',
      upstreamNote: 'Formal equivalence proof over all strings in D_posix_norm',
      pattern: '[!a]',
      options: {
        picomatchOptions: { posix: true, strictSlashes: true },
        layer: 'regex-level',
        domain: 'normalized-posix-path',
      },
    },
    {
      id: 'bracket-negation-posix-strict-faithful',
      description: '[!a] { posix: true, strictSlashes: true } (matcher-faithful, D_posix_norm)',
      upstreamNote: 'picomatch#71 (open) / PR #219: input === glob literal short-circuit',
      pattern: '[!a]',
      options: {
        picomatchOptions: { posix: true, strictSlashes: true },
        layer: 'matcher-faithful',
        domain: 'normalized-posix-path',
      },
    },
    {
      id: 'bracket-negation-d-segments',
      description: '[!a] { posix: true, strictSlashes: true } (regex-level, D_segments)',
      upstreamNote: 'picomatch PR #253 (open): negated bracket matches leading "." segment',
      pattern: '[!a]',
      options: {
        picomatchOptions: { posix: true, strictSlashes: true },
        layer: 'regex-level',
        domain: 'nonempty-segments',
      },
    },
    {
      id: 'leading-negated-bracket-star',
      description: '[!a]* { posix: true, strictSlashes: true } (regex-level, D_posix_norm)',
      upstreamNote: 'picomatch PR #253 (open): leading negated bracket matches dotfiles like ".a"',
      pattern: '[!a]*',
      options: {
        picomatchOptions: { posix: true, strictSlashes: true },
        layer: 'regex-level',
        domain: 'normalized-posix-path',
      },
    },
    {
      id: 'leading-negated-bracket-lit',
      description: '[!a]b { posix: true, strictSlashes: true } (regex-level, D_posix_norm)',
      upstreamNote: 'picomatch PR #253 (open): leading negated bracket matches ".b"',
      pattern: '[!a]b',
      options: {
        picomatchOptions: { posix: true, strictSlashes: true },
        layer: 'regex-level',
        domain: 'normalized-posix-path',
      },
    },
    {
      id: 'leading-positive-dot-bracket',
      description: '[a.]b { posix: true, strictSlashes: true } (regex-level, D_posix_norm)',
      upstreamNote: 'Positive bracket with "." matches ".b" in picomatch vs POSIX/bash/minimatch literal-dot rule',
      pattern: '[a.]b',
      options: {
        picomatchOptions: { posix: true, strictSlashes: true },
        layer: 'regex-level',
        domain: 'normalized-posix-path',
      },
    },
    {
      id: 'literal-bracket-segment',
      description: '[!a]/[ab] { posix: true, strictSlashes: true } (regex-level, D_posix_norm)',
      upstreamNote: 'picomatch lib/parse.js compiles [ab] to (?:\\[ab\\]|[ab]) matching literal "[ab]" (distinct from #71 / PR #219 input === glob in lib/picomatch.js)',
      pattern: '[!a]/[ab]',
      options: {
        picomatchOptions: { posix: true, strictSlashes: true },
        layer: 'regex-level',
        domain: 'normalized-posix-path',
      },
    },
    {
      id: 'star-dot-star-trailing-dot',
      description: '*.* { posix: true, strictSlashes: true } (regex-level, D_posix_norm)',
      upstreamNote: 'picomatch#207 (open) / PR #208: fastpath (?=.) rejects trailing-dot "a."',
      pattern: '*.*',
      options: {
        picomatchOptions: { posix: true, strictSlashes: true },
        layer: 'regex-level',
        domain: 'normalized-posix-path',
      },
    },
    {
      id: 'star-dot-star-fastpaths-false',
      description: '*.* { posix: true, strictSlashes: true, fastpaths: false } (matcher-faithful, D_posix_norm)',
      upstreamNote: 'Formal proof that disabling picomatch fastpaths resolves picomatch#207 on D_posix_norm',
      pattern: '*.*',
      options: {
        picomatchOptions: { posix: true, strictSlashes: true, fastpaths: false },
        layer: 'matcher-faithful',
        domain: 'normalized-posix-path',
      },
    },
    {
      id: 'trailing-globstar-default-faithful',
      description: 'a/** default options (matcher-faithful, D_posix_norm)',
      upstreamNote: 'Documented dialect: picomatch matches bare "a" unless strictSlashes: true',
      pattern: 'a/**',
      options: { layer: 'matcher-faithful', domain: 'normalized-posix-path' },
    },
    {
      id: 'trailing-globstar-posix-strict-faithful',
      description: 'a/** { posix: true, strictSlashes: true } (matcher-faithful, D_posix_norm)',
      upstreamNote: 'Formal matcher-faithful equivalence proof over D_posix_norm',
      pattern: 'a/**',
      options: {
        picomatchOptions: { posix: true, strictSlashes: true },
        layer: 'matcher-faithful',
        domain: 'normalized-posix-path',
      },
    },
    {
      id: 'globstar-newline-d-posix',
      description: '** with line terminators (matcher-faithful, D_posix_norm)',
      upstreamNote: 'picomatch#281 (open) / merged PR #202 (unreleased on npm through 4.0.7): unflagged "." excludes "\\n" in picomatch **',
      pattern: '**',
      options: {
        includeLineTerminators: true,
        layer: 'matcher-faithful',
        domain: 'normalized-posix-path',
      },
    },
    {
      id: 'globstar-unrestricted-ascii',
      description: '** with line terminators (matcher-faithful, D_ascii)',
      upstreamNote: 'D_ascii exposes shortest empty-string "" drift (minimatch true, picomatch false)',
      pattern: '**',
      options: {
        includeLineTerminators: true,
        layer: 'matcher-faithful',
        domain: 'unrestricted-ascii',
      },
    },
    {
      id: 'posix-alpha-out-of-fragment',
      description: '[[:alpha:]] default options (regex-level, D_posix_norm)',
      upstreamNote: 'Explicit out-of-fragment: minimatch emits \\p{L}\\p{Nl} under /u',
      pattern: '[[:alpha:]]',
      options: { layer: 'regex-level', domain: 'normalized-posix-path' },
    },
    {
      id: 'extglob-negation-bang',
      description: '!(a) { posix: true, strictSlashes: true } (matcher-faithful, D_posix_norm)',
      upstreamNote: 'Dialect drift: minimatch parses leading "!" as negation of "(a)"; picomatch parses extglob',
      pattern: '!(a)',
      options: {
        picomatchOptions: { posix: true, strictSlashes: true },
        layer: 'matcher-faithful',
        domain: 'normalized-posix-path',
      },
    },
    {
      id: 'extglob-negation-nonegate',
      description: '!(a) { nonegate: true, posix: true, strictSlashes: true } (matcher-faithful, D_posix_norm)',
      upstreamNote: 'With nonegate: true both parse extglob !(a), yet picomatch matches dotfile ".a" under dot: false',
      pattern: '!(a)',
      options: {
        minimatchOptions: { nonegate: true },
        picomatchOptions: { nonegate: true, posix: true, strictSlashes: true },
        layer: 'matcher-faithful',
        domain: 'normalized-posix-path',
      },
    },
    {
      id: 'full-bmp-bracket-posix-strict',
      description: '[!a] { posix: true, strictSlashes: true } (regex-level, D_posix_norm, full-bmp)',
      upstreamNote: 'Formal equivalence proof over all 65,536 UTF-16 BMP code units (4 congruence minterms)',
      pattern: '[!a]',
      options: {
        picomatchOptions: { posix: true, strictSlashes: true },
        layer: 'regex-level',
        domain: 'normalized-posix-path',
        alphabetProfile: 'full-bmp',
      },
    },
    {
      id: 'extglob-at-alt',
      description: '@(a|b) { posix: true, strictSlashes: true } (regex-level, D_posix_norm)',
      upstreamNote: 'Formal equivalence proof for extglob @(a|b) on D_posix_norm',
      pattern: '@(a|b)',
      options: {
        picomatchOptions: { posix: true, strictSlashes: true },
        layer: 'regex-level',
        domain: 'normalized-posix-path',
      },
    },
    {
      id: 'extglob-qmark',
      description: '?(a) { posix: true, strictSlashes: true } (regex-level, D_posix_norm)',
      upstreamNote: 'Formal equivalence proof for extglob ?(a) on D_posix_norm',
      pattern: '?(a)',
      options: {
        picomatchOptions: { posix: true, strictSlashes: true },
        layer: 'regex-level',
        domain: 'normalized-posix-path',
      },
    },
    {
      id: 'extglob-plus',
      description: '+(a) { posix: true, strictSlashes: true } (regex-level, D_posix_norm)',
      upstreamNote: 'Formal equivalence proof for extglob +(a) on D_posix_norm',
      pattern: '+(a)',
      options: {
        picomatchOptions: { posix: true, strictSlashes: true },
        layer: 'regex-level',
        domain: 'normalized-posix-path',
      },
    },
    {
      id: 'extglob-star',
      description: '*(a) { posix: true, strictSlashes: true } (regex-level, D_posix_norm)',
      upstreamNote: 'Formal equivalence proof for extglob *(a) on D_posix_norm',
      pattern: '*(a)',
      options: {
        picomatchOptions: { posix: true, strictSlashes: true },
        layer: 'regex-level',
        domain: 'normalized-posix-path',
      },
    },
  ]

  return specs.map((spec) => ({
    id: spec.id,
    description: spec.description,
    upstreamNote: spec.upstreamNote,
    result: checkGlobEquivalence(spec.pattern, spec.options),
  }))
}

function buildOutOfFragmentProbes (): OutOfFragmentProbeEntry[] {
  const entries: OutOfFragmentProbeEntry[] = []

  const regexCases: Array<{
    id: string
    source: string
    flags: string
    alphabetProfile?: AlphabetProfile
    expectedReason: OutOfFragmentReason
  }> = [
    { id: 'lookbehind', source: '(?<=a)b', flags: '', expectedReason: 'unsupported-lookbehind' },
    { id: 'backreference', source: '(a)\\1', flags: '', expectedReason: 'unsupported-backreference' },
    { id: 'word-boundary', source: '\\ba\\b', flags: '', expectedReason: 'unsupported-word-boundary' },
    { id: 'unicode-flag', source: '^a$', flags: 'u', expectedReason: 'unsupported-flag' },
    { id: 'full-bmp-nocase', source: '^a$', flags: 'i', alphabetProfile: 'full-bmp', expectedReason: 'unsupported-flag' },
    { id: 'inline-modifier', source: '(?i:a)', flags: '', expectedReason: 'unsupported-inline-modifier' },
    { id: 'quantifier-bound', source: '^a{100}$', flags: '', expectedReason: 'quantifier-bound-exceeded' },
    { id: 'parse-error', source: '[a', flags: '', expectedReason: 'parse-error' },
  ]

  for (const c of regexCases) {
    const res = parseRegex(c.source, c.flags, { alphabetProfile: c.alphabetProfile ?? 'printable-ascii' })
    const actualReason = res.ok ? null : res.reason
    entries.push({
      id: c.id,
      kind: 'regex',
      input: `/${c.source}/${c.flags}${c.alphabetProfile ? ` (${c.alphabetProfile})` : ''}`,
      expectedReason: c.expectedReason,
      actualReason,
      matched: actualReason === c.expectedReason,
      detail: res.ok ? 'unexpectedly parsed' : res.detail,
    })
  }

  // Tight DFA state budget probe
  const parsed = parseRegex('^a.*b$')
  if (parsed.ok) {
    const part = partitionMinterms(parsed.charSets, resolveAlphabet('printable-ascii'))
    const dfaRes = compileRegexToDfa(parsed, part, { maxDfaStates: 2 })
    const actualReason = dfaRes.ok ? null : dfaRes.reason
    entries.push({
      id: 'state-limit-budget',
      kind: 'dfa-budget',
      input: '/^a.*b$/ (maxDfaStates=2)',
      expectedReason: 'state-limit-exceeded',
      actualReason,
      matched: actualReason === 'state-limit-exceeded',
      detail: dfaRes.ok ? 'unexpectedly compiled within 2 states' : dfaRes.detail,
    })
  }

  // Non-shared matcher option probe
  const optRes = checkGlobEquivalence('[!a]', {
    minimatchOptions: { matchBase: true },
    layer: 'matcher-faithful',
  })
  const optReason = optRes.status === 'out-of-fragment' ? optRes.reason : null
  entries.push({
    id: 'unsupported-option-matchbase',
    kind: 'glob-option',
    input: '[!a] with minimatch { matchBase: true }',
    expectedReason: 'unsupported-option',
    actualReason: optReason,
    matched: optReason === 'unsupported-option',
    detail: optRes.status === 'out-of-fragment' ? optRes.detail : 'unexpectedly accepted',
  })

  return entries
}

export function buildAutomataEquivalenceReport (
  opts: { readonly seed?: number; readonly cases?: number } = {}
): AutomataEquivalenceReport {
  const seed = opts.seed ?? 3
  const cases = opts.cases ?? 20000
  const source = globBrackets.run({ seed, cases })
  const uniquePatterns = Array.from(new Set(source.findings.map((f) => f.pattern))).sort()

  let totalEquivalenceChecks = 0
  let totalWitnessesVerified = 0
  let internalRegexMismatches = 0
  let matcherFaithfulMismatches = 0

  const countResult = (r: EquivalenceResult): void => {
    totalEquivalenceChecks++
    if (r.status === 'non-equivalent') {
      const witnesses = [r.typeIWitness, r.typeIIWitness].filter(
        (w): w is WitnessEvidence => w !== null
      )
      for (const w of witnesses) {
        totalWitnessesVerified++
        if (!w.regexVerified) {
          internalRegexMismatches++
        }
        if (
          (r.layer === 'matcher-faithful' || r.layer === 'minimatch-self-audit') &&
          !w.liveMatcherVerified
        ) {
          matcherFaithfulMismatches++
        }
      }
    }
  }

  const corpusMatrix: CorpusMatrixRow[] = []
  const layers: ReadonlyArray<Exclude<EquivalenceLayer, 'minimatch-self-audit'>> = [
    'regex-level',
    'matcher-faithful',
  ]

  for (const layer of layers) {
    for (const profile of OPTION_PROFILES) {
      let equivalentCount = 0
      let nonEquivalentCount = 0
      let outOfFragmentCount = 0
      let typeICount = 0
      let typeIICount = 0
      let bothDirectionsCount = 0
      let regexVerifiedCount = 0
      let liveVerifiedNonEqCount = 0
      let regexVsMatcherDriftCount = 0
      let maxLeftDfaStates = 0
      let maxRightDfaStates = 0
      let maxProductStatesExplored = 0
      let shortestTypeISample: CorpusWitnessSample | null = null
      let shortestTypeIISample: CorpusWitnessSample | null = null
      const equivalentSamples: string[] = []

      for (const pattern of uniquePatterns) {
        const res = checkGlobEquivalence(pattern, {
          minimatchOptions: profile.minimatchOptions,
          picomatchOptions: profile.picomatchOptions,
          layer,
          domain: 'normalized-posix-path',
          alphabetProfile: 'printable-ascii',
        })
        countResult(res)

        if (res.status === 'out-of-fragment') {
          outOfFragmentCount++
          continue
        }

        if (res.metrics.leftDfaStates > maxLeftDfaStates) maxLeftDfaStates = res.metrics.leftDfaStates
        if (res.metrics.rightDfaStates > maxRightDfaStates) maxRightDfaStates = res.metrics.rightDfaStates
        if (res.metrics.productStatesExplored > maxProductStatesExplored) {
          maxProductStatesExplored = res.metrics.productStatesExplored
        }

        if (res.regexVerified) regexVerifiedCount++
        if (res.regexVsMatcherDrift) regexVsMatcherDriftCount++

        if (res.status === 'equivalent') {
          equivalentCount++
          if (equivalentSamples.length < 5) {
            equivalentSamples.push(pattern)
          }
        } else {
          nonEquivalentCount++
          if (res.liveMatcherVerified) liveVerifiedNonEqCount++
          if (res.typeIWitness) {
            typeICount++
            shortestTypeISample = pickBetterSample(shortestTypeISample, pattern, res.typeIWitness)
          }
          if (res.typeIIWitness) {
            typeIICount++
            shortestTypeIISample = pickBetterSample(shortestTypeIISample, pattern, res.typeIIWitness)
          }
          if (res.typeIWitness && res.typeIIWitness) {
            bothDirectionsCount++
          }
        }
      }

      corpusMatrix.push({
        layer,
        profileId: profile.id,
        label: profile.label,
        minimatchOptions: profile.minimatchOptions,
        picomatchOptions: profile.picomatchOptions,
        totalPatterns: uniquePatterns.length,
        equivalentCount,
        nonEquivalentCount,
        outOfFragmentCount,
        typeICount,
        typeIICount,
        bothDirectionsCount,
        regexVerifiedCount,
        liveVerifiedNonEqCount,
        regexVsMatcherDriftCount,
        maxLeftDfaStates,
        maxRightDfaStates,
        maxProductStatesExplored,
        shortestTypeISample,
        shortestTypeIISample,
        equivalentSamples,
      })
    }
  }

  const targetedProbes = buildTargetedProbes()
  for (const probe of targetedProbes) {
    countResult(probe.result)
  }

  const outOfFragmentProbes = buildOutOfFragmentProbes()

  // Minimatch internal self-audit: DFA(Minimatch.set) vs DFA(minimatch.makeRe)
  let saEq = 0
  let saNeq = 0
  let saOof = 0
  let saTypeI = 0
  let saTypeII = 0
  const saCorpusSamples: SelfAuditSample[] = []

  for (const pattern of uniquePatterns) {
    const res = checkGlobEquivalence(pattern, {
      layer: 'minimatch-self-audit',
      domain: 'normalized-posix-path',
      alphabetProfile: 'printable-ascii',
    })
    countResult(res)
    if (res.status === 'out-of-fragment') {
      saOof++
    } else if (res.status === 'equivalent') {
      saEq++
    } else {
      saNeq++
      if (res.typeIWitness) saTypeI++
      if (res.typeIIWitness) saTypeII++
      if (saCorpusSamples.length < 10) {
        saCorpusSamples.push({
          pattern,
          status: res.status,
          typeIWitness: res.typeIWitness ? res.typeIWitness.witness : null,
          typeIIWitness: res.typeIIWitness ? res.typeIIWitness.witness : null,
          regexVerified: res.regexVerified,
          liveMatcherVerified: res.liveMatcherVerified,
        })
      }
    }
  }

  const saTargetedSpecs: Array<{
    pattern: string
    includeLineTerminators?: boolean
    note: string
  }> = [
    { pattern: 'a/**', note: 'trailing /** optional group lets makeRe accept bare "a"' },
    { pattern: '*b/**', note: 'trailing /** optional group lets makeRe accept bare "b"' },
    { pattern: '*/**/[!a]', note: 'middle /**/ twoStarNoDot leaks dotfile segment "a/.a/b"' },
    { pattern: '**/a/**/.b', note: 'multi-globstar #matchGlobStarBodySections checks tail against dot rule' },
    { pattern: '[!a]', note: 'single-segment bracket: set and makeRe agree on D_posix_norm' },
    {
      pattern: '**',
      includeLineTerminators: true,
      note: 'newline in D_posix_norm: minimatch() accepts "\\n" while makeRe "." rejects it',
    },
  ]

  const saTargetedProbes: SelfAuditSample[] = saTargetedSpecs.map((spec) => {
    const res = checkGlobEquivalence(spec.pattern, {
      layer: 'minimatch-self-audit',
      domain: 'normalized-posix-path',
      alphabetProfile: 'printable-ascii',
      includeLineTerminators: Boolean(spec.includeLineTerminators),
    })
    countResult(res)
    if (res.status === 'out-of-fragment') {
      return {
        pattern: spec.pattern,
        status: 'out-of-fragment',
        typeIWitness: null,
        typeIIWitness: null,
        regexVerified: false,
        liveMatcherVerified: false,
        note: `${spec.note} (${res.reason})`,
      }
    }
    return {
      pattern: spec.pattern,
      status: res.status,
      typeIWitness: res.typeIWitness ? res.typeIWitness.witness : null,
      typeIIWitness: res.typeIIWitness ? res.typeIIWitness.witness : null,
      regexVerified: res.regexVerified,
      liveMatcherVerified: res.liveMatcherVerified,
      note: spec.note,
    }
  })

  return {
    name: 'Symbolic Automata Equivalence & Globally Shortest Witness Finder (Stage 4)',
    provenance: {
      minimatchVersion: minimatchPkg.version,
      picomatchVersion: picomatchPkg.version,
      nodeVersion: process.version,
      platform: process.platform,
      alphabetProfile: 'printable-ascii',
      defaultDomain: 'normalized-posix-path',
      corpusSource: 'harnesses/glob-brackets.js',
      corpusSeed: seed,
      corpusCasesPerOption: cases,
      uniqueCorpusPatterns: uniquePatterns.length,
    },
    corpusMatrix,
    targetedProbes,
    outOfFragmentProbes,
    minimatchSelfAudit: {
      corpusTotal: uniquePatterns.length,
      equivalentCount: saEq,
      nonEquivalentCount: saNeq,
      outOfFragmentCount: saOof,
      typeICount: saTypeI,
      typeIICount: saTypeII,
      corpusSamples: saCorpusSamples,
      targetedProbes: saTargetedProbes,
    },
    soundness: {
      totalEquivalenceChecks,
      totalWitnessesVerified,
      internalRegexMismatches,
      matcherFaithfulMismatches,
    },
  }
}

function fmtWitness (w: string | null): string {
  return w === null ? '∅ (proven)' : `\`${escapeMdCell(JSON.stringify(w))}\` (len ${w.length})`
}

function escapeMdCell (text: string): string {
  return text.replace(/\|/g, '\\|')
}

export function renderMarkdown (report: AutomataEquivalenceReport): string {
  const lines: string[] = []
  const p = report.provenance

  lines.push(`# ${report.name}`)
  lines.push('')
  lines.push(
    `Targets: \`minimatch@${p.minimatchVersion}\` vs \`picomatch@${p.picomatchVersion}\` ` +
    `| Node \`${p.nodeVersion}\` (\`${p.platform}\`) ` +
    `| Default alphabet: \`${p.alphabetProfile}\` | Default domain: \`${p.defaultDomain}\``
  )
  lines.push('')
  lines.push(
    `Corpus: \`${p.uniqueCorpusPatterns}\` unique disagreement patterns derived live from ` +
    `\`${p.corpusSource}\` (\`seed=${p.corpusSeed}\`, \`${p.corpusCasesPerOption.toLocaleString()}\` cases/option). ` +
    `Total formal equivalence checks: **${report.soundness.totalEquivalenceChecks.toLocaleString()}**; ` +
    `empirically verified shortest witnesses: **${report.soundness.totalWitnessesVerified.toLocaleString()}**; ` +
    `internal DFA-vs-RegExp mismatches: **${report.soundness.internalRegexMismatches}**; ` +
    `matcher-faithful mismatches: **${report.soundness.matcherFaithfulMismatches}**.`
  )
  lines.push('')
  lines.push('## 1. Corpus Equivalence Matrix (`D_posix_norm`, `printable-ascii`)')
  lines.push('')
  lines.push('| Layer | Option Profile | Equivalent | Non-Eq | OOF | Type I | Type II | Live-Verified (Non-Eq) | `makeRe`≠Live | Shortest Type I | Shortest Type II |')
  lines.push('|---|---|---:|---:|---:|---:|---:|---:|---:|---|---|')
  for (const row of report.corpusMatrix) {
    const s1 = row.shortestTypeISample
      ? `\`${escapeMdCell(row.shortestTypeISample.pattern)}\` → \`${escapeMdCell(JSON.stringify(row.shortestTypeISample.witness))}\``
      : '—'
    const s2 = row.shortestTypeIISample
      ? `\`${escapeMdCell(row.shortestTypeIISample.pattern)}\` → \`${escapeMdCell(JSON.stringify(row.shortestTypeIISample.witness))}\``
      : '—'
    lines.push(
      `| \`${row.layer}\` | ${escapeMdCell(row.label)} | ${row.equivalentCount} | ${row.nonEquivalentCount} | ` +
      `${row.outOfFragmentCount} | ${row.typeICount} | ${row.typeIICount} | ` +
      `${row.liveVerifiedNonEqCount}/${row.nonEquivalentCount} | ${row.regexVsMatcherDriftCount} | ${s1} | ${s2} |`
    )
  }
  lines.push('')
  lines.push(
    '*Note:* `Live-Verified (Non-Eq)` counts only `Non-Eq` patterns whose emitted witnesses agree with live ' +
    '`minimatch()` / `picomatch()`. On `regex-level`, `Equivalent` rows emit zero witnesses and are not counted ' +
    'as live-matcher agreement (many still diverge at runtime via `picomatch` `input === glob`, as shown by `matcher-faithful`).'
  )
  lines.push('')
  lines.push('## 2. Targeted Formal Probes (Globally Shortest `≺`-Minimal Witnesses & Equivalence Proofs)')
  lines.push('')
  lines.push('| Probe | Pattern | Layer | Domain | Status | Type I (`mm \\ pm`) | Type II (`pm \\ mm`) | Notes |')
  lines.push('|---|---|---|---|---|---|---|---|')
  for (const entry of report.targetedProbes) {
    const r = entry.result
    if (r.status === 'out-of-fragment') {
      lines.push(
        `| \`${entry.id}\` | \`${escapeMdCell(r.pattern)}\` | \`${r.layer}\` | \`${r.domain}\` | ` +
        `\`out-of-fragment\` (\`${r.reason}\`) | — | — | ${escapeMdCell(entry.upstreamNote)} |`
      )
    } else {
      lines.push(
        `| \`${entry.id}\` | \`${escapeMdCell(r.pattern)}\` | \`${r.layer}\` | \`${r.domain}\` | ` +
        `**${r.status}** | ${fmtWitness(r.typeIWitness ? r.typeIWitness.witness : null)} | ` +
        `${fmtWitness(r.typeIIWitness ? r.typeIIWitness.witness : null)} | ${escapeMdCell(entry.upstreamNote)} |`
      )
    }
  }
  lines.push('')
  lines.push('## 3. `minimatch` Internal Parity Self-Audit (`Minimatch.set` vs `minimatch.makeRe`)')
  lines.push('')
  const sa = report.minimatchSelfAudit
  lines.push(
    `Across the \`${sa.corpusTotal}\` corpus patterns on \`D_posix_norm\`: ` +
    `**${sa.equivalentCount}** formally equivalent, **${sa.nonEquivalentCount}** non-equivalent ` +
    `(Type I: ${sa.typeICount}, Type II: ${sa.typeIICount}), **${sa.outOfFragmentCount}** out-of-fragment.`
  )
  lines.push('')
  lines.push('| Pattern | Status | Type I (`match \\ makeRe`) | Type II (`makeRe \\ match`) | Note |')
  lines.push('|---|---|---|---|---|')
  for (const s of sa.targetedProbes) {
    lines.push(
      `| \`${escapeMdCell(s.pattern)}\` | **${s.status}** | ${fmtWitness(s.typeIWitness)} | ${fmtWitness(s.typeIIWitness)} | ${escapeMdCell(s.note ?? '')} |`
    )
  }
  lines.push('')
  lines.push('## 4. Explicit `out-of-fragment` Guard Probes')
  lines.push('')
  lines.push('| Probe | Kind | Input | Expected Reason | Actual Reason | Pass |')
  lines.push('|---|---|---|---|---|---|')
  for (const o of report.outOfFragmentProbes) {
    lines.push(
      `| \`${o.id}\` | \`${o.kind}\` | \`${escapeMdCell(o.input)}\` | \`${o.expectedReason}\` | ` +
      `\`${o.actualReason ?? 'none'}\` | ${o.matched ? 'yes' : 'NO'} |`
    )
  }
  lines.push('')
  lines.push('## Scope & Soundness Boundary')
  lines.push('')
  lines.push(
    '- Formal equivalence proofs (`status: "equivalent"`) hold for all infinitely many strings in the ' +
    'selected Domain DFA `D` over the selected alphabet `Σ` (`printable-ascii` by default), strictly ' +
    'within the regular-plus-lookahead-and-anchor fragment defined in `docs/GLOB-AUTOMATA-FRAGMENT.md`.'
  )
  lines.push(
    '- Non-equivalence witnesses are mathematically guaranteed to be globally shortest and ' +
    '`≺`-lexicographically minimal within `D`, and are empirically cross-checked against live V8 ' +
    '`RegExp.prototype.test()` and live `minimatch()` / `picomatch()`.'
  )
  lines.push(
    '- Constructs outside the supported fragment (Unicode properties `/u`, lookbehinds, backreferences, ' +
    'word boundaries, inline modifiers, non-shared options, or state/formula budget limits) return ' +
    'structured `out-of-fragment` results rather than approximating.'
  )
  lines.push('')

  return lines.join('\n')
}

export function renderCompactJson (report: AutomataEquivalenceReport): string {
  return JSON.stringify(report)
}

if (require.main === module) {
  const report = buildAutomataEquivalenceReport()
  const asJson = process.argv.includes('--json')
  process.stdout.write(asJson ? `${renderCompactJson(report)}\n` : renderMarkdown(report))
}
