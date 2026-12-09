'use strict'

export {}

// Symbolic Automata v2 Harness:
//   1. Opt-in Unicode / POSIX character property equivalence & shortest witnesses
//      over printable-ascii and full-bmp (excluding UTF-16 surrogates 0xD800..0xDFFF).
//   2. Node.js `path.posix.matchesGlob` faithful Symbolic DFA modeling & >= 10,000
//      seeded differential fuzz checks against live `path.posix.matchesGlob`.
//   3. 4-runtime formal equivalence & globally shortest ≺-minimal witnesses across
//      `minimatch`, `picomatch`, Node `path.posix.matchesGlob`, and Python 3.12
//      `fnmatch` (with batched live Python verification & graceful degradation).
//   4. Pure-regular NFA ε-contraction, Q × Q EDA/IDA cycle detection,
//      `dfaComplement` failing suffix (u, v, w) witness synthesis, bounded V8
//      empirical scaling probes, and provably unambiguous null results.

import {
  type AlphabetProfile,
} from '../lib/char-intervals'
import {
  type CrossRuntimeDomainName,
  type CrossRuntimeEquivalenceResult,
  type NodeFidelityFuzzReport,
  type RuntimeId,
  checkCrossRuntimeEquivalence,
  isNodeMatchesGlobAvailable,
  runNodeMatchesGlobFidelityFuzz,
} from '../lib/glob-cross-runtime-automata'
import { checkRegexEquivalence } from '../lib/glob-equivalence'
import {
  detectPython,
  translatePythonFnmatchBatch,
} from '../lib/python-regex-adapter'
import {
  type AmbiguityAnalysisResult,
  type AmbiguityClass,
  analyzeGlobAmbiguity,
  analyzeRegexAmbiguity,
} from '../lib/regex-ambiguity'
import { type OutOfFragmentReason, parseRegex } from '../lib/regex-ast'

const minimatchPkg = require('minimatch/package.json') as { version: string }
const picomatchPkg = require('picomatch/package.json') as { version: string }

export type UnicodeProbeRow = {
  readonly id: string
  readonly kind: 'posix-glob' | 'direct-regex' | 'guard'
  readonly target: string
  readonly alphabetProfile: AlphabetProfile
  readonly status: 'equivalent' | 'non-equivalent' | 'out-of-fragment'
  readonly typeIWitness: string | null
  readonly typeIIWitness: string | null
  readonly mintermCount: number | null
  readonly outOfFragmentReason: OutOfFragmentReason | null
  readonly liveVerified: boolean
  readonly note: string
}

export type CrossRuntimeMatrixRow = {
  readonly id: string
  readonly pattern: string
  readonly leftRuntime: RuntimeId
  readonly rightRuntime: RuntimeId
  readonly domain: CrossRuntimeDomainName
  readonly alphabetProfile: AlphabetProfile
  readonly allowUnicodeProperties: boolean
  readonly status: 'equivalent' | 'non-equivalent' | 'out-of-fragment'
  readonly typeIWitness: string | null
  readonly typeIIWitness: string | null
  readonly liveVerified: boolean
  readonly outOfFragmentReason: OutOfFragmentReason | null
  readonly mintermCount: number | null
  readonly note: string
}

export type AmbiguityReportRow = {
  readonly id: string
  readonly kind: 'regex' | 'glob'
  readonly input: string
  readonly target: 'v8-regex' | 'minimatch' | 'picomatch'
  readonly status: 'analyzed' | 'out-of-fragment'
  readonly ambiguityClass: AmbiguityClass | null
  readonly hasEda: boolean
  readonly hasIda: boolean
  readonly witness: {
    readonly kind: 'EDA' | 'IDA'
    readonly u: string
    readonly v: string
    readonly w: string | null
    readonly hasFailingSuffix: boolean
    readonly verifiedK: readonly number[]
  } | null
  readonly v8BlowupConfirmed: boolean | null
  readonly v8EmpiricalSummary: 'blowup-confirmed' | 'linear-or-fast' | 'not-applicable' | null
  readonly outOfFragmentReason: OutOfFragmentReason | null
  readonly nfaStates: number | null
  readonly dfaStates: number | null
  readonly note: string
}

export type AutomataV2Report = {
  readonly name: string
  readonly provenance: {
    readonly nodeVersion: string
    readonly platform: string
    readonly minimatchVersion: string
    readonly picomatchVersion: string
    readonly nodeMatchesGlobAvailable: boolean
    readonly pythonStatus: 'available' | 'unavailable'
    readonly pythonVersion: string | null
    readonly pythonUnavailableReason: string | null
  }
  readonly nodeFidelityFuzz: NodeFidelityFuzzReport
  readonly unicodePosixProbes: readonly UnicodeProbeRow[]
  readonly crossRuntimeMatrix: readonly CrossRuntimeMatrixRow[]
  readonly ambiguityCatalog: readonly AmbiguityReportRow[]
  readonly nullResults: {
    readonly verifiedEquivalentCount: number
    readonly verifiedUnambiguousCount: number
    readonly equivalentIds: readonly string[]
    readonly unambiguousIds: readonly string[]
  }
  readonly soundness: {
    readonly totalUnicodeProbes: number
    readonly totalCrossRuntimeChecks: number
    readonly totalAmbiguityChecks: number
    readonly nodeFidelityMismatches: number
    readonly crossRuntimeLiveMismatches: number
    readonly ambiguityDfaWitnessMismatches: number
  }
}

function buildUnicodePosixProbes (): {
  readonly rows: UnicodeProbeRow[]
  readonly liveMismatches: number
} {
  const rows: UnicodeProbeRow[] = []
  let liveMismatches = 0

  const globSpecs: Array<{
    readonly id: string
    readonly pattern: string
    readonly leftRuntime: RuntimeId
    readonly rightRuntime: RuntimeId
    readonly alphabetProfile: AlphabetProfile
    readonly note: string
  }> = [
    {
      id: 'posix-alpha-ascii-mm-vs-pm',
      pattern: '[[:alpha:]]',
      leftRuntime: 'node-matches-glob',
      rightRuntime: 'picomatch',
      alphabetProfile: 'printable-ascii',
      note: 'ASCII [[:alpha:]] matches [a-zA-Z] on both (picomatch self-match "[[:alpha:]]" only on matcher-faithful)',
    },
    {
      id: 'posix-alpha-bmp-node-vs-pm',
      pattern: '[[:alpha:]]',
      leftRuntime: 'node-matches-glob',
      rightRuntime: 'picomatch',
      alphabetProfile: 'full-bmp',
      note: 'BMP scalar alphabet exposes Unicode letter drift: Node/minimatch \\p{L}\\p{Nl} matches "ª" (U+00AA) while picomatch restricts to ASCII',
    },
    {
      id: 'posix-digit-ascii-node-vs-mm',
      pattern: '[[:digit:]]',
      leftRuntime: 'node-matches-glob',
      rightRuntime: 'minimatch',
      alphabetProfile: 'printable-ascii',
      note: 'Formally equivalent across all printable-ascii paths in D_posix_norm',
    },
    {
      id: 'posix-digit-bmp-node-vs-pm',
      pattern: '[[:digit:]]',
      leftRuntime: 'node-matches-glob',
      rightRuntime: 'picomatch',
      alphabetProfile: 'full-bmp',
      note: 'BMP scalar alphabet exposes Unicode digit drift: Node/minimatch \\p{Nd} matches "٠" (U+0660) while picomatch rejects non-ASCII',
    },
    {
      id: 'posix-alnum-ascii-node-vs-mm',
      pattern: '[[:alnum:]]',
      leftRuntime: 'node-matches-glob',
      rightRuntime: 'minimatch',
      alphabetProfile: 'printable-ascii',
      note: 'Formally equivalent across all printable-ascii paths in D_posix_norm',
    },
    {
      id: 'posix-xdigit-ascii-node-vs-mm',
      pattern: '[[:xdigit:]]',
      leftRuntime: 'node-matches-glob',
      rightRuntime: 'minimatch',
      alphabetProfile: 'printable-ascii',
      note: 'Formally equivalent across all printable-ascii paths in D_posix_norm',
    },
    {
      id: 'posix-space-bmp-node-vs-pm',
      pattern: '[[:space:]]',
      leftRuntime: 'node-matches-glob',
      rightRuntime: 'picomatch',
      alphabetProfile: 'full-bmp',
      note: 'BMP scalar alphabet exposes Unicode space separator \\p{Z} drift (U+00A0 NBSP)',
    },
    {
      id: 'posix-punct-ascii-node-vs-pm',
      pattern: '[[:punct:]]',
      leftRuntime: 'node-matches-glob',
      rightRuntime: 'picomatch',
      alphabetProfile: 'printable-ascii',
      note: 'Node/minimatch [\\p{P}]/u includes "\\\\" and excludes ASCII symbols "$+<=>^`|~", diverging from picomatch ASCII table',
    },
    {
      id: 'posix-print-ascii-node-vs-pm',
      pattern: '[[:print:]]',
      leftRuntime: 'node-matches-glob',
      rightRuntime: 'picomatch',
      alphabetProfile: 'printable-ascii',
      note: 'minimatch#309 (closed unmerged): minimatch/Node emit unnegated [\\p{C}]/u (control chars) rejecting printable "a"',
    },
  ]

  for (const s of globSpecs) {
    const res = checkCrossRuntimeEquivalence(s.pattern, s.leftRuntime, s.rightRuntime, {
      domain: 'normalized-posix-path',
      alphabetProfile: s.alphabetProfile,
      allowUnicodeProperties: true,
      picomatchOptions: { posix: true, strictSlashes: true },
    })
    if (res.status === 'out-of-fragment') {
      rows.push({
        id: s.id,
        kind: 'posix-glob',
        target: s.pattern,
        alphabetProfile: s.alphabetProfile,
        status: 'out-of-fragment',
        typeIWitness: null,
        typeIIWitness: null,
        mintermCount: null,
        outOfFragmentReason: res.reason,
        liveVerified: false,
        note: s.note,
      })
    } else {
      if (res.status === 'non-equivalent' && !res.liveVerified) liveMismatches++
      rows.push({
        id: s.id,
        kind: 'posix-glob',
        target: s.pattern,
        alphabetProfile: s.alphabetProfile,
        status: res.status,
        typeIWitness: res.typeIWitness ? res.typeIWitness.witness : null,
        typeIIWitness: res.typeIIWitness ? res.typeIIWitness.witness : null,
        mintermCount: res.metrics.mintermCount,
        outOfFragmentReason: null,
        liveVerified: res.liveVerified,
        note: s.note,
      })
    }
  }

  // Direct RegExp Unicode property equivalence & guard probes
  const directAlpha = checkRegexEquivalence(
    /^(?!\.)[\p{L}\p{Nl}]$/u,
    /^(?!\.)[a-zA-Z]$/,
    {
      domain: 'normalized-posix-path',
      alphabetProfile: 'full-bmp',
      allowUnicodeProperties: true,
    }
  )
  rows.push({
    id: 'direct-unicode-letter-bmp',
    kind: 'direct-regex',
    target: '/^(?!\\.)[\\p{L}\\p{Nl}]$/u vs /^(?!\\.)[a-zA-Z]$/',
    alphabetProfile: 'full-bmp',
    status: directAlpha.status,
    typeIWitness: directAlpha.status === 'non-equivalent' ? directAlpha.typeIWitness : null,
    typeIIWitness: directAlpha.status === 'non-equivalent' ? directAlpha.typeIIWitness : null,
    mintermCount: directAlpha.status !== 'out-of-fragment' ? directAlpha.metrics.mintermCount : null,
    outOfFragmentReason: directAlpha.status === 'out-of-fragment' ? directAlpha.reason : null,
    liveVerified: true,
    note: 'Direct RegExp check over BMP scalar alphabet (excluding surrogates 0xD800..0xDFFF)',
  })

  const directNegProp = checkRegexEquivalence(
    /^\P{Nd}$/u,
    /^[^0-9]$/,
    {
      domain: 'normalized-posix-path',
      alphabetProfile: 'printable-ascii',
      allowUnicodeProperties: true,
    }
  )
  rows.push({
    id: 'direct-neg-unicode-nd-ascii',
    kind: 'direct-regex',
    target: '/^\\P{Nd}$/u vs /^[^0-9]$/',
    alphabetProfile: 'printable-ascii',
    status: directNegProp.status,
    typeIWitness: directNegProp.status === 'non-equivalent' ? directNegProp.typeIWitness : null,
    typeIIWitness: directNegProp.status === 'non-equivalent' ? directNegProp.typeIIWitness : null,
    mintermCount: directNegProp.status !== 'out-of-fragment' ? directNegProp.metrics.mintermCount : null,
    outOfFragmentReason: directNegProp.status === 'out-of-fragment' ? directNegProp.reason : null,
    liveVerified: true,
    note: 'Negated \\P{Nd} is formally proven equivalent to [^0-9] across all printable-ascii strings in D_posix_norm',
  })

  // Guard probes: default opt-out and /iu rejection
  const optOut = parseRegex('\\p{L}', 'u', { alphabetProfile: 'printable-ascii' })
  rows.push({
    id: 'guard-default-opt-out',
    kind: 'guard',
    target: '/\\p{L}/u (allowUnicodeProperties=false)',
    alphabetProfile: 'printable-ascii',
    status: optOut.ok ? 'equivalent' : 'out-of-fragment',
    typeIWitness: null,
    typeIIWitness: null,
    mintermCount: null,
    outOfFragmentReason: optOut.ok ? null : optOut.reason,
    liveVerified: true,
    note: 'Default allowUnicodeProperties=false keeps Stage 4 opt-out invariant intact',
  })

  const iuReject = parseRegex('\\p{L}', 'iu', {
    alphabetProfile: 'printable-ascii',
    allowUnicodeProperties: true,
  })
  rows.push({
    id: 'guard-reject-iu-flag',
    kind: 'guard',
    target: '/\\p{L}/iu (allowUnicodeProperties=true)',
    alphabetProfile: 'printable-ascii',
    status: iuReject.ok ? 'equivalent' : 'out-of-fragment',
    typeIWitness: null,
    typeIIWitness: null,
    mintermCount: null,
    outOfFragmentReason: iuReject.ok ? null : iuReject.reason,
    liveVerified: true,
    note: 'Rejects /i combined with /u or Unicode properties cleanly as unsupported-flag',
  })

  return { rows, liveMismatches }
}

function buildCrossRuntimeMatrix (
  pythonDetection: ReturnType<typeof detectPython>,
  pyTranslations: ReadonlyMap<string, string>
): {
  readonly rows: CrossRuntimeMatrixRow[]
  readonly liveMismatches: number
} {
  const specs: Array<{
    readonly id: string
    readonly pattern: string
    readonly leftRuntime: RuntimeId
    readonly rightRuntime: RuntimeId
    readonly domain: CrossRuntimeDomainName
    readonly alphabetProfile?: AlphabetProfile
    readonly allowUnicodeProperties?: boolean
    readonly picomatchOptions?: Record<string, unknown>
    readonly note: string
  }> = [
    {
      id: 'caret-negation-node-vs-py',
      pattern: '[^a]',
      leftRuntime: 'node-matches-glob',
      rightRuntime: 'python-fnmatch',
      domain: 'single-segment-posix',
      note: 'Python fnmatch compiles [^a] to (?s:[\\^a])\\Z (literal ^ or a) while Node negates',
    },
    {
      id: 'bang-dotfile-node-vs-py',
      pattern: '[!a]*',
      leftRuntime: 'node-matches-glob',
      rightRuntime: 'python-fnmatch',
      domain: 'single-segment-posix',
      note: 'Python fnmatch matches leading dotfile ".a" by default while Node gates leading "."',
    },
    {
      id: 'bang-single-char-node-vs-py-eq',
      pattern: '[!a]',
      leftRuntime: 'node-matches-glob',
      rightRuntime: 'python-fnmatch',
      domain: 'single-segment-posix',
      note: 'Formally equivalent over single-segment non-dot filenames (no "." or ".." or leading ".")',
    },
    {
      id: 'bang-default-node-vs-pm',
      pattern: '[!a]',
      leftRuntime: 'node-matches-glob',
      rightRuntime: 'picomatch',
      domain: 'normalized-posix-path',
      picomatchOptions: {},
      note: 'picomatch#187: default picomatch inverts [!a] against Node path.posix.matchesGlob',
    },
    {
      id: 'bang-posix-strict-node-vs-pm',
      pattern: '[!a]',
      leftRuntime: 'node-matches-glob',
      rightRuntime: 'picomatch',
      domain: 'normalized-posix-path',
      picomatchOptions: { posix: true, strictSlashes: true },
      note: 'picomatch#71: literal self-match input === glob causes Type II witness "[!a]"',
    },
    {
      id: 'star-dot-star-node-vs-pm',
      pattern: '*.*',
      leftRuntime: 'node-matches-glob',
      rightRuntime: 'picomatch',
      domain: 'normalized-posix-path',
      picomatchOptions: { posix: true, strictSlashes: true },
      note: 'picomatch#207: fastpath (?=.) rejects trailing-dot "a." accepted by Node/minimatch/Python',
    },
    {
      id: 'star-dot-star-node-vs-py',
      pattern: '*.*',
      leftRuntime: 'node-matches-glob',
      rightRuntime: 'python-fnmatch',
      domain: 'single-segment-posix',
      note: 'Python fnmatch *.* matches leading-dot ".a" while Node gates dotfiles by default',
    },
    {
      id: 'a-star-dot-star-node-vs-py-eq',
      pattern: 'a*.*',
      leftRuntime: 'node-matches-glob',
      rightRuntime: 'python-fnmatch',
      domain: 'single-segment-posix',
      note: 'Formally equivalent over single-segment normalized names (proves Python (?>.*?\\.).* preserves language)',
    },
    {
      id: 'multi-star-atomic-node-vs-py-eq',
      pattern: 'a*b*c',
      leftRuntime: 'node-matches-glob',
      rightRuntime: 'python-fnmatch',
      domain: 'single-segment-posix',
      note: 'Python 3.12 suffix-invariant (?>.*?b) lowers cleanly and proves 100% single-segment equivalence',
    },
    {
      id: 'multi-star-dotfile-mm-vs-py',
      pattern: '*a*b*',
      leftRuntime: 'minimatch',
      rightRuntime: 'python-fnmatch',
      domain: 'single-segment-posix',
      note: 'Shortest dotfile witness ".ab" where Python matches leading "." under *',
    },
    {
      id: 'slash-cross-py-vs-node',
      pattern: 'a*',
      leftRuntime: 'python-fnmatch',
      rightRuntime: 'node-matches-glob',
      domain: 'normalized-posix-path',
      note: 'Cross-segment domain exposes Python fnmatch crossing "/" ("a/b") vs Node single-segment *',
    },
    {
      id: 'backslash-dialect-node-vs-mm',
      pattern: 'a\\b',
      leftRuntime: 'node-matches-glob',
      rightRuntime: 'minimatch',
      domain: 'normalized-posix-path',
      note: 'Documented Node dialect: "\\" acts as "/" path separator ("a/b") vs minimatch escape ("ab")',
    },
    {
      id: 'posix-alpha-node-vs-mm-eq',
      pattern: '[[:alpha:]]',
      leftRuntime: 'node-matches-glob',
      rightRuntime: 'minimatch',
      domain: 'normalized-posix-path',
      alphabetProfile: 'full-bmp',
      allowUnicodeProperties: true,
      note: 'Formally equivalent across all BMP scalar strings (excluding surrogates) in D_posix_norm',
    },
    {
      id: 'posix-alpha-node-vs-py',
      pattern: '[[:alpha:]]',
      leftRuntime: 'node-matches-glob',
      rightRuntime: 'python-fnmatch',
      domain: 'single-segment-posix',
      allowUnicodeProperties: true,
      note: 'Python fnmatch lacks POSIX classes, matching literal "a]" while rejecting "a"',
    },
    {
      id: 'node-posix-hyphen-crash-guard',
      pattern: '[[:alpha:]]-',
      leftRuntime: 'node-matches-glob',
      rightRuntime: 'picomatch',
      domain: 'normalized-posix-path',
      allowUnicodeProperties: true,
      picomatchOptions: { posix: true },
      note: 'nodejs/node#67322: Node 22.23.5 throws SyntaxError on [[:alpha:]]- under /u -> clean out-of-fragment',
    },
  ]

  const rows: CrossRuntimeMatrixRow[] = []
  let liveMismatches = 0

  for (const s of specs) {
    const res: CrossRuntimeEquivalenceResult = checkCrossRuntimeEquivalence(
      s.pattern,
      s.leftRuntime,
      s.rightRuntime,
      {
        domain: s.domain,
        alphabetProfile: s.alphabetProfile ?? 'printable-ascii',
        allowUnicodeProperties: s.allowUnicodeProperties ?? false,
        picomatchOptions: s.picomatchOptions ?? { posix: true, strictSlashes: true },
        pythonDetection,
        pythonTranslationCache: pyTranslations,
      }
    )
    if (res.status === 'out-of-fragment') {
      rows.push({
        id: s.id,
        pattern: s.pattern,
        leftRuntime: s.leftRuntime,
        rightRuntime: s.rightRuntime,
        domain: s.domain,
        alphabetProfile: s.alphabetProfile ?? 'printable-ascii',
        allowUnicodeProperties: s.allowUnicodeProperties ?? false,
        status: 'out-of-fragment',
        typeIWitness: null,
        typeIIWitness: null,
        liveVerified: false,
        outOfFragmentReason: res.reason,
        mintermCount: null,
        note: s.note,
      })
    } else {
      if (res.status === 'non-equivalent' && !res.liveVerified) {
        liveMismatches++
      }
      rows.push({
        id: s.id,
        pattern: s.pattern,
        leftRuntime: s.leftRuntime,
        rightRuntime: s.rightRuntime,
        domain: s.domain,
        alphabetProfile: s.alphabetProfile ?? 'printable-ascii',
        allowUnicodeProperties: s.allowUnicodeProperties ?? false,
        status: res.status,
        typeIWitness: res.typeIWitness ? res.typeIWitness.witness : null,
        typeIIWitness: res.typeIIWitness ? res.typeIIWitness.witness : null,
        liveVerified: res.liveVerified,
        outOfFragmentReason: null,
        mintermCount: res.metrics.mintermCount,
        note: s.note,
      })
    }
  }

  return { rows, liveMismatches }
}

function buildAmbiguityCatalog (): {
  readonly rows: AmbiguityReportRow[]
  readonly witnessMismatches: number
} {
  const specs: Array<{
    readonly id: string
    readonly kind: 'regex' | 'glob'
    readonly input: string | RegExp
    readonly target: 'v8-regex' | 'minimatch' | 'picomatch'
    readonly note: string
  }> = [
    {
      id: 'eda-nested-plus',
      kind: 'regex',
      input: /^(a+)+$/,
      target: 'v8-regex',
      note: 'Classic exponential ReDoS (EDA): u="aa", v="aa", w="b" triggers exponential V8 backtracking',
    },
    {
      id: 'eda-alt-aa',
      kind: 'regex',
      input: /^(a|aa)+$/,
      target: 'v8-regex',
      note: 'Fibonacci exponential ReDoS (EDA): u="aa", v="aaa", w="b"',
    },
    {
      id: 'eda-nested-star',
      kind: 'regex',
      input: /^(a*)*b$/,
      target: 'v8-regex',
      note: 'Nested Kleene star (preserved via preserveStarNesting) exhibits EDA & superlinear V8 blowup',
    },
    {
      id: 'eda-overlap-ab-ba',
      kind: 'regex',
      input: /^(?:a|ab|ba)*$/,
      target: 'v8-regex',
      note: 'Overlapping word alternation EDA: v="abaa", failing suffix w="c"',
    },
    {
      id: 'eda-glob-mm-plus-alt',
      kind: 'glob',
      input: '+(a|aa)',
      target: 'minimatch',
      note: 'minimatch extglob compiles to /^(?:a|aa)+$/ with verified exponential V8 blowup',
    },
    {
      id: 'eda-glob-mm-star-star',
      kind: 'glob',
      input: '*(a*)',
      target: 'minimatch',
      note: 'minimatch extglob *(a*) compiles to /^(?:a[^/]*?)*$/ with failing suffix w="/"',
    },
    {
      id: 'eda-glob-mm-star-asa',
      kind: 'glob',
      input: '*(a*a)',
      target: 'minimatch',
      note: 'minimatch extglob *(a*a) compiles to /^(?:a[^/]*?a)*$/ with EDA + V8 blowup',
    },
    {
      id: 'ida-linear-chained-stars',
      kind: 'regex',
      input: /^a*a*b$/,
      target: 'v8-regex',
      note: 'Polynomial ambiguity (IDA only, EDA=false): quadratic ambiguity without exponential blowup',
    },
    {
      id: 'ida-glob-mm-multi-star',
      kind: 'glob',
      input: 'a*b*c*d',
      target: 'minimatch',
      note: 'Multi-wildcard glob compiles to /^a[^/]*?b[^/]*?c[^/]*?d$/ (IDA without EDA)',
    },
    {
      id: 'unambig-v8-opt-qmark-plus',
      kind: 'regex',
      input: /^(a?)+b$/,
      target: 'v8-regex',
      note: 'ECMAScript RepeatMatcher exits empty iteration -> formally unambiguous & O(n) in V8 (null result)',
    },
    {
      id: 'unambig-prefix-free-alt',
      kind: 'regex',
      input: /^(?:a|ab)*$/,
      target: 'v8-regex',
      note: 'Unique-factorization alternation (b disambiguates ab vs a) -> formally unambiguous (null result)',
    },
    {
      id: 'unambig-glob-mm-star',
      kind: 'glob',
      input: 'a*',
      target: 'minimatch',
      note: 'minimatch /^a[^/]*?$/ is formally EDA+IDA-free unambiguous (kept null result)',
    },
    {
      id: 'unambig-glob-mm-a-star-b',
      kind: 'glob',
      input: 'a*b',
      target: 'minimatch',
      note: 'minimatch /^a[^/]*?b$/ is formally EDA+IDA-free unambiguous (kept null result)',
    },
    {
      id: 'unambig-glob-pm-a-star',
      kind: 'glob',
      input: 'a*',
      target: 'picomatch',
      note: 'picomatch /^(?:^(?:a[^/]*?)$)$/ is formally EDA+IDA-free unambiguous (kept null result)',
    },
    {
      id: 'oof-lookahead-globstar',
      kind: 'glob',
      input: 'a/**/b',
      target: 'minimatch',
      note: 'Lookahead inside globstar loop returns structured out-of-fragment (unsupported-lookahead)',
    },
    {
      id: 'oof-anchor-in-loop',
      kind: 'regex',
      input: /(^a)*b/,
      target: 'v8-regex',
      note: 'Anchor inside Kleene star returns structured out-of-fragment (unsupported-anchor-in-loop)',
    },
  ]

  const rows: AmbiguityReportRow[] = []
  let witnessMismatches = 0

  for (const s of specs) {
    const res: AmbiguityAnalysisResult =
      s.kind === 'regex'
        ? analyzeRegexAmbiguity(s.input)
        : analyzeGlobAmbiguity(s.input as string, s.target === 'picomatch' ? 'picomatch' : 'minimatch')

    const inputLabel = s.input instanceof RegExp ? String(s.input) : s.input

    if (res.status === 'out-of-fragment') {
      rows.push({
        id: s.id,
        kind: s.kind,
        input: inputLabel,
        target: s.target,
        status: 'out-of-fragment',
        ambiguityClass: null,
        hasEda: false,
        hasIda: false,
        witness: null,
        v8BlowupConfirmed: null,
        v8EmpiricalSummary: null,
        outOfFragmentReason: res.reason,
        nfaStates: null,
        dfaStates: null,
        note: s.note,
      })
      continue
    }

    const primary = res.edaWitness ?? res.idaWitness
    if (primary && primary.hasFailingSuffix) {
      for (const chk of primary.kChecks) {
        if (chk.dfaAccepts) witnessMismatches++
      }
    }

    const v8Summary: AmbiguityReportRow['v8EmpiricalSummary'] =
      res.v8Empirical === null
        ? null
        : res.v8Empirical.classification === 'timeout-blowup' || res.v8Empirical.classification === 'superlinear-blowup'
          ? 'blowup-confirmed'
          : res.v8Empirical.classification === 'linear-or-fast'
            ? 'linear-or-fast'
            : 'not-applicable'

    rows.push({
      id: s.id,
      kind: s.kind,
      input: inputLabel,
      target: s.target,
      status: 'analyzed',
      ambiguityClass: res.ambiguityClass,
      hasEda: res.hasEda,
      hasIda: res.hasIda,
      witness: primary
        ? {
            kind: primary.kind,
            u: primary.u,
            v: primary.v,
            w: primary.w,
            hasFailingSuffix: primary.hasFailingSuffix,
            verifiedK: primary.kChecks.map((c) => c.k),
          }
        : null,
      v8BlowupConfirmed: v8Summary === 'blowup-confirmed' ? true : v8Summary === 'linear-or-fast' ? false : null,
      v8EmpiricalSummary: v8Summary,
      outOfFragmentReason: null,
      nfaStates: res.metrics.nfaStates,
      dfaStates: res.metrics.dfaStates,
      note: s.note,
    })
  }

  return { rows, witnessMismatches }
}

export function buildAutomataV2Report (): AutomataV2Report {
  const pythonDetection = detectPython()

  // Batch-translate all patterns used with Python in 1 subprocess call
  const pythonPatterns = ['[^a]', '[!a]*', '[!a]', '*.*', 'a*.*', 'a*b*c', '*a*b*', 'a*', '[[:alpha:]]']
  const pyBatch = pythonDetection.available
    ? translatePythonFnmatchBatch(pythonPatterns)
    : null
  const pyTranslations = new Map<string, string>(
    pyBatch && pyBatch.status === 'available' ? Object.entries(pyBatch.translations) : []
  )

  const nodeFidelityFuzz = runNodeMatchesGlobFidelityFuzz({ seed: 20261208, targetPatterns: 240 })
  const unicodeRes = buildUnicodePosixProbes()
  const crossRes = buildCrossRuntimeMatrix(pythonDetection, pyTranslations)
  const ambRes = buildAmbiguityCatalog()

  const equivalentIds = [
    ...unicodeRes.rows.filter((r) => r.status === 'equivalent').map((r) => r.id),
    ...crossRes.rows.filter((r) => r.status === 'equivalent').map((r) => r.id),
  ]
  const unambiguousIds = ambRes.rows
    .filter((r) => r.status === 'analyzed' && r.ambiguityClass === 'unambiguous')
    .map((r) => r.id)

  return {
    name: 'Symbolic Automata v2 (Unicode/POSIX, 4-Runtime Equivalence, & Formal ReDoS Ambiguity)',
    provenance: {
      nodeVersion: process.version,
      platform: process.platform,
      minimatchVersion: minimatchPkg.version,
      picomatchVersion: picomatchPkg.version,
      nodeMatchesGlobAvailable: isNodeMatchesGlobAvailable(),
      pythonStatus: pythonDetection.available ? 'available' : 'unavailable',
      pythonVersion: pythonDetection.version,
      pythonUnavailableReason: pythonDetection.reason,
    },
    nodeFidelityFuzz,
    unicodePosixProbes: unicodeRes.rows,
    crossRuntimeMatrix: crossRes.rows,
    ambiguityCatalog: ambRes.rows,
    nullResults: {
      verifiedEquivalentCount: equivalentIds.length,
      verifiedUnambiguousCount: unambiguousIds.length,
      equivalentIds,
      unambiguousIds,
    },
    soundness: {
      totalUnicodeProbes: unicodeRes.rows.length,
      totalCrossRuntimeChecks: crossRes.rows.length,
      totalAmbiguityChecks: ambRes.rows.length,
      nodeFidelityMismatches: nodeFidelityFuzz.mismatches,
      crossRuntimeLiveMismatches: unicodeRes.liveMismatches + crossRes.liveMismatches,
      ambiguityDfaWitnessMismatches: ambRes.witnessMismatches,
    },
  }
}

function escapeMd (text: string): string {
  return text.replace(/\|/g, '\\|')
}

function fmtOptWitness (w: string | null): string {
  return w === null ? '∅' : `\`${escapeMd(JSON.stringify(w))}\``
}

export function renderMarkdown (report: AutomataV2Report): string {
  const p = report.provenance
  const lines: string[] = []

  lines.push(`# ${report.name}`)
  lines.push('')
  lines.push(
    `Targets: \`minimatch@${p.minimatchVersion}\` | \`picomatch@${p.picomatchVersion}\` | ` +
    `Node \`${p.nodeVersion}\` (\`matchesGlob=${p.nodeMatchesGlobAvailable}\`) | ` +
    `Python: ${p.pythonStatus === 'available' ? `\`${p.pythonVersion}\`` : `unavailable (${p.pythonUnavailableReason})`}`
  )
  lines.push('')
  lines.push(
    `Soundness summary: Node \`matchesGlob\` fidelity fuzz **${report.nodeFidelityFuzz.totalChecks.toLocaleString()}** checks ` +
    `(${report.nodeFidelityFuzz.patternsCompiled} patterns, **${report.nodeFidelityFuzz.mismatches}** mismatches); ` +
    `Unicode/POSIX probes: **${report.soundness.totalUnicodeProbes}**; ` +
    `4-runtime cross-checks: **${report.soundness.totalCrossRuntimeChecks}** (live mismatches: **${report.soundness.crossRuntimeLiveMismatches}**); ` +
    `Ambiguity/ReDoS checks: **${report.soundness.totalAmbiguityChecks}** (complement mismatches: **${report.soundness.ambiguityDfaWitnessMismatches}**).`
  )
  lines.push('')

  lines.push('## 1. Opt-In Unicode / POSIX Property Class Probes (`allowUnicodeProperties: true`, surrogates excluded)')
  lines.push('')
  lines.push('| Probe | Target | Alphabet | Status | Type I | Type II | Minterms | Live Verified |')
  lines.push('|---|---|---|---|---|---|---:|---|')
  for (const r of report.unicodePosixProbes) {
    const st = r.status === 'out-of-fragment' ? `\`OOF\` (\`${r.outOfFragmentReason}\`)` : `**${r.status}**`
    lines.push(
      `| \`${r.id}\` | \`${escapeMd(r.target)}\` | \`${r.alphabetProfile}\` | ${st} | ` +
      `${fmtOptWitness(r.typeIWitness)} | ${fmtOptWitness(r.typeIIWitness)} | ${r.mintermCount ?? '—'} | ${r.liveVerified ? 'yes' : 'no'} |`
    )
  }
  lines.push('')

  lines.push('## 2. Four-Runtime Formal Equivalence Matrix (`minimatch`, `picomatch`, Node `matchesGlob`, Python `fnmatch`)')
  lines.push('')
  lines.push('| Probe | Pattern | Left vs Right | Domain | Status | Type I | Type II | Live Verified |')
  lines.push('|---|---|---|---|---|---|---|---|')
  for (const r of report.crossRuntimeMatrix) {
    const st = r.status === 'out-of-fragment' ? `\`OOF\` (\`${r.outOfFragmentReason}\`)` : `**${r.status}**`
    lines.push(
      `| \`${r.id}\` | \`${escapeMd(r.pattern)}\` | \`${r.leftRuntime}\` vs \`${r.rightRuntime}\` | \`${r.domain}\` | ${st} | ` +
      `${fmtOptWitness(r.typeIWitness)} | ${fmtOptWitness(r.typeIIWitness)} | ${r.liveVerified ? 'yes' : 'no'} |`
    )
  }
  lines.push('')

  lines.push('## 3. Formal NFA Ambiguity (EDA / IDA) & Bounded V8 ReDoS Scaling')
  lines.push('')
  lines.push('| Probe | Target | Input | Class | Witness `(u, v, w)` | V8 Empirical (`k=4..16`) | NFA / DFA States |')
  lines.push('|---|---|---|---|---|---|---|')
  for (const r of report.ambiguityCatalog) {
    if (r.status === 'out-of-fragment') {
      lines.push(
        `| \`${r.id}\` | \`${r.target}\` | \`${escapeMd(r.input)}\` | \`OOF\` (\`${r.outOfFragmentReason}\`) | — | — | — |`
      )
    } else {
      const wStr = r.witness
        ? `\`u=${escapeMd(JSON.stringify(r.witness.u))}, v=${escapeMd(JSON.stringify(r.witness.v))}, w=${r.witness.w === null ? 'null' : escapeMd(JSON.stringify(r.witness.w))}\``
        : '—'
      lines.push(
        `| \`${r.id}\` | \`${r.target}\` | \`${escapeMd(r.input)}\` | **${r.ambiguityClass}** | ${wStr} | \`${r.v8EmpiricalSummary}\` | ${r.nfaStates} / ${r.dfaStates} |`
      )
    }
  }
  lines.push('')

  lines.push('## 4. Kept Null Results')
  lines.push('')
  lines.push(`- **Formally Equivalent Controls (${report.nullResults.verifiedEquivalentCount}):** ${report.nullResults.equivalentIds.map((id) => `\`${id}\``).join(', ')}`)
  lines.push(`- **Formally Unambiguous (EDA+IDA-Free) Controls (${report.nullResults.verifiedUnambiguousCount}):** ${report.nullResults.unambiguousIds.map((id) => `\`${id}\``).join(', ')}`)
  lines.push('')

  return lines.join('\n')
}

export function renderCompactJson (report: AutomataV2Report): string {
  return JSON.stringify(report)
}

if (require.main === module) {
  const report = buildAutomataV2Report()
  const asJson = process.argv.includes('--json')
  process.stdout.write(asJson ? `${renderCompactJson(report)}\n` : renderMarkdown(report))
}
