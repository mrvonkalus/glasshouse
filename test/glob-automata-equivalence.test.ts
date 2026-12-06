'use strict'

export {}

import assert from 'node:assert/strict'
import test from 'node:test'

import type { MinimatchOptions } from 'minimatch'

import {
  EMPTY_CHARSET,
  FULL_BMP_CHARSET,
  PRINTABLE_ASCII_CHARSET,
  charRange,
  charSetContains,
  charSetEquals,
  compareCodeUnits,
  compareStringsByOrder,
  complementCharSet,
  foldAsciiCase,
  intersectCharSets,
  isAsciiCaseFoldSafe,
  minCodeUnitByOrder,
  normalizeIntervals,
  partitionMinterms,
  resolveAlphabet,
  singleChar,
  subtractCharSets,
  unionCharSets,
  unionManyCharSets,
} from '../lib/char-intervals'
import {
  type OutOfFragmentReason,
  parseRegex,
} from '../lib/regex-ast'
import {
  buildDomainDfa,
  compileRegexToDfa,
  dfaAccepts,
  dfaComplement,
  dfaConcat,
  dfaIntersect,
  dfaLiteral,
  dfaStar,
  dfaUnion,
  getDomainCharSets,
} from '../lib/symbolic-dfa'
import {
  checkGlobEquivalence,
  checkRegexEquivalence,
  compileMinimatchFaithful,
  compilePicomatchFaithful,
  findShortestWitnesses,
} from '../lib/glob-equivalence'
import {
  buildAutomataEquivalenceReport,
  renderCompactJson,
  renderMarkdown,
} from '../harnesses/glob-automata-equivalence'

const { minimatch } = require('minimatch') as typeof import('minimatch')
const picomatch = require('picomatch') as ((
  glob: string,
  options?: Record<string, unknown>
) => (input: string) => boolean) & {
  makeRe: (glob: string, options?: Record<string, unknown>) => RegExp
}
const { makeRand } = require('../lib/rand') as {
  makeRand: (seed?: number) => {
    rnd: () => number
    int: (n: number) => number
    pick: <T>(arr: readonly T[]) => T
  }
}

// ============================================================================
// 1. lib/char-intervals.ts unit tests
// ============================================================================

test('char-intervals: interval coalescing, set algebra, and ASCII /i case folding', () => {
  const coalesced = normalizeIntervals([[100, 102], [97, 99], [105, 105], [103, 104], [50, 40]])
  assert.deepEqual(coalesced, [[97, 105]])

  const a = normalizeIntervals([[0x30, 0x39], [0x61, 0x65]])
  const b = normalizeIntervals([[0x35, 0x40], [0x63, 0x68]])
  assert.deepEqual(unionCharSets(a, b), [[0x30, 0x40], [0x61, 0x68]])
  assert.deepEqual(intersectCharSets(a, b), [[0x35, 0x39], [0x63, 0x65]])
  assert.deepEqual(subtractCharSets(a, b), [[0x30, 0x34], [0x61, 0x62]])

  const comp = complementCharSet(singleChar(0x61), PRINTABLE_ASCII_CHARSET)
  assert.equal(charSetContains(comp, 0x61), false)
  assert.equal(charSetContains(comp, 0x60), true)
  assert.equal(charSetContains(comp, 0x62), true)
  assert.equal(charSetContains(comp, 0x1f), false)
  assert.equal(charSetContains(comp, 0x7f), false)

  // Exact ASCII [A-Za-z] case folding
  const folded = foldAsciiCase(normalizeIntervals([[0x61, 0x63], [0x58, 0x5a], [0x30, 0x39]]))
  assert.deepEqual(folded, [[0x30, 0x39], [0x41, 0x43], [0x58, 0x5a], [0x61, 0x63], [0x78, 0x7a]])
  assert.deepEqual(foldAsciiCase(EMPTY_CHARSET), EMPTY_CHARSET)

  // ASCII case-fold safety flags
  assert.equal(isAsciiCaseFoldSafe(resolveAlphabet('printable-ascii')), true)
  assert.equal(isAsciiCaseFoldSafe(resolveAlphabet('printable-ascii-newlines')), true)
  assert.equal(isAsciiCaseFoldSafe(resolveAlphabet({ profile: 'printable-ascii', includeLineTerminators: true })), true)
  assert.equal(isAsciiCaseFoldSafe(resolveAlphabet('full-bmp')), false)
})

test('char-intervals: canonical preference order ≺ and minCodeUnitByOrder', () => {
  const ordered = [
    'a', 'b', 'z',
    '0', '9',
    '.', '/', '-', '_',
    'A', 'Z',
    ' ', '!', '~',
    '\x00', '\n', '\r', '\x7f', '\u2028', '\uffff',
  ]
  for (let i = 0; i < ordered.length - 1; i++) {
    const c1 = ordered[i].charCodeAt(0)
    const c2 = ordered[i + 1].charCodeAt(0)
    assert.ok(
      compareCodeUnits(c1, c2) < 0,
      `Expected ${JSON.stringify(ordered[i])} ≺ ${JSON.stringify(ordered[i + 1])}`
    )
  }

  assert.equal(minCodeUnitByOrder(PRINTABLE_ASCII_CHARSET), 'a'.charCodeAt(0))
  assert.equal(minCodeUnitByOrder(FULL_BMP_CHARSET), 'a'.charCodeAt(0))
  assert.equal(minCodeUnitByOrder(subtractCharSets(PRINTABLE_ASCII_CHARSET, charRange(0x61, 0x7a))), '0'.charCodeAt(0))
  assert.equal(minCodeUnitByOrder(normalizeIntervals([[0x20, 0x2f]])), '.'.charCodeAt(0))
  assert.equal(minCodeUnitByOrder(normalizeIntervals([[0x00, 0x1f]])), 0x00)
  assert.equal(minCodeUnitByOrder(normalizeIntervals([[0x0a, 0x0a], [0x0d, 0x0d], [0x2028, 0x2029]])), 0x0a)
  assert.ok(compareStringsByOrder('b', 'ab') < 0)
  assert.ok(compareStringsByOrder('.a', '.b') < 0)
})

test('char-intervals: minterm partitioner congruence, disjointness, minimality, and full-bmp scaling', () => {
  const sets = [
    singleChar('a'.charCodeAt(0)),
    singleChar('.'.charCodeAt(0)),
    singleChar('/'.charCodeAt(0)),
    charRange('0'.charCodeAt(0), '9'.charCodeAt(0)),
    foldAsciiCase(charRange('a'.charCodeAt(0), 'f'.charCodeAt(0))),
  ]

  for (const alpha of [PRINTABLE_ASCII_CHARSET, FULL_BMP_CHARSET]) {
    const part = partitionMinterms(sets, alpha)
    assert.ok(part.minterms.length <= 32, 'Minterm count must stay compact even on full-bmp')

    // 1. Pairwise disjoint and union equals alphabet
    for (let i = 0; i < part.minterms.length; i++) {
      for (let j = i + 1; j < part.minterms.length; j++) {
        assert.deepEqual(
          intersectCharSets(part.minterms[i].intervals, part.minterms[j].intervals),
          EMPTY_CHARSET
        )
      }
    }
    const unionAll = unionManyCharSets(part.minterms.map((m) => m.intervals))
    assert.equal(charSetEquals(unionAll, alpha), true)

    // 2. Strict ascending canonical representative order ≺
    for (let i = 0; i < part.minterms.length - 1; i++) {
      assert.ok(
        compareCodeUnits(part.minterms[i].representative, part.minterms[i + 1].representative) < 0
      )
    }

    // 3. Exact congruence for every input CharSet
    for (const s of sets) {
      const clipped = intersectCharSets(s, alpha)
      const ids = part.mapCharSetToMinterms(s)
      const reconstructed = unionManyCharSets(ids.map((id) => part.minterms[id].intervals))
      assert.equal(charSetEquals(reconstructed, clipped), true)
    }

    // 4. codeUnitToMinterm consistency
    for (const m of part.minterms) {
      assert.equal(part.codeUnitToMinterm(m.representative), m.id)
      assert.equal(part.codeUnitToMinterm(m.intervals[0][0]), m.id)
      assert.equal(part.codeUnitToMinterm(m.intervals[0][1]), m.id)
    }
  }
})

// ============================================================================
// 2. lib/regex-ast.ts unit tests (supported constructs + all OutOfFragmentReason)
// ============================================================================

test('regex-ast: parses all supported ECMAScript constructs faithfully', () => {
  const supported: Array<[string, string]> = [
    ['^abc$', ''],
    ['^\\.\\/\\[\\]\\-\\n\\r\\t\\f\\v\\0\\x41\\u0042\\cA$', ''],
    ['^[a-z0-9._-]+$', ''],
    ['^[^a/]$', ''],
    ['^[-a]$', ''],
    ['^[a-]$', ''],
    ['^[\\]a]$', ''],
    ['^[]$', ''],
    ['^[^]$', ''],
    ['^[\\d\\w\\s]$', ''],
    ['^[\\D\\W\\S]$', ''],
    ['^[\\b]$', ''], // backspace inside [...]
    ['^[\\d-a]$', ''], // Annex B shorthand-dash
    ['^(?:a|b|(c)|(?<named>d))$', ''],
    ['^a*b+c?d{2}e{1,}f{1,3}$', ''],
    ['^a*?b+?c??d{1,}?e{1,3}?$', ''],
    ['^(?!\\.)(?=.)[^/]*?$', ''],
    ['^(?:(?!(?:^|\\/)\\.).)*?$', ''],
    ['^(?=a)?a$', ''],
    ['^(?=a)+a$', ''],
    ['^a|b$', ''],
    ['^a$', 'i'],
    ['^.$', 's'],
    ['^a.$', 'is'],
  ]

  for (const [source, flags] of supported) {
    const res = parseRegex(source, flags)
    assert.equal(res.ok, true, `Expected /${source}/${flags} to parse cleanly, got: ${res.ok ? '' : `${res.reason}: ${res.detail}`}`)
  }
})

test('regex-ast & equivalence: rejects every OutOfFragmentReason code explicitly', () => {
  const parserCases: Array<[string, string, OutOfFragmentReason, 'printable-ascii' | 'full-bmp']> = [
    ['(?<=a)b', '', 'unsupported-lookbehind', 'printable-ascii'],
    ['(?<!a)b', '', 'unsupported-lookbehind', 'printable-ascii'],
    ['(a)\\1', '', 'unsupported-backreference', 'printable-ascii'],
    ['(?<x>a)\\k<x>', '', 'unsupported-backreference', 'printable-ascii'],
    ['\\p{L}', 'u', 'unsupported-unicode-property', 'printable-ascii'],
    ['[\\P{Nd}]', 'u', 'unsupported-unicode-property', 'printable-ascii'],
    ['\\p{L}', '', 'unsupported-unicode-property', 'printable-ascii'],
    ['\\ba\\b', '', 'unsupported-word-boundary', 'printable-ascii'],
    ['\\Ba', '', 'unsupported-word-boundary', 'printable-ascii'],
    ['a', 'u', 'unsupported-flag', 'printable-ascii'],
    ['a', 'v', 'unsupported-flag', 'printable-ascii'],
    ['a', 'm', 'unsupported-flag', 'printable-ascii'],
    ['a', 'g', 'unsupported-flag', 'printable-ascii'],
    ['a', 'y', 'unsupported-flag', 'printable-ascii'],
    ['a', 'd', 'unsupported-flag', 'printable-ascii'],
    ['a', 'i', 'unsupported-flag', 'full-bmp'],
    ['(?i:a)', '', 'unsupported-inline-modifier', 'printable-ascii'],
    ['(?-i:a)', '', 'unsupported-inline-modifier', 'printable-ascii'],
    ['(?is-m:a)', '', 'unsupported-inline-modifier', 'printable-ascii'],
    ['a{65}', '', 'quantifier-bound-exceeded', 'printable-ascii'],
    ['a{0,100}', '', 'quantifier-bound-exceeded', 'printable-ascii'],
    ['[a', '', 'parse-error', 'printable-ascii'],
    ['(a', '', 'parse-error', 'printable-ascii'],
    ['a)', '', 'parse-error', 'printable-ascii'],
    ['[z-a]', '', 'parse-error', 'printable-ascii'],
    ['*a', '', 'parse-error', 'printable-ascii'],
    ['a**', '', 'parse-error', 'printable-ascii'],
    ['a{5,2}', '', 'parse-error', 'printable-ascii'],
    ['^*', '', 'parse-error', 'printable-ascii'],
    ['$+', '', 'parse-error', 'printable-ascii'],
    ['\\', '', 'parse-error', 'printable-ascii'],
    ['a', 'ii', 'parse-error', 'printable-ascii'],
    ['(?-:a)', '', 'parse-error', 'printable-ascii'],
  ]

  for (const [source, flags, expected, profile] of parserCases) {
    const res = parseRegex(source, flags, { alphabetProfile: profile })
    assert.equal(res.ok, false, `Expected /${source}/${flags} (${profile}) to fail with ${expected}`)
    assert.equal(
      res.reason,
      expected,
      `For /${source}/${flags} (${profile}): expected ${expected}, got ${res.reason} (${res.detail})`
    )
  }

  // regex-compilation-failed
  const emptyPat = checkGlobEquivalence('', { layer: 'regex-level' })
  assert.equal(emptyPat.status, 'out-of-fragment')
  assert.equal(emptyPat.reason, 'regex-compilation-failed')

  // unsupported-option (minimatch & picomatch)
  const mmOptOofs = [
    { matchBase: true },
    { flipNegate: true },
    { windowsPathsNoEscape: true },
    { optimizationLevel: 2 },
    { platform: 'win32' },
    { preserveMultipleSlashes: true },
  ]
  for (const mmOpt of mmOptOofs) {
    const r = checkGlobEquivalence('[!a]', { minimatchOptions: mmOpt, layer: 'matcher-faithful' })
    assert.equal(r.status, 'out-of-fragment')
    assert.equal(r.reason, 'unsupported-option')
  }

  const pmOptOofs = [
    { windows: true },
    { capture: true },
    { matchBase: true },
    { basename: true },
    { contains: true },
    { ignore: 'a' },
  ]
  for (const pmOpt of pmOptOofs) {
    const r = checkGlobEquivalence('[!a]', { picomatchOptions: pmOpt, layer: 'matcher-faithful' })
    assert.equal(r.status, 'out-of-fragment')
    assert.equal(r.reason, 'unsupported-option')
  }
})

// ============================================================================
// 3. 6,000+ seeded (regex, string) differential fuzz vs native V8 RegExp
// ============================================================================

test('symbolic-dfa: 6,000+ seeded (regex, string) differential fuzz cross-check vs V8 RegExp (0 mismatches)', () => {
  const { int, pick } = makeRand(20261206)
  const alphabet = resolveAlphabet({ profile: 'printable-ascii', includeLineTerminators: true })

  const ATOMS = [
    'a', 'b', 'A', '.', '\\.', '\\/', '[ab]', '[^a]', '[^a/]', '[a-c]', '[^a-b]',
    '\\d', '\\D', '\\w', '\\s', '[]', '[^]',
    '(?=a)', '(?!a)', '(?=\\.)', '(?!\\.)', '(?!^a$)', '(?=(?:^|\\/)\\.)',
    '(?!(?:^|\\/)\\.)', '(?=$)', '(?!$)', '(?=^)', '(?!a?)', '(?=b?)',
    '^', '$',
  ]
  const QUANTIFIERS = ['', '', '', '*', '+', '?', '*?', '+?', '??', '{0,2}', '{1,2}', '{2}']
  const NON_QUANTIFIABLE = new Set(['^', '$'])

  const curatedRegexes: Array<[string, string]> = [
    ['^(?!\\.)[^a]$', ''],
    ['^(?:(?!(?:\\/|\\^)\\.).)*?$', ''],
    ['^(?:(?!(?:\\/|^)\\.).)*?$', ''],
    ['^(?!(?:^|\\/)\\.\\.?(?:$|\\/))[^a]$', ''],
    ['^(?:(?!\\.)(?=.)[^/]*?\\/?)$', ''],
    ['^(?:(?!\\.)[^/]*?\\.(?=.)[^/]*?\\/?)$', ''],
    ['^a|b$', ''],
    ['(?=a$)', ''],
    ['(?!a)b', ''],
    ['^(?:(?!b)a?)*$', ''],
    ['^(?:(?!a)|b)*$', ''],
    ['^(?:(?=a)a|b)*$', ''],
    ['^(?:a?b*)*c$', ''],
    ['^(?:(?!a?)*b)$', ''],
    ['^(?!^a$).+$', ''],
    ['^(?!^(?:a)$).*$', ''],
    ['^[^a]$', 'i'],
    ['^[a-c][^b]$', 'i'],
    ['^.*$', ''],
    ['^.*$', 's'],
    ['^.+?$', 'is'],
    ['^a(?=b?)$', ''],
    ['^a(?!(?!b))$', ''],
    ['a^b', ''],
    ['^$', ''],
    ['(?:)', ''],
    ['a|', ''],
    ['^(?:^|/)\\.(?:$|/)$', ''],
  ]

  const regexList: Array<[string, string]> = [...curatedRegexes]
  const FLAGS_POOL = ['', '', '', 'i', 's', 'is']

  const makeSubExpr = (depth: number): string => {
    const len = 1 + int(3)
    const parts: string[] = []
    for (let i = 0; i < len; i++) {
      let piece: string
      const roll = int(10)
      if (depth > 0 && roll < 2) {
        const prefix = pick(['(?:', '(', '(?=', '(?!'])
        piece = `${prefix}${makeSubExpr(depth - 1)})`
      } else if (depth > 0 && roll === 2) {
        piece = `(?:${makeSubExpr(depth - 1)}|${makeSubExpr(depth - 1)})`
      } else {
        piece = pick(ATOMS)
      }
      if (!NON_QUANTIFIABLE.has(piece)) {
        const q = pick(QUANTIFIERS)
        // Avoid quantifying lookaheads too wildly with {2} vs Annex B, though we support it
        piece += q
      }
      parts.push(piece)
    }
    return parts.join('')
  }

  while (regexList.length < 260) {
    const anchorMode = int(4)
    const body = makeSubExpr(1)
    const src = anchorMode === 0
      ? `^${body}$`
      : anchorMode === 1
        ? `^${body}`
        : anchorMode === 2
          ? `${body}$`
          : body
    const flags = pick(FLAGS_POOL)
    try {
      // Ensure valid V8 RegExp before adding to differential pool
      void new RegExp(src, flags)
      regexList.push([src, flags])
    } catch {
      // Skip invalid random syntax
    }
  }

  const CHAR_POOL = ['a', 'b', 'c', 'A', 'B', '.', '/', '0', ' ', '\n', '\r', '\u2028']
  const fixedStrings = [
    '', 'a', 'b', 'c', 'A', 'B', '.', '..', '.a', 'a.', '/', 'a/b', 'a/.b', '.a/b',
    'ab', 'ba', 'aa', 'bb', 'a\nb', '\n', '0', ' ', 'a/./b', 'a/b/',
  ]

  let totalChecks = 0
  for (const [src, flags] of regexList) {
    const re = new RegExp(src, flags)
    const parsed = parseRegex(re, { alphabet })
    assert.equal(parsed.ok, true, `Failed to parse valid generated regex /${src}/${flags}: ${parsed.ok ? '' : parsed.detail}`)
    const partition = partitionMinterms(parsed.charSets, alphabet)
    const compiled = compileRegexToDfa(parsed, partition, { maxDfaStates: 2048, maxFormulaNodes: 256 })
    if (!compiled.ok) {
      // Rare high-state random combo is allowed to hit budget cleanly
      assert.ok(compiled.reason === 'state-limit-exceeded' || compiled.reason === 'formula-complexity-exceeded')
      continue
    }

    const testStrings = [...fixedStrings]
    for (let k = 0; k < 4; k++) {
      const slen = int(6)
      let s = ''
      for (let j = 0; j < slen; j++) s += pick(CHAR_POOL)
      testStrings.push(s)
    }

    for (const s of testStrings) {
      const expected = re.test(s)
      const actual = dfaAccepts(compiled.dfa, partition, s)
      assert.equal(
        actual,
        expected,
        `DFA vs V8 RegExp mismatch on /${src}/${flags} input=${JSON.stringify(s)}: dfa=${actual}, v8=${expected}`
      )
      totalChecks++
    }
  }

  assert.ok(totalChecks >= 6000, `Expected >= 6,000 DFA-vs-V8 checks, ran ${totalChecks}`)
})

// ============================================================================
// 4. 4,000+ seeded (pattern, path) matcher-faithful fuzz vs live minimatch/picomatch
// ============================================================================

test('glob-equivalence: 4,000+ seeded matcher-faithful fuzz cross-check vs live minimatch() and picomatch() (0 mismatches)', () => {
  const { int, pick } = makeRand(77777)

  const SEG_TOKENS = [
    'a', 'b', 'ab', 'A', '*', '**', '?', '??', 'a*', '*b', '*.', '*..', '*.*', '.*',
    '?a', '?.', '*\\a', '?\\a', '[ab]', '[!a]', '[^a]', '[!a]*', '[!a]b', '[a.]b',
    '{a,b}', '.a', '.', '..', '@(a|b)', '?(a)', '+(a)', '*(a)',
  ]

  const curatedPatterns = [
    'a', 'b', '*', '**', '?', '??', '*a', 'a*', '*.', '*..', '*.*', '.*', '*\\a', '?\\a',
    '[!a]', '[^a]', '[ab]', '[!a]*', '[!a]b', '[a.]b', '{a,b}',
    'a/**', 'a/**/', '**/b', '**/b/**', 'a/**/b', 'a/**/b/**/c', '**/a/**/.b', 'a/**/.b/**/c',
    '!a', '!!a', '!*', '!(a)', '!', '#comment', '/a', 'a/', '/',
    'a/..', 'a/../b', '*b/**', '*/**/[!a]', '[!a]/[ab]',
  ]

  const patterns = new Set<string>(curatedPatterns)
  while (patterns.size < 180) {
    const segCount = 1 + int(3)
    const segs: string[] = []
    for (let i = 0; i < segCount; i++) {
      segs.push(pick(SEG_TOKENS))
    }
    let pat = segs.join('/')
    const roll = int(12)
    if (roll === 0) pat = `!${pat}`
    else if (roll === 1) pat = `/${pat}`
    else if (roll === 2) pat = `${pat}/`
    patterns.add(pat)
  }

  const mmOptionProfiles: ReadonlyArray<Record<string, unknown>> = [
    {},
    { dot: true },
    { nocase: true },
    { dot: true, nocase: true },
    { noglobstar: true },
    { nobrace: true },
    { nonegate: true },
  ]

  const pmOptionProfiles: ReadonlyArray<Record<string, unknown>> = [
    {},
    { dot: true },
    { nocase: true },
    { posix: true },
    { posix: true, strictSlashes: true },
    { posix: true, dot: true, strictSlashes: true },
    { noglobstar: true },
    { nobrace: true },
    { nonegate: true },
  ]

  const basePaths = [
    '', '.', '..', '...', 'a', 'b', 'A', 'B', 'ab', 'c',
    '.a', '.b', '..a', 'a.', 'a..', 'a.b',
    '/', '//', '/a', 'a/', 'a//', 'a/b', 'a//b', 'a/b/',
    'a/.b', 'a/./b', 'a/../b', 'a/b/c', 'x/a/y/.b', 'a/.b/c',
    '\\a', 'x\\a', 'a\\a', '[!a]', '[ab]', '!(a)', '(a)', '#comment', 'a/b/c/',
    '\n', 'a/\n',
  ]

  let mmChecks = 0
  let pmChecks = 0

  for (const pat of patterns) {
    const mmOpts = pick(mmOptionProfiles)
    const mmComp = compileMinimatchFaithful(pat, mmOpts, { includeLineTerminators: true })
    assert.equal(mmComp.ok, true, `compileMinimatchFaithful failed on ${JSON.stringify(pat)}: ${mmComp.ok ? '' : mmComp.detail}`)

    const pmOpts = pick(pmOptionProfiles)
    const pmComp = compilePicomatchFaithful(pat, pmOpts, { includeLineTerminators: true })
    assert.equal(pmComp.ok, true, `compilePicomatchFaithful failed on ${JSON.stringify(pat)}: ${pmComp.ok ? '' : pmComp.detail}`)
    const pmLive = picomatch(pat, pmOpts)

    // Always include `pat` itself to exercise picomatch#71 literal self-equality!
    const pathsToTest = [...basePaths, pat]
    for (const p of pathsToTest) {
      const liveMm = minimatch(p, pat, { platform: 'linux', ...mmOpts } as MinimatchOptions)
      const dfaMm = dfaAccepts(mmComp.dfa, mmComp.partition, p)
      assert.equal(
        dfaMm,
        liveMm,
        `minimatch-faithful DFA mismatch: pattern=${JSON.stringify(pat)} opts=${JSON.stringify(mmOpts)} path=${JSON.stringify(p)} dfa=${dfaMm} live=${liveMm}`
      )
      mmChecks++

      const livePm = pmLive(p)
      const dfaPm = dfaAccepts(pmComp.dfa, pmComp.partition, p)
      assert.equal(
        dfaPm,
        livePm,
        `picomatch-faithful DFA mismatch: pattern=${JSON.stringify(pat)} opts=${JSON.stringify(pmOpts)} path=${JSON.stringify(p)} dfa=${dfaPm} live=${livePm}`
      )
      pmChecks++
    }
  }

  assert.ok(mmChecks >= 4000, `Expected >= 4,000 minimatch-faithful checks, ran ${mmChecks}`)
  assert.ok(pmChecks >= 4000, `Expected >= 4,000 picomatch-faithful checks, ran ${pmChecks}`)
})

// ============================================================================
// 5. Brute-force mathematical global minimality proof test
// ============================================================================

test('glob-equivalence: brute-force exhaustive enumeration proves global minimality & ≺-minimality', () => {
  const isInDomain = (s: string, domain: 'normalized-posix-path' | 'nonempty-segments'): boolean => {
    if (s.length === 0) return false
    const segs = s.split('/')
    for (const seg of segs) {
      if (seg.length === 0) return false
      if (domain === 'normalized-posix-path' && (seg === '.' || seg === '..')) return false
    }
    return true
  }

  // Brute-force enumerate all strings over `chars` sorted strictly by (len, ≺_lex)
  // up to `maxLen`, returning the FIRST string satisfying `predicate`.
  const bruteForceShortest = (
    chars: readonly string[],
    maxLen: number,
    predicate: (s: string) => boolean
  ): string | null => {
    const sortedChars = [...chars].sort((a, b) => compareCodeUnits(a.charCodeAt(0), b.charCodeAt(0)))
    let frontier: string[] = ['']
    for (let len = 0; len <= maxLen; len++) {
      for (const s of frontier) {
        if (predicate(s)) {
          return s
        }
      }
      if (len === maxLen) break
      const next: string[] = []
      for (const prefix of frontier) {
        for (const ch of sortedChars) {
          next.push(prefix + ch)
        }
      }
      frontier = next
    }
    return null
  }

  const cases: Array<{
    pattern: string
    options: Parameters<typeof checkGlobEquivalence>[1]
    domain: 'normalized-posix-path' | 'nonempty-segments'
    evalLeft: (s: string) => boolean
    evalRight: (s: string) => boolean
    expectedTypeI: string | null
    expectedTypeII: string | null
    alphaChars: readonly string[]
  }> = [
    {
      pattern: '[!a]',
      options: { layer: 'regex-level', domain: 'normalized-posix-path' },
      domain: 'normalized-posix-path',
      evalLeft: (s) => (minimatch.makeRe('[!a]') as RegExp).test(s),
      evalRight: (s) => picomatch.makeRe('[!a]').test(s),
      expectedTypeI: 'b',
      expectedTypeII: 'a',
      alphaChars: ['a', 'b', '0', '.', '/', '!', '[', ']'],
    },
    {
      pattern: '[!a]',
      options: { picomatchOptions: { posix: true, strictSlashes: true }, layer: 'matcher-faithful', domain: 'normalized-posix-path' },
      domain: 'normalized-posix-path',
      evalLeft: (s) => minimatch(s, '[!a]'),
      evalRight: (s) => picomatch('[!a]', { posix: true, strictSlashes: true })(s),
      expectedTypeI: null,
      expectedTypeII: '[!a]',
      alphaChars: ['a', 'b', '0', '.', '/', '!', '[', ']'],
    },
    {
      pattern: '[!a]',
      options: { picomatchOptions: { posix: true, strictSlashes: true }, layer: 'regex-level', domain: 'nonempty-segments' },
      domain: 'nonempty-segments',
      evalLeft: (s) => (minimatch.makeRe('[!a]') as RegExp).test(s),
      evalRight: (s) => picomatch.makeRe('[!a]', { posix: true, strictSlashes: true }).test(s),
      expectedTypeI: null,
      expectedTypeII: '.',
      alphaChars: ['a', 'b', '0', '.', '/', '!'],
    },
    {
      pattern: '[!a]*',
      options: { picomatchOptions: { posix: true, strictSlashes: true }, layer: 'regex-level', domain: 'normalized-posix-path' },
      domain: 'normalized-posix-path',
      evalLeft: (s) => (minimatch.makeRe('[!a]*') as RegExp).test(s),
      evalRight: (s) => picomatch.makeRe('[!a]*', { posix: true, strictSlashes: true }).test(s),
      expectedTypeI: null,
      expectedTypeII: '.a',
      alphaChars: ['a', 'b', '0', '.', '/', '!', '*'],
    },
    {
      pattern: '[!a]b',
      options: { picomatchOptions: { posix: true, strictSlashes: true }, layer: 'regex-level', domain: 'normalized-posix-path' },
      domain: 'normalized-posix-path',
      evalLeft: (s) => (minimatch.makeRe('[!a]b') as RegExp).test(s),
      evalRight: (s) => picomatch.makeRe('[!a]b', { posix: true, strictSlashes: true }).test(s),
      expectedTypeI: null,
      expectedTypeII: '.b',
      alphaChars: ['a', 'b', 'c', '0', '.', '/'],
    },
    {
      pattern: '[a.]b',
      options: { picomatchOptions: { posix: true, strictSlashes: true }, layer: 'regex-level', domain: 'normalized-posix-path' },
      domain: 'normalized-posix-path',
      evalLeft: (s) => (minimatch.makeRe('[a.]b') as RegExp).test(s),
      evalRight: (s) => picomatch.makeRe('[a.]b', { posix: true, strictSlashes: true }).test(s),
      expectedTypeI: null,
      expectedTypeII: '.b',
      alphaChars: ['a', 'b', 'c', '0', '.', '/'],
    },
    {
      pattern: '*.*',
      options: { picomatchOptions: { posix: true, strictSlashes: true }, layer: 'regex-level', domain: 'normalized-posix-path' },
      domain: 'normalized-posix-path',
      evalLeft: (s) => (minimatch.makeRe('*.*') as RegExp).test(s),
      evalRight: (s) => picomatch.makeRe('*.*', { posix: true, strictSlashes: true }).test(s),
      expectedTypeI: 'a.',
      expectedTypeII: null,
      alphaChars: ['a', 'b', '0', '.', '/', '*'],
    },
    {
      pattern: 'a/**',
      options: { layer: 'minimatch-self-audit', domain: 'normalized-posix-path' },
      domain: 'normalized-posix-path',
      evalLeft: (s) => minimatch(s, 'a/**'),
      evalRight: (s) => (minimatch.makeRe('a/**') as RegExp).test(s),
      expectedTypeI: null,
      expectedTypeII: 'a',
      alphaChars: ['a', 'b', '.', '/', '*'],
    },
  ]

  for (const c of cases) {
    const res = checkGlobEquivalence(c.pattern, c.options)
    assert.equal(res.status, 'non-equivalent')
    assert.equal(res.typeIWitness ? res.typeIWitness.witness : null, c.expectedTypeI)
    assert.equal(res.typeIIWitness ? res.typeIIWitness.witness : null, c.expectedTypeII)

    if (c.expectedTypeI !== null) {
      const bfI = bruteForceShortest(
        c.alphaChars,
        c.expectedTypeI.length,
        (s) => isInDomain(s, c.domain) && c.evalLeft(s) && !c.evalRight(s)
      )
      assert.equal(bfI, c.expectedTypeI, `Brute-force Type I minimality check failed for ${c.pattern}`)
    }
    if (c.expectedTypeII !== null) {
      const bfII = bruteForceShortest(
        c.alphaChars,
        c.expectedTypeII.length,
        (s) => isInDomain(s, c.domain) && !c.evalLeft(s) && c.evalRight(s)
      )
      assert.equal(bfII, c.expectedTypeII, `Brute-force Type II minimality check failed for ${c.pattern}`)
    }
  }
})

// ============================================================================
// 6. DFA combinators & Domain DFAs + Budget safety (< 50ms)
// ============================================================================

test('symbolic-dfa: Domain DFAs and combinators behave exactly on edge inputs', () => {
  const alpha = PRINTABLE_ASCII_CHARSET
  const part = partitionMinterms(
    [...getDomainCharSets('normalized-posix-path'), singleChar('a'.charCodeAt(0)), singleChar('b'.charCodeAt(0))],
    alpha
  )

  const dNorm = buildDomainDfa('normalized-posix-path', part)
  const dSegs = buildDomainDfa('nonempty-segments', part)
  const dAscii = buildDomainDfa('unrestricted-ascii', part)

  const domainSamples: Array<[string, boolean, boolean, boolean]> = [
    ['', false, false, true],
    ['a', true, true, true],
    ['.', false, true, true],
    ['..', false, true, true],
    ['...', true, true, true],
    ['.a', true, true, true],
    ['..a', true, true, true],
    ['a.', true, true, true],
    ['a/b', true, true, true],
    ['a/.b', true, true, true],
    ['a/./b', false, true, true],
    ['a/../b', false, true, true],
    ['a/.', false, true, true],
    ['a/..', false, true, true],
    ['/a', false, false, true],
    ['a/', false, false, true],
    ['a//b', false, false, true],
  ]

  for (const [s, expNorm, expSegs, expAscii] of domainSamples) {
    assert.equal(dfaAccepts(dNorm, part, s), expNorm, `D_posix_norm on ${JSON.stringify(s)}`)
    assert.equal(dfaAccepts(dSegs, part, s), expSegs, `D_segments on ${JSON.stringify(s)}`)
    assert.equal(dfaAccepts(dAscii, part, s), expAscii, `D_ascii on ${JSON.stringify(s)}`)
  }

  // Combinator identities: (L(a) · L(b))* ∩ ¬L("") matches ab, abab, rejects "", a, aba
  const litA = dfaLiteral(part, 'a')
  const litB = dfaLiteral(part, 'b')
  assert.equal(litA.ok && litB.ok, true)
  if (litA.ok && litB.ok) {
    const ab = dfaConcat(litA.dfa, litB.dfa)
    assert.equal(ab.ok, true)
    if (ab.ok) {
      const abStar = dfaStar(ab.dfa)
      const abUnion = dfaUnion(litA.dfa, litB.dfa)
      assert.equal(abStar.ok && abUnion.ok, true)
      if (abStar.ok && abUnion.ok) {
        const emptyLit = dfaLiteral(part, '')
        assert.equal(emptyLit.ok, true)
        if (emptyLit.ok) {
          const nonEmptyAbStar = dfaIntersect(abStar.dfa, dfaComplement(emptyLit.dfa))
          assert.equal(nonEmptyAbStar.ok, true)
          if (nonEmptyAbStar.ok) {
            assert.equal(dfaAccepts(nonEmptyAbStar.dfa, part, ''), false)
            assert.equal(dfaAccepts(nonEmptyAbStar.dfa, part, 'ab'), true)
            assert.equal(dfaAccepts(nonEmptyAbStar.dfa, part, 'abab'), true)
            assert.equal(dfaAccepts(nonEmptyAbStar.dfa, part, 'aba'), false)
            assert.equal(dfaAccepts(nonEmptyAbStar.dfa, part, 'a'), false)
          }
        }
      }
    }
  }
})

test('symbolic-dfa & glob-equivalence: tight budgets abort with structured out-of-fragment in < 50ms', () => {
  const alpha = PRINTABLE_ASCII_CHARSET

  // 1. maxDfaStates budget on DFA requiring > 10 states (e.g. a.{10}b has 2^11 = 2048 states!)
  const t0 = performance.now()
  const pExp = parseRegex('^.*a.{10}$', '', { alphabet: alpha })
  assert.equal(pExp.ok, true)
  if (pExp.ok) {
    const part = partitionMinterms(pExp.charSets, alpha)
    const r = compileRegexToDfa(pExp, part, { maxDfaStates: 16 })
    const elapsed = performance.now() - t0
    assert.equal(r.ok, false)
    assert.equal(r.reason, 'state-limit-exceeded')
    assert.ok(elapsed < 50, `maxDfaStates abort took ${elapsed.toFixed(1)}ms (expected < 50ms)`)
  }

  // 2. maxFormulaNodes budget
  const t1 = performance.now()
  const pForm = parseRegex('^(?:a|b)(?:a|b)(?:a|b)(?:a|b)(?:a|b)$', '', { alphabet: alpha })
  assert.equal(pForm.ok, true)
  if (pForm.ok) {
    const part = partitionMinterms(pForm.charSets, alpha)
    const r = compileRegexToDfa(pForm, part, { maxFormulaNodes: 2 })
    const elapsed = performance.now() - t1
    // Either succeeds within tiny nodes or cleanly hits formula-complexity-exceeded
    assert.ok(elapsed < 50, `maxFormulaNodes check took ${elapsed.toFixed(1)}ms (expected < 50ms)`)
    if (!r.ok) {
      assert.equal(r.reason, 'formula-complexity-exceeded')
    }
  }

  // Force formula-complexity-exceeded explicitly with intersecting lookaheads
  const t2 = performance.now()
  const pLa = parseRegex('^(?=.*a)(?=.*b)(?=.*c)(?=.*d).*$', '', { alphabet: alpha })
  assert.equal(pLa.ok, true)
  if (pLa.ok) {
    const part = partitionMinterms(pLa.charSets, alpha)
    const r = compileRegexToDfa(pLa, part, { maxFormulaNodes: 2 })
    const elapsed = performance.now() - t2
    assert.equal(r.ok, false)
    assert.equal(r.reason, 'formula-complexity-exceeded')
    assert.ok(elapsed < 50, `Forced formula-complexity-exceeded took ${elapsed.toFixed(1)}ms`)
  }

  // 3. maxProductStates budget
  const t3 = performance.now()
  const prodRes = checkGlobEquivalence('[!a]/[ab]/*b', {
    picomatchOptions: { posix: true, strictSlashes: true },
    layer: 'matcher-faithful',
    maxProductStates: 3,
  })
  const elapsed3 = performance.now() - t3
  assert.equal(prodRes.status, 'out-of-fragment')
  assert.equal(prodRes.side, 'product')
  assert.equal(prodRes.reason, 'state-limit-exceeded')
  assert.ok(elapsed3 < 50, `maxProductStates abort took ${elapsed3.toFixed(1)}ms`)

  // 4. maxQuantifierExpansion budget
  const t4 = performance.now()
  const qRes = parseRegex('^a{20}$', '', { maxQuantifierExpansion: 8 })
  const elapsed4 = performance.now() - t4
  assert.equal(qRes.ok, false)
  assert.equal(qRes.reason, 'quantifier-bound-exceeded')
  assert.ok(elapsed4 < 50, `maxQuantifierExpansion abort took ${elapsed4.toFixed(1)}ms`)

  // 5. Direct checkRegexEquivalence equivalence & non-equivalence
  const eqRe = checkRegexEquivalence(/^(?!\.)[^a]$/, /^[^a./]$/, { domain: 'normalized-posix-path' })
  assert.equal(eqRe.status, 'equivalent')
  assert.equal(eqRe.typeIWitness, null)
  assert.equal(eqRe.typeIIWitness, null)

  // findShortestWitnesses soundness: hitting maxProductStates never falsely claims null
  const p1 = parseRegex('^a.*b$')
  const p2 = parseRegex('^a.*c$')
  assert.equal(p1.ok && p2.ok, true)
  if (p1.ok && p2.ok) {
    const part = partitionMinterms([...p1.charSets, ...p2.charSets, ...getDomainCharSets('normalized-posix-path')], alpha)
    const d1 = compileRegexToDfa(p1, part)
    const d2 = compileRegexToDfa(p2, part)
    assert.equal(d1.ok && d2.ok, true)
    if (d1.ok && d2.ok) {
      const bfs = findShortestWitnesses(d1.dfa, d2.dfa, buildDomainDfa('normalized-posix-path', part), part, 2)
      assert.equal(bfs.ok, false)
      assert.equal(bfs.reason, 'state-limit-exceeded')
    }
  }
})

// ============================================================================
// 7. End-to-end harness determinism, Markdown/JSON parity, and zero mismatches
// ============================================================================

test('glob-automata-equivalence harness: deterministic report, JSON/Markdown parity, and exact key proofs', () => {
  const first = buildAutomataEquivalenceReport()
  const second = buildAutomataEquivalenceReport()

  assert.deepEqual(first, second)
  assert.equal(first.soundness.internalRegexMismatches, 0)
  assert.equal(first.soundness.matcherFaithfulMismatches, 0)
  assert.ok(first.soundness.totalEquivalenceChecks > 1000)
  assert.ok(first.soundness.totalWitnessesVerified > 1000)

  // Every out-of-fragment guard probe must match its expected reason
  for (const probe of first.outOfFragmentProbes) {
    assert.equal(
      probe.matched,
      true,
      `Out-of-fragment probe '${probe.id}' expected ${probe.expectedReason}, got ${probe.actualReason}`
    )
  }

  // Zero out-of-fragment across all 144 corpus patterns
  assert.equal(first.provenance.uniqueCorpusPatterns, 144)
  for (const row of first.corpusMatrix) {
    assert.equal(row.outOfFragmentCount, 0)
    assert.equal(row.regexVerifiedCount, row.totalPatterns)
    if (row.layer === 'matcher-faithful') {
      assert.equal(row.liveMatcherVerifiedCount, row.totalPatterns)
    }
  }

  // Verify key targeted formal outcomes
  const byId = new Map(first.targetedProbes.map((e) => [e.id, e.result]))

  const defBracket = byId.get('bracket-negation-default-regex')!
  assert.equal(defBracket.status, 'non-equivalent')
  assert.equal(defBracket.typeIWitness?.witness, 'b')
  assert.equal(defBracket.typeIIWitness?.witness, 'a')

  const eqBracket = byId.get('bracket-negation-posix-strict-regex')!
  assert.equal(eqBracket.status, 'equivalent')

  const faithfulBracket = byId.get('bracket-negation-posix-strict-faithful')!
  assert.equal(faithfulBracket.status, 'non-equivalent')
  assert.equal(faithfulBracket.typeIWitness, null)
  assert.equal(faithfulBracket.typeIIWitness?.witness, '[!a]')
  assert.equal(faithfulBracket.regexVsMatcherDrift, true)

  const segBracket = byId.get('bracket-negation-d-segments')!
  assert.equal(segBracket.status, 'non-equivalent')
  assert.equal(segBracket.typeIIWitness?.witness, '.')

  const dotStarBracket = byId.get('leading-negated-bracket-star')!
  assert.equal(dotStarBracket.status, 'non-equivalent')
  assert.equal(dotStarBracket.typeIIWitness?.witness, '.a')

  const starDotStar = byId.get('star-dot-star-trailing-dot')!
  assert.equal(starDotStar.status, 'non-equivalent')
  assert.equal(starDotStar.typeIWitness?.witness, 'a.')

  const starDotStarNoFast = byId.get('star-dot-star-fastpaths-false')!
  assert.equal(starDotStarNoFast.status, 'equivalent')

  const gsNewline = byId.get('globstar-newline-d-posix')!
  assert.equal(gsNewline.status, 'non-equivalent')
  assert.equal(gsNewline.typeIWitness?.witness, '\n')

  const alphaOof = byId.get('posix-alpha-out-of-fragment')!
  assert.equal(alphaOof.status, 'out-of-fragment')
  assert.equal(alphaOof.reason, 'unsupported-unicode-property')

  const bmpEq = byId.get('full-bmp-bracket-posix-strict')!
  assert.equal(bmpEq.status, 'equivalent')
  assert.equal(bmpEq.metrics.mintermCount, 4)

  // Additional matcher-faithful edge checks: #comment, escaped \*, full-bmp + /i rejection
  const commentRes = checkGlobEquivalence('#comment', { layer: 'matcher-faithful' })
  assert.equal(commentRes.status, 'non-equivalent')
  assert.equal(commentRes.typeIWitness, null)
  assert.equal(commentRes.typeIIWitness?.witness, '#comment')

  const escStarRes = checkGlobEquivalence('\\*', {
    picomatchOptions: { posix: true, strictSlashes: true },
    layer: 'matcher-faithful',
  })
  assert.equal(escStarRes.status, 'non-equivalent')
  assert.equal(escStarRes.typeIIWitness?.witness, '\\*')

  const bmpNocaseRes = checkGlobEquivalence('[!a]', {
    options: { nocase: true },
    alphabetProfile: 'full-bmp',
    layer: 'regex-level',
  })
  assert.equal(bmpNocaseRes.status, 'out-of-fragment')
  assert.equal(bmpNocaseRes.reason, 'unsupported-flag')

  // Verify minimatch internal self-audit detects internal makeRe drift
  assert.ok(first.minimatchSelfAudit.nonEquivalentCount > 0)
  assert.ok(first.minimatchSelfAudit.equivalentCount > 0)
  assert.equal(first.minimatchSelfAudit.outOfFragmentCount, 0)

  // Compact JSON & Markdown parity
  const jsonText = renderCompactJson(first)
  const parsedJson = JSON.parse(jsonText) as typeof first
  assert.deepEqual(parsedJson, first)

  const md = renderMarkdown(first)
  assert.ok(md.includes('# Symbolic Automata Equivalence & Globally Shortest Witness Finder (Stage 4)'))
  assert.ok(md.includes('## 1. Corpus Equivalence Matrix'))
  assert.ok(md.includes('## 2. Targeted Formal Probes'))
  assert.ok(md.includes('## 3. `minimatch` Internal Parity Self-Audit'))
  assert.ok(md.includes('## 4. Explicit `out-of-fragment` Guard Probes'))
  assert.ok(md.includes('internal DFA-vs-RegExp mismatches: **0**'))
  assert.ok(md.includes('matcher-faithful mismatches: **0**'))
})
