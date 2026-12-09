'use strict'

export {}

import assert from 'node:assert/strict'
import test from 'node:test'

import {
  BMP_SCALAR_CHARSET,
  SURROGATE_CHARSET,
  charSetContains,
  charSetEquals,
  intersectCharSets,
  partitionMinterms,
  resolveAlphabet,
} from '../lib/char-intervals'
import {
  buildAutomataV2Report,
  renderCompactJson,
  renderMarkdown,
} from '../harnesses/glob-automata-v2'
import {
  buildCrossRuntimeDomainDfa,
  checkCrossRuntimeEquivalence,
  compileNodeMatchesGlobFaithful,
  compilePythonFnmatchDfa,
  getCrossRuntimeDomainCharSets,
  isNodeMatchesGlobAvailable,
  runNodeMatchesGlobFidelityFuzz,
} from '../lib/glob-cross-runtime-automata'
import { checkRegexEquivalence } from '../lib/glob-equivalence'
import {
  detectPython,
  evaluatePythonFnmatchBatch,
  parsePythonRegex,
  python312FnmatchTranslate,
  translatePythonFnmatchBatch,
} from '../lib/python-regex-adapter'
import {
  analyzeGlobAmbiguity,
  analyzeRegexAmbiguity,
  probeV8ReDoSScaling,
} from '../lib/regex-ambiguity'
import { parseRegex } from '../lib/regex-ast'
import { compileRegexToDfa, dfaAccepts } from '../lib/symbolic-dfa'

const pathMod = require('node:path') as typeof import('node:path') & {
  posix: typeof import('node:path').posix & {
    matchesGlob?: (candidatePath: string, pattern: string) => boolean
  }
}
const { minimatch } = require('minimatch') as typeof import('minimatch')
const picomatch = require('picomatch') as (glob: string, opts?: Record<string, unknown>) => (s: string) => boolean

// ============================================================================
// 1. Opt-in Unicode / POSIX Property Support & BMP Scalar Surrogate Exclusion
// ============================================================================

test('regex-ast v2: default allowUnicodeProperties=false stays intact while opt-in supports /u, \\p{...}, \\P{...} over surrogate-free BMP', () => {
  // Default remains strict opt-out
  const defProp = parseRegex('\\p{L}', 'u')
  assert.equal(defProp.ok, false)
  assert.equal(defProp.reason, 'unsupported-unicode-property')

  const defFlag = parseRegex('^a$', 'u')
  assert.equal(defFlag.ok, false)
  assert.equal(defFlag.reason, 'unsupported-flag')

  // Opt-in rejects /iu, missing /u on \p{...}, astral code points, surrogates, and invalid /u escapes
  assert.equal(
    parseRegex('\\p{L}', 'iu', { allowUnicodeProperties: true }).ok,
    false
  )
  assert.equal(
    (parseRegex('\\p{L}', 'iu', { allowUnicodeProperties: true }) as { reason: string }).reason,
    'unsupported-flag'
  )
  assert.equal(
    (parseRegex('a', 'i', { alphabetProfile: 'full-bmp', allowUnicodeProperties: true }) as { reason: string }).reason,
    'unsupported-flag'
  )
  assert.equal(
    (parseRegex('\\p{L}', '', { allowUnicodeProperties: true }) as { reason: string }).reason,
    'unsupported-unicode-property'
  )
  assert.equal(
    (parseRegex('\\u{1F600}', 'u', { allowUnicodeProperties: true }) as { reason: string }).reason,
    'unsupported-unicode-property'
  )
  assert.equal(
    (parseRegex('\\uD800', 'u', { allowUnicodeProperties: true }) as { reason: string }).reason,
    'unsupported-unicode-property'
  )
  assert.equal(
    (parseRegex('\\p{BogusProp}', 'u', { allowUnicodeProperties: true }) as { reason: string }).reason,
    'parse-error'
  )
  assert.equal(
    (parseRegex('a\\-', 'u', { allowUnicodeProperties: true }) as { reason: string }).reason,
    'parse-error'
  )
  assert.equal(
    (parseRegex('(?=a)?b', 'u', { allowUnicodeProperties: true }) as { reason: string }).reason,
    'parse-error'
  )
  assert.equal(
    (parseRegex('[\\p{Nd}-a]', 'u', { allowUnicodeProperties: true }) as { reason: string }).reason,
    'parse-error'
  )

  // Surrogates 0xD800..0xDFFF are strictly excluded from full-bmp alphabet when allowUnicodeProperties=true
  const parsedBmp = parseRegex('^[\\p{L}\\p{Nl}]$', 'u', {
    alphabetProfile: 'full-bmp',
    allowUnicodeProperties: true,
  })
  assert.equal(parsedBmp.ok, true)
  if (parsedBmp.ok) {
    assert.equal(charSetEquals(parsedBmp.alphabet, BMP_SCALAR_CHARSET), true)
    assert.deepEqual(intersectCharSets(parsedBmp.alphabet, SURROGATE_CHARSET), [])
    assert.equal(charSetContains(parsedBmp.alphabet, 0xd800), false)
    assert.equal(charSetContains(parsedBmp.alphabet, 0xdfff), false)
  }

  // Differential check vs native V8 /u RegExp across ASCII + BMP scalar characters
  const v8Cases: Array<[string, string]> = [
    ['^[\\p{L}\\p{Nl}]$', 'u'],
    ['^\\P{L}$', 'u'],
    ['^[\\p{Nd}]$', 'u'],
    ['^[\\p{P}]$', 'u'],
    ['^[\\p{Z}\\t\\r\\n\\v\\f]$', 'u'],
    ['^[^\\p{Z}\\p{C}]$', 'u'],
    ['^\\u{41}[\\u{61}-\\u{63}]$', 'u'],
    ['^(?!\\.)[\\p{L}\\p{Nl}\\p{Nd}]+$', 'u'],
  ]
  const bmpSamples = [
    '', 'a', 'Z', '0', '9', '_', '.', '/', '\\', '$', '+', '-', ' ', '\t', '\n', '\r',
    'ª', 'µ', 'À', 'é', 'Ω', 'α', '漢', '٠', '٥', '\u00a0', '\u2028', '§', 'ab', '.a', 'a9',
    'A', 'Abc', 'a/b',
  ]

  let checks = 0
  for (const [src, fl] of v8Cases) {
    const re = new RegExp(src, fl)
    const parsed = parseRegex(re, { alphabetProfile: 'full-bmp', allowUnicodeProperties: true })
    assert.equal(parsed.ok, true, `Failed parsing ${src}/${fl}`)
    if (!parsed.ok) continue
    const part = partitionMinterms(parsed.charSets, parsed.alphabet)
    const comp = compileRegexToDfa(parsed, part)
    assert.equal(comp.ok, true)
    if (!comp.ok) continue
    for (const s of bmpSamples) {
      assert.equal(
        dfaAccepts(comp.dfa, part, s),
        re.test(s),
        `DFA vs V8 /u mismatch on ${src} input=${JSON.stringify(s)}`
      )
      checks++
    }
  }
  assert.ok(checks >= 250)

  // POSIX class equivalence & drift checks via checkRegexEquivalence
  const eqNd = checkRegexEquivalence(/^\P{Nd}$/u, /^[^0-9]$/, {
    alphabetProfile: 'printable-ascii',
    allowUnicodeProperties: true,
  })
  assert.equal(eqNd.status, 'equivalent')

  const bmpAlphaDrift = checkRegexEquivalence(/^(?!\.)[\p{L}\p{Nl}]$/u, /^(?!\.)[a-zA-Z]$/, {
    alphabetProfile: 'full-bmp',
    allowUnicodeProperties: true,
  })
  assert.equal(bmpAlphaDrift.status, 'non-equivalent')
  assert.equal(bmpAlphaDrift.typeIWitness, 'ª')
  assert.equal(bmpAlphaDrift.typeIIWitness, null)
})

// ============================================================================
// 2. Python 3.12 fnmatch.translate Adapter & Graceful Degradation
// ============================================================================

test('python-regex-adapter: translates Python 3.12 fnmatch.translate constructs, rejects unsupported constructs, and degrades cleanly when python3 is missing', () => {
  const alpha = resolveAlphabet({ profile: 'printable-ascii', includeLineTerminators: true })

  // Direct pure-TS Python regex parsing checks (works offline regardless of python3 binary)
  const pyCases: Array<{ pat: string; matches: string[]; rejects: string[] }> = [
    { pat: '[^a]', matches: ['a', '^'], rejects: ['b', 'c', ''] },
    { pat: '[!a]', matches: ['b', '^', '.'], rejects: ['a', '', 'ab'] },
    { pat: '[]a]', matches: [']', 'a'], rejects: ['b', '[]a]'] },
    { pat: '[!]]', matches: ['a', 'b'], rejects: [']', ''] },
    { pat: '[z-a]', matches: [], rejects: ['a', 'z', ''] },
    { pat: '[!z-a]', matches: ['a', 'z', '\n'], rejects: ['', 'ab'] },
    { pat: '*.*', matches: ['a.b', '.a', 'a.', '.'], rejects: ['', 'abc'] },
    { pat: 'a*b*c', matches: ['abc', 'axbyc', 'ab/bc', 'a\nb\nc'], rejects: ['ab', 'bc', 'xabc'] },
    { pat: 'a b-c#d', matches: ['a b-c#d'], rejects: ['a\\ b'] },
  ]

  for (const tc of pyCases) {
    const pyRe = python312FnmatchTranslate(tc.pat)
    const parsed = parsePythonRegex(pyRe, { alphabet: alpha })
    assert.equal(parsed.ok, true, `parsePythonRegex failed on ${tc.pat} -> ${pyRe}`)
    if (!parsed.ok) continue
    const part = partitionMinterms(parsed.charSets, alpha)
    const dfaRes = compileRegexToDfa(parsed, part)
    assert.equal(dfaRes.ok, true)
    if (!dfaRes.ok) continue
    for (const s of tc.matches) {
      assert.equal(dfaAccepts(dfaRes.dfa, part, s), true, `Expected Python ${tc.pat} (${pyRe}) to match ${JSON.stringify(s)}`)
    }
    for (const s of tc.rejects) {
      assert.equal(dfaAccepts(dfaRes.dfa, part, s), false, `Expected Python ${tc.pat} (${pyRe}) to reject ${JSON.stringify(s)}`)
    }
  }

  // Unsupported Python constructs return structured out-of-fragment reasons
  const oofCases: Array<[string, string]> = [
    ['(?<=a)b', 'unsupported-lookbehind'],
    ['(?<!a)b', 'unsupported-lookbehind'],
    ['(a)\\1', 'unsupported-backreference'],
    ['(?P<x>a)(?P=x)', 'unsupported-backreference'],
    ['\\ba\\b', 'unsupported-word-boundary'],
    ['(?i:a)', 'unsupported-inline-modifier'],
    ['(?m:^a$)', 'unsupported-inline-modifier'],
    ['(?>a|ab)c', 'unsupported-atomic-group'],
    ['(?>.*?a)b', 'unsupported-atomic-group'],
    ['a++', 'unsupported-atomic-group'],
    ['a{99}', 'quantifier-bound-exceeded'],
    ['[unclosed', 'parse-error'],
    ['[\\z]', 'parse-error'],
  ]
  for (const [pyRe, expectedReason] of oofCases) {
    const res = parsePythonRegex(pyRe, { alphabet: alpha })
    assert.equal(res.ok, false, `Expected ${pyRe} to be out-of-fragment`)
    assert.equal(res.reason, expectedReason, `For ${pyRe}: expected ${expectedReason}, got ${res.reason}`)
  }

  // Python >= 3.14 strict end-of-string anchor `\z` maps identically to `AST_END_ANCHOR`
  const py314Parsed = parsePythonRegex('(?s:[\\^a])\\z', { alphabet: alpha })
  assert.equal(py314Parsed.ok, true)
  if (py314Parsed.ok) {
    const part314 = partitionMinterms(py314Parsed.charSets, alpha)
    const dfa314 = compileRegexToDfa(py314Parsed, part314)
    assert.equal(dfa314.ok, true)
    if (dfa314.ok) {
      assert.equal(dfaAccepts(dfa314.dfa, part314, 'a'), true)
      assert.equal(dfaAccepts(dfa314.dfa, part314, '^'), true)
      assert.equal(dfaAccepts(dfa314.dfa, part314, 'b'), false)
      assert.equal(dfaAccepts(dfa314.dfa, part314, 'aa'), false)
      assert.equal(dfaAccepts(dfa314.dfa, part314, ''), false)
    }
  }

  // Graceful degradation when python3 binary is missing
  const missingDet = detectPython({ pythonBin: 'nonexistent-python3-glasshouse-test' })
  assert.equal(missingDet.available, false)
  assert.equal(missingDet.version, null)
  assert.ok(missingDet.reason && missingDet.reason.length > 0)

  const missingTrans = translatePythonFnmatchBatch(['*'], { pythonBin: 'nonexistent-python3-glasshouse-test' })
  assert.equal(missingTrans.status, 'unavailable')
  assert.equal(missingTrans.translations, null)

  const missingEval = evaluatePythonFnmatchBatch([{ pattern: '*', path: 'a' }], {
    pythonBin: 'nonexistent-python3-glasshouse-test',
  })
  assert.equal(missingEval.status, 'unavailable')
  assert.equal(missingEval.results, null)

  const missingCompile = compilePythonFnmatchDfa('[^a]', {
    pythonOptions: { pythonBin: 'nonexistent-python3-glasshouse-test' },
  })
  assert.equal(missingCompile.ok, false)
  assert.equal(missingCompile.reason, 'runtime-unavailable')

  // Explicit offline fallback still marks translationSource as python312-reference-model
  const offlineCompile = compilePythonFnmatchDfa('[^a]', {
    pythonOptions: { pythonBin: 'nonexistent-python3-glasshouse-test' },
    allowPythonOfflineModel: true,
  })
  assert.equal(offlineCompile.ok, true)
  if (offlineCompile.ok) {
    assert.equal(offlineCompile.provenance?.translationSource, 'python312-reference-model')
    assert.equal(offlineCompile.provenance?.pythonAvailable, false)
  }

  // Cross-check python312FnmatchTranslate and DFA against live Python 3.12 when available
  const liveDet = detectPython()
  if (liveDet.available) {
    const pats = pyCases.map((c) => c.pat).concat(['*', '?', 'a*', '*b', '[[:alpha:]]', '[a-c-e]', '[a--b]', '[[a]'])
    const batch = translatePythonFnmatchBatch(pats)
    assert.equal(batch.status, 'available')
    if (batch.status === 'available') {
      for (const pat of pats) {
        // Python >= 3.14 switched fnmatch.translate()'s trailing anchor from \Z to \z;
        // both denote exact end-of-string and parse identically to AST_END_ANCHOR.
        assert.equal(
          python312FnmatchTranslate(pat),
          batch.translations[pat].replace(/\\z$/, '\\Z'),
          `python312FnmatchTranslate diverged from live Python fnmatch.translate (${liveDet.version}) on ${JSON.stringify(pat)}`
        )
      }
    }
    const evalQueries = [
      { pattern: '[]a]', path: ']' },
      { pattern: '[^a]', path: '^' },
      { pattern: '[!]]', path: ']' },
      { pattern: '*.*', path: 'a.b' },
      { pattern: 'a*b*c', path: 'axbyc' },
      { pattern: '[[:alpha:]]', path: 'a]' },
    ]
    const evalRes = evaluatePythonFnmatchBatch(evalQueries)
    assert.equal(evalRes.status, 'available')
    if (evalRes.status === 'available') {
      for (let i = 0; i < evalQueries.length; i++) {
        const q = evalQueries[i]
        const compiled = compilePythonFnmatchDfa(q.pattern, { includeLineTerminators: true })
        assert.equal(compiled.ok, true)
        if (compiled.ok) {
          assert.equal(
            dfaAccepts(compiled.dfa, compiled.partition, q.path),
            evalRes.results[i].fnmatchcase
          )
        }
      }
    }
  }
})

// ============================================================================
// 3. Node path.posix.matchesGlob Fidelity (>= 10,000 Checks) & 4-Runtime Equivalence
// ============================================================================

test('glob-cross-runtime-automata: >= 10,000 seeded Node matchesGlob DFA checks (0 mismatches) & 4-runtime shortest witnesses', () => {
  assert.equal(isNodeMatchesGlobAvailable(), true)
  const fuzz = runNodeMatchesGlobFidelityFuzz({ seed: 20261208, targetPatterns: 240 })
  assert.equal(fuzz.available, true)
  assert.ok(fuzz.totalChecks >= 10000, `Expected >= 10,000 Node matchesGlob checks, got ${fuzz.totalChecks}`)
  assert.equal(fuzz.mismatches, 0)
  assert.equal(fuzz.compilationErrors, 0)

  // single-segment-posix domain DFA exactness
  const segPart = partitionMinterms([...getCrossRuntimeDomainCharSets('single-segment-posix')], resolveAlphabet())
  const segDfa = buildCrossRuntimeDomainDfa('single-segment-posix', segPart)
  for (const [s, expected] of [
    ['', false], ['.', false], ['..', false], ['...', true], ['.a', true], ['a', true], ['a/b', false], ['/a', false],
  ] as const) {
    assert.equal(dfaAccepts(segDfa, segPart, s), expected)
  }

  // Node #67322 [[:alpha:]]- clean error handling
  const nodeCrash = compileNodeMatchesGlobFaithful('[[:alpha:]]-')
  assert.equal(nodeCrash.ok, false)
  assert.equal(nodeCrash.reason, 'regex-compilation-failed')

  // Domain soundness guard: Node optimizationLevel: 2 cannot falsely claim equivalent on unrestricted-ascii
  const domGuard = checkCrossRuntimeEquivalence('b', 'node-matches-glob', 'minimatch', {
    domain: 'unrestricted-ascii',
  })
  assert.equal(domGuard.status, 'out-of-fragment')
  assert.equal(domGuard.reason, 'unsupported-option')

  // Counterexample on unrestricted-ascii ('**' -> '') IS still emitted and live-verified!
  const asciiStarStar = checkCrossRuntimeEquivalence('**', 'node-matches-glob', 'picomatch', {
    domain: 'unrestricted-ascii',
    picomatchOptions: { posix: true, strictSlashes: true },
  })
  assert.equal(asciiStarStar.status, 'non-equivalent')
  assert.equal(asciiStarStar.typeIWitness?.witness, '')
  assert.equal(asciiStarStar.liveVerified, true)

  // Key 4-runtime equivalence witnesses
  const backslash = checkCrossRuntimeEquivalence('a\\b', 'node-matches-glob', 'minimatch', {
    domain: 'normalized-posix-path',
  })
  assert.equal(backslash.status, 'non-equivalent')
  assert.equal(backslash.typeIWitness?.witness, 'a/b')
  assert.equal(backslash.typeIIWitness?.witness, 'ab')
  assert.equal(backslash.liveVerified, true)

  const punct = checkCrossRuntimeEquivalence('[[:punct:]]', 'node-matches-glob', 'picomatch', {
    domain: 'normalized-posix-path',
    allowUnicodeProperties: true,
    picomatchOptions: { posix: true, strictSlashes: true },
  })
  assert.equal(punct.status, 'non-equivalent')
  assert.equal(punct.typeIWitness?.witness, '\\')
  assert.equal(punct.typeIIWitness?.witness, '$')
  assert.equal(punct.liveVerified, true)

  const printDrift = checkCrossRuntimeEquivalence('[[:print:]]', 'node-matches-glob', 'picomatch', {
    domain: 'normalized-posix-path',
    allowUnicodeProperties: true,
    picomatchOptions: { posix: true, strictSlashes: true },
  })
  assert.equal(printDrift.status, 'non-equivalent')
  assert.equal(printDrift.typeIWitness, null)
  assert.equal(printDrift.typeIIWitness?.witness, 'a')
  assert.equal(printDrift.liveVerified, true)

  // Verify live Python checks when available
  if (detectPython().available) {
    const caret = checkCrossRuntimeEquivalence('[^a]', 'node-matches-glob', 'python-fnmatch', {
      domain: 'single-segment-posix',
    })
    assert.equal(caret.status, 'non-equivalent')
    assert.equal(caret.typeIWitness?.witness, 'b')
    assert.equal(caret.typeIIWitness?.witness, 'a')
    assert.equal(caret.liveVerified, true)

    const pyAlpha = checkCrossRuntimeEquivalence('[[:alpha:]]', 'node-matches-glob', 'python-fnmatch', {
      domain: 'single-segment-posix',
      allowUnicodeProperties: true,
    })
    assert.equal(pyAlpha.status, 'non-equivalent')
    assert.equal(pyAlpha.typeIWitness?.witness, 'a')
    assert.equal(pyAlpha.typeIIWitness?.witness, 'a]')
    assert.equal(pyAlpha.liveVerified, true)

    const atomicEq = checkCrossRuntimeEquivalence('a*b*c', 'node-matches-glob', 'python-fnmatch', {
      domain: 'single-segment-posix',
    })
    assert.equal(atomicEq.status, 'equivalent')
  }
})

// ============================================================================
// 4. Formal NFA Ambiguity (EDA / IDA) & (u, v, w) Witness Synthesis
// ============================================================================

test('regex-ambiguity: detects EDA/IDA, synthesizes failing suffixes via dfaComplement, separates V8 blowup vs linear immunity, and preserves unambiguous null results', () => {
  // Exponential Degree of Ambiguity (EDA) + verified V8 blowup
  const edaRegexes: RegExp[] = [
    /^(a+)+$/,
    /^(a|aa)+$/,
    /^(a|a)+$/,
    /^(a*)*b$/,
    /^(a*)+b$/,
    /^(a|a?)+b$/,
    /^((a?)*)*b$/,
    /^(?:a?a?)*b$/,
    /^(?:a|ab|ba)*$/,
    /(a+)+$/,
  ]
  for (const re of edaRegexes) {
    const t0 = performance.now()
    const res = analyzeRegexAmbiguity(re)
    const elapsed = performance.now() - t0
    assert.ok(elapsed < 250, `Ambiguity probe for ${re} took ${elapsed.toFixed(1)}ms (expected < 250ms)`)
    assert.equal(res.status, 'analyzed', `Expected ${re} to be analyzed`)
    if (res.status !== 'analyzed') continue
    assert.equal(res.ambiguityClass, 'EDA', `Expected EDA on ${re}`)
    assert.equal(res.hasEda, true)
    assert.ok(res.edaWitness !== null && res.edaWitness.hasFailingSuffix && res.edaWitness.w !== null)
    for (const chk of res.edaWitness.kChecks) {
      assert.equal(chk.dfaAccepts, false)
    }
    assert.ok(res.v8Empirical !== null && res.v8Empirical.samples.length === 4)
    for (const sample of res.v8Empirical!.samples) {
      if (!sample.timedOut) {
        assert.equal(sample.matched, false, `V8 should reject witness for ${re} at k=${sample.k}`)
      }
    }
    assert.ok(
      res.v8Empirical?.classification === 'timeout-blowup' ||
      res.v8Empirical?.classification === 'superlinear-blowup',
      `Expected V8 blowup on ${re}, got ${res.v8Empirical?.classification}`
    )
  }

  // Glob EDA witnesses via minimatch.makeRe
  for (const pat of ['+(a|aa)', '*(a|a)', '*(a*)', '*(a*a)']) {
    const res = analyzeGlobAmbiguity(pat, 'minimatch')
    assert.equal(res.status, 'analyzed')
    if (res.status !== 'analyzed') continue
    assert.equal(res.ambiguityClass, 'EDA')
    assert.ok(res.edaWitness?.w !== null)
    const mmRe = minimatch.makeRe(pat) as RegExp
    for (const chk of res.edaWitness!.kChecks) {
      assert.equal(chk.dfaAccepts, false)
      if (chk.input.length <= 20) {
        assert.equal(mmRe.test(chk.input), false)
      }
    }
    for (const sample of res.v8Empirical!.samples) {
      if (!sample.timedOut) {
        assert.equal(sample.matched, false)
      }
    }
    assert.ok(
      res.v8Empirical?.classification === 'timeout-blowup' ||
      res.v8Empirical?.classification === 'superlinear-blowup'
    )
  }

  // Unanchored /(a+)+/ has EDA cycle, yet NO failing suffix w exists (every u*v^k*w matches!)
  const unanchored = analyzeRegexAmbiguity(/(a+)+/)
  assert.equal(unanchored.status, 'analyzed')
  if (unanchored.status === 'analyzed') {
    assert.equal(unanchored.ambiguityClass, 'EDA')
    assert.equal(unanchored.edaWitness?.hasFailingSuffix, false)
    assert.equal(unanchored.edaWitness?.w, null)
    assert.equal(unanchored.v8Empirical?.classification, 'not-applicable')
  }

  // Polynomial IDA only (EDA = false, IDA = true)
  for (const re of [/^a*a*b$/, /^.*ab.*$/]) {
    const res = analyzeRegexAmbiguity(re)
    assert.equal(res.status, 'analyzed')
    if (res.status !== 'analyzed') continue
    assert.equal(res.ambiguityClass, 'IDA')
    assert.equal(res.hasEda, false)
    assert.equal(res.hasIda, true)
    assert.ok(res.idaWitness !== null)
  }

  const globIda = analyzeGlobAmbiguity('a*b*c*d', 'minimatch')
  assert.equal(globIda.status, 'analyzed')
  if (globIda.status === 'analyzed') {
    assert.equal(globIda.ambiguityClass, 'IDA')
    assert.equal(globIda.hasEda, false)
    assert.equal(globIda.hasIda, true)
    assert.equal(globIda.idaWitness?.w, '')
  }

  // Provably Unambiguous (EDA = false, IDA = false) Null Results + V8 Linear Execution
  for (const re of [/^(a?)+b$/, /^(?:|a)*b$/, /^(?:a|ab)*$/, /^(?:a|b?)+b$/, /^a*b+c?$/]) {
    const res = analyzeRegexAmbiguity(re)
    assert.equal(res.status, 'analyzed')
    if (res.status !== 'analyzed') continue
    assert.equal(res.ambiguityClass, 'unambiguous', `Expected unambiguous for ${re}`)
    assert.equal(res.hasEda, false)
    assert.equal(res.hasIda, false)
    assert.equal(res.v8Empirical?.classification, 'linear-or-fast')
  }

  for (const [pat, target] of [
    ['a*', 'minimatch'],
    ['a*b', 'minimatch'],
    ['+(a|b)', 'minimatch'],
    ['a', 'picomatch'],
    ['a*', 'picomatch'],
  ] as const) {
    const res = analyzeGlobAmbiguity(pat, target)
    assert.equal(res.status, 'analyzed')
    if (res.status !== 'analyzed') continue
    assert.equal(res.ambiguityClass, 'unambiguous')
    assert.equal(res.hasEda, false)
    assert.equal(res.hasIda, false)
  }

  // Explicit out-of-fragment rejections & fast budget guard
  const oofLookahead = analyzeGlobAmbiguity('a/**/b', 'minimatch')
  assert.equal(oofLookahead.status, 'out-of-fragment')
  assert.equal(oofLookahead.reason, 'unsupported-lookahead')

  const oofLoopAnchor = analyzeRegexAmbiguity(/(^a)*b/)
  assert.equal(oofLoopAnchor.status, 'out-of-fragment')
  assert.equal(oofLoopAnchor.reason, 'unsupported-anchor-in-loop')

  const oofPartialAnchor = analyzeRegexAmbiguity(/^a|b$/)
  assert.equal(oofPartialAnchor.status, 'out-of-fragment')
  assert.equal(oofPartialAnchor.reason, 'unsupported-anchor-in-loop')

  const tightBudget = analyzeRegexAmbiguity(/^(a+)+$/, { maxProductStates: 1 })
  assert.equal(tightBudget.status, 'out-of-fragment')
  assert.equal(tightBudget.reason, 'state-limit-exceeded')

  // Direct time-bounded V8 probe safety test on extreme 40-char ReDoS
  const safeTimeout = probeV8ReDoSScaling(/^(a+)+$/, { u: '', v: 'aa', w: 'b' }, { perCallTimeoutMs: 15 })
  assert.equal(safeTimeout.timedOut, true)
  assert.equal(safeTimeout.classification, 'timeout-blowup')
})

// ============================================================================
// 5. Harness Determinism, JSON/Markdown Parity, and Zero Soundness Mismatches
// ============================================================================

test('glob-automata-v2 harness: deterministic report, JSON/Markdown parity, and exact soundness counts', () => {
  const first = buildAutomataV2Report()
  const second = buildAutomataV2Report()

  assert.deepEqual(first, second)
  assert.equal(first.soundness.nodeFidelityMismatches, 0)
  assert.equal(first.soundness.crossRuntimeLiveMismatches, 0)
  assert.equal(first.soundness.ambiguityDfaWitnessMismatches, 0)
  assert.ok(first.nodeFidelityFuzz.totalChecks >= 10000)
  assert.ok(first.nullResults.verifiedEquivalentCount >= 6)
  assert.ok(first.nullResults.verifiedUnambiguousCount >= 5)

  const json = renderCompactJson(first)
  assert.equal(json, renderCompactJson(second))
  assert.deepEqual(JSON.parse(json), first)

  const md = renderMarkdown(first)
  assert.equal(md, renderMarkdown(second))
  assert.ok(md.includes('# Symbolic Automata v2'))
  assert.ok(md.includes('## 1. Opt-In Unicode / POSIX Property Class Probes'))
  assert.ok(md.includes('## 2. Four-Runtime Formal Equivalence Matrix'))
  assert.ok(md.includes('## 3. Formal NFA Ambiguity (EDA / IDA)'))
  assert.ok(md.includes('## 4. Kept Null Results'))

  // Sanity check live matchesGlob on key witnesses reported in matrix
  assert.equal(pathMod.posix.matchesGlob!('\\', '[[:punct:]]'), true)
  assert.equal(picomatch('[[:punct:]]', { posix: true })('\\'), false)
  assert.equal(pathMod.posix.matchesGlob!('$', '[[:punct:]]'), false)
  assert.equal(picomatch('[[:punct:]]', { posix: true })('$'), true)
  assert.equal(pathMod.posix.matchesGlob!('a', '[[:print:]]'), false)
  assert.equal(picomatch('[[:print:]]', { posix: true })('a'), true)
})
