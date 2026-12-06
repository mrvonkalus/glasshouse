'use strict'

export {}

// Deterministic cross-runtime glob differential & Node.js fs.globSync soundness
// harness (Stage 4 of docs/DEMO-SPRINT.md).
//
// Part 1 (String glob differential, Node >= 20.17 / 22.5 + Python 3):
//   Compares Node's built-in `path.posix.matchesGlob`, `minimatch@10.2.6`,
//   `picomatch@4.0.5` ({ posix: true }), and Python 3 `fnmatch.fnmatchcase` /
//   `PurePosixPath.match` under the normalization contract documented in
//   docs/CROSS-RUNTIME-GLOB-CONTRACT.md.
//
// Part 2 (Filesystem glob soundness, Node >= 22.0.0):
//   Audits `fs.globSync` against file-type soundness, literal-vs-wildcard
//   internal consistency, `path.posix.matchesGlob`, and Python `Path.glob` on a
//   deterministic temporary directory tree, and shrinks generated regular-file
//   trailing-globstar witnesses to their minimal core (`f/**` on regular file `f`).

import type { MinimatchOptions } from 'minimatch'

const { execFileSync } = require('node:child_process') as typeof import('node:child_process')
const fs = require('node:fs') as typeof import('node:fs') & {
  globSync?: (
    pattern: string | string[],
    options?: { cwd?: string; withFileTypes?: boolean }
  ) => Array<string | import('node:fs').Dirent>
}
const os = require('node:os') as typeof import('node:os')
const path = require('node:path') as typeof import('node:path') & {
  posix: typeof import('node:path').posix & {
    matchesGlob?: (candidatePath: string, pattern: string) => boolean
  }
}
const { minimatch } = require('minimatch') as typeof import('minimatch')
const picomatch = require('picomatch') as {
  (pattern: string, options?: Record<string, unknown>): (candidatePath: string) => boolean
  makeRe: (pattern: string, options?: Record<string, unknown>) => RegExp
}
const { makeRand } = require('../lib/rand') as {
  makeRand: (seed?: number) => {
    rnd: () => number
    int: (n: number) => number
    pick: <T>(arr: readonly T[]) => T
  }
}

type ComparatorStatus = 'available' | 'unavailable'

type StringDiffSample = {
  pattern: string
  candidatePath: string
  nodeMatchesGlob: boolean
  minimatch: boolean
  picomatchPosix: boolean
  pythonFnmatch?: boolean
  pythonPathlib?: boolean
}

type BucketCount = {
  category: string
  count: number
  sample: StringDiffSample
}

type CompilerXRayRow = {
  pattern: string
  minimatchRegex: string
  picomatchPosixRegex: string
  pythonFnmatchRegex: string | null
}

type PosixClassCrashProbeRow = {
  pattern: string
  candidatePath: string
  threw: boolean
  error: string | null
}

type BackslashDialectProbe = {
  pattern: string
  candidatePath: string
  nodeMatchesGlob: boolean
  minimatch: boolean
  picomatchPosix: boolean
}

type CoreCrossRuntimeReport = {
  seed: number
  draws: number
  uniquePairs: number
  sameDepthPairs: number
  singleSegmentPairs: number
  normalizedCorePairs: number
  normalizedCoreAgreement: number
  pythonStatus: ComparatorStatus
  pythonVersion: string | null
  jsDisagreements: {
    total: number
    picomatchFastpathTrailingDot: number
    unclassified: number
    buckets: BucketCount[]
    picomatchFastpathsFalseCheck: {
      pattern: string
      candidatePath: string
      picomatchDefaultPosix: boolean
      picomatchFastpathsFalse: boolean
      nodeMatchesGlob: boolean
      minimatch: boolean
      pythonFnmatch: boolean | null
      upstream: string
    }
  }
  nodeVsPythonPathlib: {
    total: number
    caretLiteral: number
    dotfileDefault: number
    unclassified: number
    buckets: BucketCount[]
  }
  nodeVsPythonFnmatch: {
    total: number
    caretLiteral: number
    dotfileDefault: number
    unclassified: number
    buckets: BucketCount[]
  }
  compilerXRay: CompilerXRayRow[]
  documentedBackslashDialect: {
    docRef: string
    probes: BackslashDialectProbe[]
  }
  nodePosixClassProbe: {
    upstream: string
    reproducesOnCurrentNode: boolean
    probes: PosixClassCrashProbeRow[]
  }
}

type FsGlobWitness = {
  pattern: string
  entry: string
  entryKind: 'regular-file' | 'symlink-to-file' | 'dangling-symlink'
  nodeMatchesGlob: boolean
  nodeMatchesGlobDotSlash: boolean
}

type ShrunkFsGlobWitness = {
  seedPattern: string
  seedEntry: string
  pattern: string
  entry: string
  steps: number
  minimal: boolean
  withFileTypes: {
    name: string
    isFile: boolean
    isDirectory: boolean
    isSymbolicLink: boolean
  }
}

type ConsistencyMatrixRow = {
  group: string
  pattern: string
  fsGlobSync: string[]
  nodeMatchesGlob: boolean
}

type CrossRuntimeFsOracleRow = {
  pattern: string
  entry: string
  nodeFsGlobSync: string[]
  nodeMatchesGlob: boolean
  pythonPathlibGlob: string[] | null
}

type FsGlobSoundnessReport =
  | {
      status: 'unavailable'
      reason: string
      nodeVersion: string
    }
  | {
      status: 'available'
      nodeVersion: string
      seed: number
      draws: number
      uniquePatterns: number
      regularFileTrailingGlobstar: {
        count: number
        witnesses: FsGlobWitness[]
        shrunkAllToCanonical: boolean
        canonicalMinimal: ShrunkFsGlobWitness
        normalForms: Array<{ pattern: string; entry: string; count: number }>
      }
      trailingSlashViolations: {
        regularFiles: number
        nonDirSymlinks: number
        samples: FsGlobWitness[]
      }
      otherRegularFileParityAnomalies: number
      literalVsWildcardMatrix: ConsistencyMatrixRow[]
      crossRuntimeFsOracle: CrossRuntimeFsOracleRow[]
    }

type CrossRuntimeReport = {
  name: string
  provenance: {
    nodeVersion: string
    platform: string
    minimatchVersion: string
    picomatchVersion: string
    pythonVersion: string | null
    matchesGlobAvailable: boolean
    fsGlobSyncAvailable: boolean
  }
  coreCrossRuntime: CoreCrossRuntimeReport
  fsGlobSoundness: FsGlobSoundnessReport
}

const CORE_PATTERN_SEGMENTS = [
  'a', 'b', 'ab', '*', '?', 'a*', '*b',
  '[ab]', '[!a]', '[^a]', '[a-b]', '[]a]', '[!]]', '[a-]', '[-a]',
  'a.b', '*.*',
] as const

const CORE_PATH_SEGMENTS = [
  'a', 'b', 'ab', 'c', '.a', 'a.b', 'a.', ']', '-', '^', '!',
] as const

const FIXTURE_FILES = [
  'f', 'fa', 'fb', '.hf',
  'd/f', 'd/fa', 'd/.hf',
  'd/sub/f', 'd/sub/fa',
  '.hd/f', '.hd/sub/f',
] as const

const FIXTURE_SYM_FILES = ['sym_f', 'd/sym_f'] as const
const FIXTURE_DANGLING_SYMS = ['broken'] as const

const FS_PATTERN_TOKENS = [
  'f', 'fa', 'd', 'sub', '.hf', '.hd', 'sym_f', 'sym_d', 'broken',
  '*', '**', '?', 'f*', 'd*', '[f]', '[!a]', '{f,d}', '!(x)', '.', '..',
] as const

const MAX_FS_PATTERN_SEGMENTS = 3
const FS_SANDBOX_WRAPPER_SEGMENTS = ['w1', 'w2', 'w3', 'work'] as const

function isBracketLiteralSegment (segment: string): boolean {
  return segment.includes('[') && /^(?:\.|\[[^!^\]][^\]]*\])+$/.test(segment)
}

function maxBranchUpwardDepth (branch: string): number {
  if (
    path.isAbsolute(branch) ||
    path.win32.isAbsolute(branch) ||
    branch.startsWith('/') ||
    branch.startsWith('\\')
  ) {
    return Infinity
  }
  let minDepth = 0
  let maxUpward = 0
  for (const segment of branch.split(/[\\/]/)) {
    if (segment === '' || segment === '.' || segment === '**') continue
    if (segment === '..') {
      minDepth--
      if (-minDepth > maxUpward) maxUpward = -minDepth
    } else if (isBracketLiteralSegment(segment)) {
      if (minimatch('..', segment, { dot: true, nonegate: true, nobrace: true, noext: true })) {
        minDepth--
        if (-minDepth > maxUpward) maxUpward = -minDepth
      } else if (minimatch('.', segment, { dot: true, nonegate: true, nobrace: true, noext: true })) {
        continue
      } else {
        minDepth++
      }
    } else {
      minDepth++
    }
  }
  return maxUpward
}

function maxGlobUpwardDepth (pattern: string): number {
  if (
    path.isAbsolute(pattern) ||
    path.win32.isAbsolute(pattern) ||
    pattern.startsWith('/') ||
    pattern.startsWith('\\')
  ) {
    return Infinity
  }
  const normalized = pattern.replace(/\\/g, '/')
  let branches: string[]
  try {
    branches = normalized.includes('{')
      ? minimatch.braceExpand(normalized)
      : [normalized]
  } catch {
    return Infinity
  }
  if (branches.length === 0) {
    return Infinity
  }
  let maxUpward = 0
  for (const branch of branches) {
    const depth = maxBranchUpwardDepth(branch)
    if (depth === Infinity) return Infinity
    if (depth > maxUpward) maxUpward = depth
  }
  return maxUpward
}

function compareText (left: string, right: string): number {
  if (left === right) return 0
  return left < right ? -1 : 1
}

function detectPython (): { available: boolean; version: string | null } {
  try {
    const out = execFileSync('python3', ['--version'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim()
    return { available: true, version: out }
  } catch {
    return { available: false, version: null }
  }
}

function evaluatePythonCore (
  pairs: ReadonlyArray<readonly [string, string]>,
  xrayPatterns: ReadonlyArray<string>
): {
  results: Array<[boolean, boolean]>
  xray: Record<string, string>
} {
  const pyCode = [
    'import fnmatch, json, sys',
    'from pathlib import PurePosixPath',
    'payload = json.load(sys.stdin)',
    'pairs = payload["pairs"]',
    'xray_pats = payload["xray"]',
    'results = []',
    'for pat, p in pairs:',
    '    results.append([fnmatch.fnmatchcase(p, pat), PurePosixPath(p).match(pat)])',
    'xray = {pat: fnmatch.translate(pat) for pat in xray_pats}',
    'json.dump({"results": results, "xray": xray}, sys.stdout)',
  ].join('\n')

  const raw = execFileSync('python3', ['-c', pyCode], {
    input: JSON.stringify({ pairs, xray: xrayPatterns }),
    encoding: 'utf8',
    maxBuffer: 50 * 1024 * 1024,
  })
  return JSON.parse(raw) as {
    results: Array<[boolean, boolean]>
    xray: Record<string, string>
  }
}

function evaluatePythonFsGlob (
  cwd: string,
  patterns: ReadonlyArray<string>
): Record<string, string[]> {
  const pyCode = [
    'import json, sys',
    'from pathlib import Path',
    'payload = json.load(sys.stdin)',
    'root = Path(payload["cwd"])',
    'out = {}',
    'for pat in payload["patterns"]:',
    '    out[pat] = sorted(str(p.relative_to(root)) for p in root.glob(pat))',
    'json.dump(out, sys.stdout)',
  ].join('\n')

  const raw = execFileSync('python3', ['-c', pyCode], {
    input: JSON.stringify({ cwd, patterns }),
    encoding: 'utf8',
    maxBuffer: 5 * 1024 * 1024,
  })
  return JSON.parse(raw) as Record<string, string[]>
}

function hasDotSegment (candidatePath: string): boolean {
  return candidatePath.split('/').some(segment => segment.startsWith('.'))
}

function isStarDotStarTrailingDot (pattern: string, candidatePath: string): boolean {
  const patSegs = pattern.split('/')
  const pathSegs = candidatePath.split('/')
  if (patSegs.length !== pathSegs.length) return false
  return patSegs.some(
    (seg, index) => seg === '*.*' && pathSegs[index].endsWith('.') && !pathSegs[index].startsWith('.')
  )
}

function runCoreCrossRuntime (
  { seed = 505, draws = 8000 }: { seed?: number; draws?: number } = {},
  pythonInfo: { available: boolean; version: string | null }
): CoreCrossRuntimeReport {
  if (typeof path.posix.matchesGlob !== 'function') {
    throw new Error('path.posix.matchesGlob is required (Node >= 20.17.0 / 22.5.0)')
  }
  const matchesGlob = path.posix.matchesGlob

  const { int, pick } = makeRand(seed)
  const pairs: Array<[string, string]> = []
  const seen = new Set<string>()

  for (let i = 0; i < draws; i++) {
    const nPat = 1 + int(3)
    const nPath = 1 + int(3)
    const patParts: string[] = []
    const pathParts: string[] = []
    for (let j = 0; j < nPat; j++) patParts.push(pick(CORE_PATTERN_SEGMENTS))
    for (let j = 0; j < nPath; j++) pathParts.push(pick(CORE_PATH_SEGMENTS))
    const pat = patParts.join('/')
    const candidatePath = pathParts.join('/')
    const key = `${pat}\u0000${candidatePath}`
    if (seen.has(key)) continue
    seen.add(key)
    pairs.push([pat, candidatePath])
  }

  const xrayPatterns = ['[!a]', '[^a]', '*.*']
  const pyData = pythonInfo.available
    ? evaluatePythonCore(pairs, xrayPatterns)
    : null

  const jsBuckets = new Map<string, BucketCount>()
  const pathlibBuckets = new Map<string, BucketCount>()
  const fnmatchBuckets = new Map<string, BucketCount>()

  let sameDepthPairs = 0
  let singleSegmentPairs = 0
  let normalizedCorePairs = 0
  let normalizedCoreAgreement = 0

  let jsTotal = 0
  let jsStarDotStar = 0
  let jsUnclassified = 0

  let plTotal = 0
  let plCaret = 0
  let plDot = 0
  let plUnclassified = 0

  let fnTotal = 0
  let fnCaret = 0
  let fnDot = 0
  let fnUnclassified = 0

  const addBucket = (
    map: Map<string, BucketCount>,
    category: string,
    sample: StringDiffSample
  ): void => {
    const existing = map.get(category)
    if (existing === undefined) {
      map.set(category, { category, count: 1, sample })
    } else {
      existing.count++
    }
  }

  for (let idx = 0; idx < pairs.length; idx++) {
    const [pattern, candidatePath] = pairs[idx]
    const ng = matchesGlob(candidatePath, pattern)
    const mm = minimatch(candidatePath, pattern, { nonegate: true } as MinimatchOptions)
    const pm = picomatch(pattern, { posix: true, nonegate: true })(candidatePath)
    const pyFn = pyData ? pyData.results[idx][0] : undefined
    const pyPl = pyData ? pyData.results[idx][1] : undefined

    const sample: StringDiffSample = {
      pattern,
      candidatePath,
      nodeMatchesGlob: ng,
      minimatch: mm,
      picomatchPosix: pm,
      ...(pyFn !== undefined ? { pythonFnmatch: pyFn } : {}),
      ...(pyPl !== undefined ? { pythonPathlib: pyPl } : {}),
    }

    if (ng !== mm || ng !== pm) {
      jsTotal++
      if (ng === mm && ng === true && pm === false && isStarDotStarTrailingDot(pattern, candidatePath)) {
        jsStarDotStar++
        addBucket(jsBuckets, 'picomatch-fastpath-trailing-dot', sample)
      } else {
        jsUnclassified++
        addBucket(jsBuckets, 'unclassified', sample)
      }
    }

    const sameDepth = pattern.split('/').length === candidatePath.split('/').length
    if (sameDepth) {
      sameDepthPairs++
      if (pyPl !== undefined && ng !== pyPl) {
        plTotal++
        if (hasDotSegment(candidatePath)) {
          plDot++
          addBucket(pathlibBuckets, 'python-dotfile-default', sample)
        } else if (pattern.includes('[^')) {
          plCaret++
          addBucket(pathlibBuckets, 'python-caret-literal', sample)
        } else {
          plUnclassified++
          addBucket(pathlibBuckets, 'unclassified', sample)
        }
      }
    }

    const singleSegment = !pattern.includes('/') && !candidatePath.includes('/')
    if (singleSegment) {
      singleSegmentPairs++
      if (pyFn !== undefined && ng !== pyFn) {
        fnTotal++
        if (hasDotSegment(candidatePath)) {
          fnDot++
          addBucket(fnmatchBuckets, 'python-dotfile-default', sample)
        } else if (pattern.includes('[^')) {
          fnCaret++
          addBucket(fnmatchBuckets, 'python-caret-literal', sample)
        } else {
          fnUnclassified++
          addBucket(fnmatchBuckets, 'unclassified', sample)
        }
      }
    }

    // Shared convergence check: same-depth, non-dotfile, no caret negation, no *.* trailing dot
    if (
      sameDepth &&
      !hasDotSegment(candidatePath) &&
      !pattern.includes('[^') &&
      !isStarDotStarTrailingDot(pattern, candidatePath)
    ) {
      normalizedCorePairs++
      const jsAgree = ng === mm && ng === pm
      const pyAgree = pyPl === undefined || ng === pyPl
      const fnAgree = !singleSegment || pyFn === undefined || ng === pyFn
      if (jsAgree && pyAgree && fnAgree) {
        normalizedCoreAgreement++
      }
    }
  }

  const sortBuckets = (map: Map<string, BucketCount>): BucketCount[] =>
    [...map.values()].sort(
      (left, right) => right.count - left.count || compareText(left.category, right.category)
    )

  const compilerXRay: CompilerXRayRow[] = xrayPatterns.map(pat => {
    const mmRe = minimatch.makeRe(pat, { nonegate: true } as MinimatchOptions)
    const pmRe = picomatch.makeRe(pat, { posix: true, nonegate: true })
    return {
      pattern: pat,
      minimatchRegex: mmRe === false ? '(false)' : mmRe.source,
      picomatchPosixRegex: pmRe.source,
      pythonFnmatchRegex: pyData ? pyData.xray[pat] : null,
    }
  })

  const backslashProbes: BackslashDialectProbe[] = [
    ['a\\b', 'a/b'],
    ['a\\b', 'a\\b'],
    ['\\*', '*'],
    ['\\*', '/a'],
  ].map(([pattern, candidatePath]) => ({
    pattern,
    candidatePath,
    nodeMatchesGlob: matchesGlob(candidatePath, pattern),
    minimatch: minimatch(candidatePath, pattern, { nonegate: true } as MinimatchOptions),
    picomatchPosix: picomatch(pattern, { posix: true, nonegate: true })(candidatePath),
  }))

  const crashProbeInputs: ReadonlyArray<readonly [string, string]> = [
    ['[[:alpha:]]-', 'a-'],
    ['[[:alpha:]],', 'a,'],
    ['[[:alpha:]]#', 'a#'],
    ['[[:alpha:]] ', 'a '],
  ]
  const crashProbes: PosixClassCrashProbeRow[] = crashProbeInputs.map(([pattern, candidatePath]) => {
    try {
      matchesGlob(candidatePath, pattern)
      return { pattern, candidatePath, threw: false, error: null }
    } catch (error) {
      const message = error instanceof Error ? `${error.name}: ${error.message}` : String(error)
      return { pattern, candidatePath, threw: true, error: message }
    }
  })

  const pyFastpathCheck = pythonInfo.available
    ? evaluatePythonCore([['*.*', 'a.']], []).results[0][0]
    : null

  return {
    seed,
    draws,
    uniquePairs: pairs.length,
    sameDepthPairs,
    singleSegmentPairs,
    normalizedCorePairs,
    normalizedCoreAgreement,
    pythonStatus: pythonInfo.available ? 'available' : 'unavailable',
    pythonVersion: pythonInfo.version,
    jsDisagreements: {
      total: jsTotal,
      picomatchFastpathTrailingDot: jsStarDotStar,
      unclassified: jsUnclassified,
      buckets: sortBuckets(jsBuckets),
      picomatchFastpathsFalseCheck: {
        pattern: '*.*',
        candidatePath: 'a.',
        picomatchDefaultPosix: picomatch('*.*', { posix: true, nonegate: true })('a.'),
        picomatchFastpathsFalse: picomatch('*.*', {
          posix: true,
          nonegate: true,
          fastpaths: false,
        })('a.'),
        nodeMatchesGlob: matchesGlob('a.', '*.*'),
        minimatch: minimatch('a.', '*.*', { nonegate: true } as MinimatchOptions),
        pythonFnmatch: pyFastpathCheck,
        upstream: 'https://github.com/micromatch/picomatch/issues/207 (open)',
      },
    },
    nodeVsPythonPathlib: {
      total: plTotal,
      caretLiteral: plCaret,
      dotfileDefault: plDot,
      unclassified: plUnclassified,
      buckets: sortBuckets(pathlibBuckets),
    },
    nodeVsPythonFnmatch: {
      total: fnTotal,
      caretLiteral: fnCaret,
      dotfileDefault: fnDot,
      unclassified: fnUnclassified,
      buckets: sortBuckets(fnmatchBuckets),
    },
    compilerXRay,
    documentedBackslashDialect: {
      docRef: 'nodejs/node doc/api/fs.md (Glob patterns -> Path separators)',
      probes: backslashProbes,
    },
    nodePosixClassProbe: {
      upstream: 'https://github.com/nodejs/node/issues/67322 (closed upstream; reproduces on older LTS)',
      reproducesOnCurrentNode: crashProbes.some(probe => probe.threw),
      probes: crashProbes,
    },
  }
}

function isRegularFileTrailingGlobstarDefect (
  cwd: string,
  pattern: string,
  entry: string
): boolean {
  if (typeof fs.globSync !== 'function' || typeof path.posix.matchesGlob !== 'function') {
    return false
  }
  if (!pattern.endsWith('/**')) return false
  const full = path.join(cwd, entry)
  if (!fs.existsSync(full) || !fs.lstatSync(full).isFile()) return false
  const results = fs.globSync(pattern, { cwd }) as string[]
  if (!results.includes(entry)) return false
  const normalized = path.posix.normalize(pattern)
  if (path.posix.matchesGlob(entry, pattern)) return false
  if (path.posix.matchesGlob(`./${entry}`, pattern)) return false
  if (path.posix.matchesGlob(entry, normalized)) return false
  return true
}

function generateFsGlobShrinkCandidates (
  pattern: string,
  entry: string,
  regularFiles: ReadonlyArray<string>
): Array<{ pattern: string; entry: string }> {
  const candidates: Array<{ pattern: string; entry: string }> = []
  const seen = new Set<string>()
  const push = (nextPattern: string, nextEntry: string): void => {
    if (!nextPattern.endsWith('/**') || nextEntry.length === 0) return
    const key = `${nextPattern}\u0000${nextEntry}`
    if (seen.has(key)) return
    seen.add(key)
    candidates.push({ pattern: nextPattern, entry: nextEntry })
  }

  // Strip leading ./
  if (pattern.startsWith('./')) {
    push(pattern.slice(2), entry)
  }

  // Collapse trailing /**/** -> /**
  if (pattern.endsWith('/**/**')) {
    push(pattern.slice(0, -3), entry)
  }

  // Expand simple {a,b} brace alternatives into each branch
  const braceMatch = /\{([^{},]+),([^{},]+)\}/.exec(pattern)
  if (braceMatch !== null) {
    const start = braceMatch.index
    const end = start + braceMatch[0].length
    push(pattern.slice(0, start) + braceMatch[1] + pattern.slice(end), entry)
    push(pattern.slice(0, start) + braceMatch[2] + pattern.slice(end), entry)
  }

  // Simplify single-character bracket [x] -> x
  const bracketMatch = /\[([^\]/])\]/.exec(pattern)
  if (bracketMatch !== null) {
    const start = bracketMatch.index
    const end = start + bracketMatch[0].length
    push(pattern.slice(0, start) + bracketMatch[1] + pattern.slice(end), entry)
  }

  // Drop leading directory segments from both pattern and entry when possible
  const patSegs = pattern.split('/')
  const entrySegs = entry.split('/')
  if (patSegs.length > 2) {
    push(patSegs.slice(1).join('/'), entry)
    if (entrySegs.length > 1) {
      push(patSegs.slice(1).join('/'), entrySegs.slice(1).join('/'))
    }
  }

  // Simplify to a shorter existing regular file in the same fixture tree
  for (const file of regularFiles) {
    if (file.length < entry.length || (file.length === entry.length && file < entry)) {
      push(`${file}/**`, file)
    }
  }

  // Direct prefix-to-entry simplification (e.g., `./fa/**` -> `fa/**`)
  push(`${entry}/**`, entry)

  return candidates
}

function compareFsCandidate (
  left: { pattern: string; entry: string },
  right: { pattern: string; entry: string }
): number {
  const leftScore = left.pattern.length + left.entry.length
  const rightScore = right.pattern.length + right.entry.length
  return (
    leftScore - rightScore ||
    left.pattern.length - right.pattern.length ||
    left.entry.length - right.entry.length ||
    compareText(left.pattern, right.pattern) ||
    compareText(left.entry, right.entry)
  )
}

function shrinkFsGlobFileWitness (
  cwd: string,
  seedPattern: string,
  seedEntry: string,
  regularFiles: ReadonlyArray<string>
): ShrunkFsGlobWitness {
  let current = { pattern: seedPattern, entry: seedEntry }
  let steps = 0

  while (steps < 100) {
    const candidates = generateFsGlobShrinkCandidates(
      current.pattern,
      current.entry,
      regularFiles
    )
      .filter(cand => compareFsCandidate(cand, current) < 0)
      .sort(compareFsCandidate)

    let improved = false
    for (const candidate of candidates) {
      if (isRegularFileTrailingGlobstarDefect(cwd, candidate.pattern, candidate.entry)) {
        current = candidate
        steps++
        improved = true
        break
      }
    }
    if (!improved) break
  }

  const remainingSmaller = generateFsGlobShrinkCandidates(
    current.pattern,
    current.entry,
    regularFiles
  ).filter(
    cand =>
      compareFsCandidate(cand, current) < 0 &&
      isRegularFileTrailingGlobstarDefect(cwd, cand.pattern, cand.entry)
  )

  const dirents = (fs.globSync!(current.pattern, {
    cwd,
    withFileTypes: true,
  }) as import('node:fs').Dirent[]).filter(d => d.name === path.posix.basename(current.entry))

  const dirent = dirents[0]
  if (dirent === undefined) {
    throw new Error(`withFileTypes did not return expected entry ${current.entry} for ${current.pattern}`)
  }

  return {
    seedPattern,
    seedEntry,
    pattern: current.pattern,
    entry: current.entry,
    steps,
    minimal: remainingSmaller.length === 0,
    withFileTypes: {
      name: dirent.name,
      isFile: dirent.isFile(),
      isDirectory: dirent.isDirectory(),
      isSymbolicLink: dirent.isSymbolicLink(),
    },
  }
}

function runFsGlobSoundness (
  { seed = 808, draws = 4000 }: { seed?: number; draws?: number } = {},
  pythonInfo: { available: boolean; version: string | null }
): FsGlobSoundnessReport {
  if (typeof fs.globSync !== 'function') {
    return {
      status: 'unavailable',
      reason: 'fs.globSync requires Node >= 22.0.0',
      nodeVersion: process.version,
    }
  }
  if (typeof path.posix.matchesGlob !== 'function') {
    return {
      status: 'unavailable',
      reason: 'path.posix.matchesGlob is unavailable',
      nodeVersion: process.version,
    }
  }

  const globSync = fs.globSync
  const matchesGlob = path.posix.matchesGlob
  const sandboxRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'glasshouse-fsglob-'))
  const cwd = path.join(sandboxRoot, ...FS_SANDBOX_WRAPPER_SEGMENTS)

  try {
    fs.mkdirSync(cwd, { recursive: true })
    for (const file of FIXTURE_FILES) {
      const full = path.join(cwd, file)
      fs.mkdirSync(path.dirname(full), { recursive: true })
      fs.writeFileSync(full, 'regular-file')
    }
    fs.symlinkSync('f', path.join(cwd, 'sym_f'))
    fs.symlinkSync('d', path.join(cwd, 'sym_d'))
    fs.symlinkSync('f', path.join(cwd, 'd/sym_f'))
    fs.symlinkSync('does_not_exist', path.join(cwd, 'broken'))

    const regularFileSet = new Set<string>(FIXTURE_FILES)
    const symFileSet = new Set<string>(FIXTURE_SYM_FILES)
    const danglingSymSet = new Set<string>(FIXTURE_DANGLING_SYMS)

    const { int, pick } = makeRand(seed)
    const seenPatterns = new Set<string>()
    const regFileGlobstarWitnesses: FsGlobWitness[] = []
    let trailingSlashRegularFiles = 0
    let trailingSlashNonDirSymlinks = 0
    const trailingSlashSamples: FsGlobWitness[] = []
    let otherParityAnomalies = 0

    for (let i = 0; i < draws; i++) {
      const segCount = 1 + int(MAX_FS_PATTERN_SEGMENTS)
      const parts: string[] = []
      for (let j = 0; j < segCount; j++) parts.push(pick(FS_PATTERN_TOKENS))
      let pattern = parts.join('/')
      if (int(5) === 0) pattern += '/'
      if (seenPatterns.has(pattern)) continue
      seenPatterns.add(pattern)

      if (maxGlobUpwardDepth(pattern) > FS_SANDBOX_WRAPPER_SEGMENTS.length - 1) {
        throw new Error(`Generated pattern exceeds sandbox nesting depth: ${pattern}`)
      }

      const entries = (globSync(pattern, { cwd }) as string[]).slice().sort(compareText)

      if (pattern.endsWith('/**')) {
        for (const entry of entries) {
          if (regularFileSet.has(entry)) {
            const mg = matchesGlob(entry, pattern)
            const mgDot = matchesGlob(`./${entry}`, pattern)
            const mgNorm = matchesGlob(entry, path.posix.normalize(pattern))
            if (!mg && !mgDot && !mgNorm) {
              regFileGlobstarWitnesses.push({
                pattern,
                entry,
                entryKind: 'regular-file',
                nodeMatchesGlob: mg,
                nodeMatchesGlobDotSlash: mgDot,
              })
            }
          }
        }
      }

      if (pattern.endsWith('/')) {
        for (const entry of entries) {
          if (regularFileSet.has(entry)) {
            trailingSlashRegularFiles++
          } else if (symFileSet.has(entry) || danglingSymSet.has(entry)) {
            trailingSlashNonDirSymlinks++
            if (trailingSlashSamples.length < 10) {
              trailingSlashSamples.push({
                pattern,
                entry,
                entryKind: danglingSymSet.has(entry)
                  ? 'dangling-symlink'
                  : 'symlink-to-file',
                nodeMatchesGlob: matchesGlob(entry, pattern),
                nodeMatchesGlobDotSlash: matchesGlob(`./${entry}`, pattern),
              })
            }
          }
        }
      }

      if (!pattern.includes('.') && !pattern.endsWith('/') && !pattern.endsWith('/**')) {
        const outSet = new Set(entries)
        for (const file of FIXTURE_FILES) {
          if (hasDotSegment(file)) continue
          if (outSet.has(file) !== matchesGlob(file, pattern)) {
            otherParityAnomalies++
          }
        }
      }
    }

    regFileGlobstarWitnesses.sort(
      (left, right) =>
        compareText(left.pattern, right.pattern) || compareText(left.entry, right.entry)
    )

    const shrunkAll = regFileGlobstarWitnesses.map(witness =>
      shrinkFsGlobFileWitness(cwd, witness.pattern, witness.entry, FIXTURE_FILES)
    )

    const normalFormMap = new Map<string, { pattern: string; entry: string; count: number }>()
    for (const shrunk of shrunkAll) {
      const key = `${shrunk.pattern}\u0000${shrunk.entry}`
      const cur = normalFormMap.get(key)
      if (cur === undefined) {
        normalFormMap.set(key, { pattern: shrunk.pattern, entry: shrunk.entry, count: 1 })
      } else {
        cur.count++
      }
    }

    const normalForms = [...normalFormMap.values()].sort(
      (left, right) =>
        compareText(left.pattern, right.pattern) || compareText(left.entry, right.entry)
    )

    const canonicalMinimal =
      shrunkAll
        .slice()
        .sort(
          (left, right) =>
            compareFsCandidate(left, right) ||
            left.steps - right.steps ||
            compareText(left.seedPattern, right.seedPattern)
        )[0] ?? shrinkFsGlobFileWitness(cwd, 'f/**', 'f', FIXTURE_FILES)

    const shrunkAllToCanonical =
      shrunkAll.length > 0 &&
      shrunkAll.every(
        item => item.minimal && item.pattern === 'f/**' && item.entry === 'f'
      )

    const matrixSpecs: ReadonlyArray<readonly [string, string, string]> = [
      ['regular-file-root', 'f/**', 'f'],
      ['regular-file-root', '[f]/**', 'f'],
      ['regular-file-root', 'f*/**', 'f'],
      ['regular-file-root', '?(f)/**', 'f'],
      ['regular-file-root', 'f/', 'f'],
      ['regular-file-root', 'f/**/', 'f'],
      ['regular-file-nested', 'd/f/**', 'd/f'],
      ['regular-file-nested', '*/f/**', 'd/f'],
      ['regular-file-nested', 'd/f*/**', 'd/f'],
      ['regular-file-nested', '**/f/**', 'd/f'],
      ['non-dir-symlink', 'sym_f/', 'sym_f'],
      ['non-dir-symlink', 'sym_f*/', 'sym_f'],
      ['non-dir-symlink', 'broken/', 'broken'],
      ['non-dir-symlink', 'broken*/', 'broken'],
    ]

    const literalVsWildcardMatrix: ConsistencyMatrixRow[] = matrixSpecs.map(
      ([group, pattern, entry]) => ({
        group,
        pattern,
        fsGlobSync: (globSync(pattern, { cwd }) as string[]).slice().sort(compareText),
        nodeMatchesGlob: matchesGlob(entry, pattern),
      })
    )

    const oracleSpecs: ReadonlyArray<readonly [string, string]> = [
      ['f/**', 'f'],
      ['d/f/**', 'd/f'],
      ['sym_f/', 'sym_f'],
      ['broken/', 'broken'],
      ['d/**', 'd'],
    ]

    const pyFsResults = pythonInfo.available
      ? evaluatePythonFsGlob(
          cwd,
          oracleSpecs.map(([pat]) => pat)
        )
      : null

    const crossRuntimeFsOracle: CrossRuntimeFsOracleRow[] = oracleSpecs.map(
      ([pattern, entry]) => ({
        pattern,
        entry,
        nodeFsGlobSync: (globSync(pattern, { cwd }) as string[]).slice().sort(compareText),
        nodeMatchesGlob: matchesGlob(entry, pattern),
        pythonPathlibGlob: pyFsResults ? pyFsResults[pattern] : null,
      })
    )

    return {
      status: 'available',
      nodeVersion: process.version,
      seed,
      draws,
      uniquePatterns: seenPatterns.size,
      regularFileTrailingGlobstar: {
        count: regFileGlobstarWitnesses.length,
        witnesses: regFileGlobstarWitnesses,
        shrunkAllToCanonical,
        canonicalMinimal,
        normalForms,
      },
      trailingSlashViolations: {
        regularFiles: trailingSlashRegularFiles,
        nonDirSymlinks: trailingSlashNonDirSymlinks,
        samples: trailingSlashSamples,
      },
      otherRegularFileParityAnomalies: otherParityAnomalies,
      literalVsWildcardMatrix,
      crossRuntimeFsOracle,
    }
  } finally {
    fs.rmSync(sandboxRoot, { recursive: true, force: true })
  }
}

function buildCrossRuntimeReport (options: {
  coreSeed?: number
  coreDraws?: number
  fsSeed?: number
  fsDraws?: number
} = {}): CrossRuntimeReport {
  const pythonInfo = detectPython()
  const minimatchPkg = require('minimatch/package.json') as { version: string }
  const picomatchPkg = require('picomatch/package.json') as { version: string }

  return {
    name: 'cross-runtime glob differential & Node fs.globSync soundness',
    provenance: {
      nodeVersion: process.version,
      platform: process.platform,
      minimatchVersion: minimatchPkg.version,
      picomatchVersion: picomatchPkg.version,
      pythonVersion: pythonInfo.version,
      matchesGlobAvailable: typeof path.posix.matchesGlob === 'function',
      fsGlobSyncAvailable: typeof fs.globSync === 'function',
    },
    coreCrossRuntime: runCoreCrossRuntime(
      { seed: options.coreSeed, draws: options.coreDraws },
      pythonInfo
    ),
    fsGlobSoundness: runFsGlobSoundness(
      { seed: options.fsSeed, draws: options.fsDraws },
      pythonInfo
    ),
  }
}

function renderMarkdown (report: CrossRuntimeReport): string {
  const { provenance, coreCrossRuntime: core, fsGlobSoundness: fsReport } = report
  const lines: string[] = [
    '# Cross-runtime glob differential & Node `fs.globSync` soundness',
    '',
    `- **Node.js:** \`${provenance.nodeVersion}\` (\`${provenance.platform}\`)`,
    `- **JS matchers:** \`minimatch@${provenance.minimatchVersion}\`, \`picomatch@${provenance.picomatchVersion}\` (\`{ posix: true, nonegate: true }\`)`,
    `- **Python:** ${provenance.pythonVersion ? `\`${provenance.pythonVersion}\`` : 'unavailable'}`,
    '',
    '## 1. Core string-level glob differential',
    '',
    `Checked **${core.uniquePairs.toLocaleString('en-US')}** unique pairs (seed ${core.seed}; ${core.sameDepthPairs} same-depth, ${core.singleSegmentPairs} single-segment).`,
    '',
    `- **JS-engine disagreements (\`path.posix.matchesGlob\` vs \`minimatch\` vs \`picomatch({ posix: true })\`):** ${core.jsDisagreements.total} (${core.jsDisagreements.picomatchFastpathTrailingDot} \`picomatch-fastpath-trailing-dot\`, ${core.jsDisagreements.unclassified} unclassified)`,
    `- **Node vs Python \`PurePosixPath.match\` (same-depth):** ${core.nodeVsPythonPathlib.total} (${core.nodeVsPythonPathlib.caretLiteral} \`python-caret-literal\`, ${core.nodeVsPythonPathlib.dotfileDefault} \`python-dotfile-default\`, ${core.nodeVsPythonPathlib.unclassified} unclassified)`,
    `- **Node vs Python \`fnmatchcase\` (single-segment):** ${core.nodeVsPythonFnmatch.total} (${core.nodeVsPythonFnmatch.caretLiteral} \`python-caret-literal\`, ${core.nodeVsPythonFnmatch.dotfileDefault} \`python-dotfile-default\`, ${core.nodeVsPythonFnmatch.unclassified} unclassified)`,
    `- **Shared normalized core convergence:** ${core.normalizedCoreAgreement}/${core.normalizedCorePairs} agree`,
    '',
    '### Compiler X-ray (`[!a]` vs `[^a]` vs `*.*`)',
    '',
    '| Pattern | `minimatch` RegExp | `picomatch({ posix: true })` RegExp | Python `fnmatch.translate` |',
    '|---|---|---|---|',
    ...core.compilerXRay.map(
      row =>
        `| \`${row.pattern}\` | \`${row.minimatchRegex}\` | \`${row.picomatchPosixRegex}\` | ${row.pythonFnmatchRegex ? `\`${row.pythonFnmatchRegex}\`` : 'n/a'} |`
    ),
    '',
    '### Known upstream defect & documented dialect probes',
    '',
    `- **Picomatch \`*.*\` trailing-dot fastpath ([picomatch#207](https://github.com/micromatch/picomatch/issues/207)):** \`picomatch('*.*', { posix: true })('a.')\` = \`${core.jsDisagreements.picomatchFastpathsFalseCheck.picomatchDefaultPosix}\`, \`{ fastpaths: false }\` = \`${core.jsDisagreements.picomatchFastpathsFalseCheck.picomatchFastpathsFalse}\`, Node = \`${core.jsDisagreements.picomatchFastpathsFalseCheck.nodeMatchesGlob}\`, \`minimatch\` = \`${core.jsDisagreements.picomatchFastpathsFalseCheck.minimatch}\`.`,
    `- **Node POSIX-class \`SyntaxError\` ([nodejs/node#67322](https://github.com/nodejs/node/issues/67322)):** reproduces on \`${provenance.nodeVersion}\` = \`${core.nodePosixClassProbe.reproducesOnCurrentNode}\`.`,
    `- **Documented backslash separator dialect (\`${core.documentedBackslashDialect.docRef}\`):** \`path.posix.matchesGlob('a/b', 'a\\\\b')\` = \`${core.documentedBackslashDialect.probes[0].nodeMatchesGlob}\`, \`path.posix.matchesGlob('a\\\\b', 'a\\\\b')\` = \`${core.documentedBackslashDialect.probes[1].nodeMatchesGlob}\`.`,
    '',
    '## 2. Node `fs.globSync` file-type soundness',
    '',
  ]

  if (fsReport.status === 'unavailable') {
    lines.push(`- **Status:** unavailable (${fsReport.reason})`)
  } else {
    const canon = fsReport.regularFileTrailingGlobstar.canonicalMinimal
    lines.push(
      `Checked **${fsReport.uniquePatterns.toLocaleString('en-US')}** unique patterns on a deterministic fixture tree (seed ${fsReport.seed}).`,
      '',
      `- **Regular-file trailing-\`/**\` witnesses:** ${fsReport.regularFileTrailingGlobstar.count} (all reduced to canonical \`${canon.pattern}\` on regular file \`${canon.entry}\`: \`${fsReport.regularFileTrailingGlobstar.shrunkAllToCanonical}\`; \`withFileTypes\`: \`isFile=${canon.withFileTypes.isFile}, isDirectory=${canon.withFileTypes.isDirectory}\`)`,
      `- **Trailing-\`/\` violations:** ${fsReport.trailingSlashViolations.regularFiles} regular files, ${fsReport.trailingSlashViolations.nonDirSymlinks} non-directory symlinks`,
      `- **Other regular-file parity anomalies vs \`path.posix.matchesGlob\`:** ${fsReport.otherRegularFileParityAnomalies}`,
      '',
      '| Pattern | `fs.globSync` | `path.posix.matchesGlob` |',
      '|---|---|---|',
      ...fsReport.literalVsWildcardMatrix.map(
        row =>
          `| \`${row.pattern}\` | \`${JSON.stringify(row.fsGlobSync)}\` | \`${row.nodeMatchesGlob}\` |`
      )
    )
  }

  return lines.join('\n')
}

function renderCompactJson (report: CrossRuntimeReport): string {
  return JSON.stringify(report, null, 2)
}

module.exports = {
  buildCrossRuntimeReport,
  renderMarkdown,
  renderCompactJson,
  shrinkFsGlobFileWitness,
  maxGlobUpwardDepth,
  CORE_PATTERN_SEGMENTS,
  CORE_PATH_SEGMENTS,
}

if (require.main === module) {
  const report = buildCrossRuntimeReport()
  const jsonFlag = process.argv.includes('--json')
  console.log(jsonFlag ? renderCompactJson(report) : renderMarkdown(report))
}
