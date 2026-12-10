'use strict'

export {}

const assert: typeof import('node:assert/strict') = require('node:assert/strict')
const fs = require('node:fs') as typeof import('node:fs') & {
  globSync?: (
    pattern: string | string[],
    options?: { cwd?: string; withFileTypes?: boolean }
  ) => Array<string | import('node:fs').Dirent>
}
const os: typeof import('node:os') = require('node:os')
const path: typeof import('node:path') = require('node:path')
const test: typeof import('node:test') = require('node:test')

type BucketCount = {
  category: string
  count: number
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
  coreCrossRuntime: {
    seed: number
    draws: number
    uniquePairs: number
    sameDepthPairs: number
    singleSegmentPairs: number
    normalizedCorePairs: number
    normalizedCoreAgreement: number
    pythonStatus: 'available' | 'unavailable'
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
    }
    nodeVsPythonFnmatch: {
      total: number
      caretLiteral: number
      dotfileDefault: number
      unclassified: number
    }
    compilerXRay: Array<{
      pattern: string
      minimatchRegex: string
      picomatchPosixRegex: string
      pythonFnmatchRegex: string | null
    }>
    documentedBackslashDialect: {
      docRef: string
      probes: Array<{
        pattern: string
        candidatePath: string
        nodeMatchesGlob: boolean
        minimatch: boolean
        picomatchPosix: boolean
      }>
    }
    nodePosixClassProbe: {
      upstream: string
      reproducesOnCurrentNode: boolean
      probes: Array<{
        pattern: string
        candidatePath: string
        threw: boolean
        error: string | null
      }>
    }
  }
  fsGlobSoundness:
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
          witnesses: Array<{
            pattern: string
            entry: string
            entryKind: string
            nodeMatchesGlob: boolean
            nodeMatchesGlobDotSlash: boolean
          }>
          shrunkAllToCanonical: boolean
          canonicalMinimal: {
            pattern: string
            entry: string
            minimal: boolean
            withFileTypes: {
              name: string
              isFile: boolean
              isDirectory: boolean
              isSymbolicLink: boolean
            }
          }
          normalForms: Array<{ pattern: string; entry: string; count: number }>
        }
        trailingSlashViolations: {
          regularFiles: number
          nonDirSymlinks: number
        }
        otherRegularFileParityAnomalies: number
        literalVsWildcardMatrix: Array<{
          group: string
          pattern: string
          fsGlobSync: string[]
          nodeMatchesGlob: boolean
        }>
        crossRuntimeFsOracle: Array<{
          pattern: string
          entry: string
          nodeFsGlobSync: string[]
          nodeMatchesGlob: boolean
          pythonPathlibGlob: string[] | null
        }>
      }
}

const {
  buildCrossRuntimeReport,
  renderMarkdown,
  renderCompactJson,
  maxGlobUpwardDepth,
} = require('../harnesses/glob-cross-runtime') as {
  buildCrossRuntimeReport: (options?: {
    coreSeed?: number
    coreDraws?: number
    fsSeed?: number
    fsDraws?: number
  }) => CrossRuntimeReport
  renderMarkdown: (report: CrossRuntimeReport) => string
  renderCompactJson: (report: CrossRuntimeReport) => string
  maxGlobUpwardDepth: (pattern: string) => number
}

const report = buildCrossRuntimeReport()

test('core cross-runtime differential classifies every disagreement with zero unclassified noise', () => {
  const core = report.coreCrossRuntime

  assert.equal(core.uniquePairs, 6921)
  assert.equal(core.jsDisagreements.unclassified, 0)
  assert.equal(core.jsDisagreements.total, 1)
  assert.equal(core.jsDisagreements.picomatchFastpathTrailingDot, 1)

  const fp = core.jsDisagreements.picomatchFastpathsFalseCheck
  assert.equal(fp.pattern, '*.*')
  assert.equal(fp.candidatePath, 'a.')
  assert.equal(fp.picomatchDefaultPosix, false)
  assert.equal(fp.picomatchFastpathsFalse, true)
  assert.equal(fp.nodeMatchesGlob, true)
  assert.equal(fp.minimatch, true)

  // Normalized shared core reaches 100% agreement across all available runtimes
  assert.equal(core.normalizedCoreAgreement, core.normalizedCorePairs)
  assert.ok(core.normalizedCorePairs > 1000)

  if (core.pythonStatus === 'available') {
    assert.equal(core.nodeVsPythonPathlib.unclassified, 0)
    assert.equal(core.nodeVsPythonFnmatch.unclassified, 0)
    assert.ok(core.nodeVsPythonPathlib.caretLiteral > 0)
    assert.ok(core.nodeVsPythonPathlib.dotfileDefault > 0)
    assert.ok(core.nodeVsPythonFnmatch.caretLiteral > 0)
    assert.ok(core.nodeVsPythonFnmatch.dotfileDefault > 0)
    assert.equal(fp.pythonFnmatch, true)
  }
})

test('compiler X-ray exposes Python [^a] literal translation and picomatch *.* fastpath lookahead', () => {
  const byPattern = new Map(
    report.coreCrossRuntime.compilerXRay.map(row => [row.pattern, row])
  )

  const bang = byPattern.get('[!a]')
  const caret = byPattern.get('[^a]')
  const starDot = byPattern.get('*.*')

  assert.ok(bang && caret && starDot)
  assert.equal(bang.minimatchRegex, '^(?!\\.)[^a]$')
  assert.equal(caret.minimatchRegex, '^(?!\\.)[^a]$')
  assert.match(starDot.picomatchPosixRegex, /\(\?=\.\)/)

  if (report.coreCrossRuntime.pythonStatus === 'available') {
    assert.ok(bang.pythonFnmatchRegex !== null)
    assert.ok(caret.pythonFnmatchRegex !== null)
    assert.match(bang.pythonFnmatchRegex, /^\(\?s:\[\^a\]\)\\[Zz]$/)
    assert.match(caret.pythonFnmatchRegex, /^\(\?s:\[\\\^a\]\)\\[Zz]$/)
  }
})

test('records documented Node backslash separator dialect and live POSIX-class probe state', () => {
  const backslash = report.coreCrossRuntime.documentedBackslashDialect.probes
  assert.equal(backslash[0].pattern, 'a\\b')
  assert.equal(backslash[0].candidatePath, 'a/b')
  assert.equal(backslash[0].nodeMatchesGlob, true)
  assert.equal(backslash[1].pattern, 'a\\b')
  assert.equal(backslash[1].candidatePath, 'a\\b')
  assert.equal(backslash[1].nodeMatchesGlob, false)

  const posixProbe = report.coreCrossRuntime.nodePosixClassProbe
  assert.equal(posixProbe.probes.length, 4)
  assert.equal(
    posixProbe.reproducesOnCurrentNode,
    posixProbe.probes.some(probe => probe.threw)
  )
})

test('fs.globSync soundness suite reports explicit availability provenance and verifies regular-file trailing-** defect on Node >= 22', () => {
  const major = Number(process.versions.node.split('.')[0])
  const fsReport = report.fsGlobSoundness

  if (major < 22) {
    assert.equal(fsReport.status, 'unavailable')
    assert.match(fsReport.reason, /Node >= 22/)
    return
  }

  assert.equal(fsReport.status, 'available')
  assert.equal(fsReport.otherRegularFileParityAnomalies, 0)
  assert.equal(fsReport.trailingSlashViolations.regularFiles, 0)

  const reg = fsReport.regularFileTrailingGlobstar
  assert.ok(reg.count > 0)
  assert.equal(reg.shrunkAllToCanonical, true)
  assert.equal(reg.canonicalMinimal.minimal, true)
  assert.equal(reg.canonicalMinimal.pattern, 'f/**')
  assert.equal(reg.canonicalMinimal.entry, 'f')
  assert.equal(reg.canonicalMinimal.withFileTypes.isFile, true)
  assert.equal(reg.canonicalMinimal.withFileTypes.isDirectory, false)
  assert.deepEqual(reg.normalForms, [{ pattern: 'f/**', entry: 'f', count: reg.count }])

  const matrixByPattern = new Map(
    fsReport.literalVsWildcardMatrix.map(row => [row.pattern, row])
  )
  assert.deepEqual(matrixByPattern.get('f/**')?.fsGlobSync, ['f'])
  assert.deepEqual(matrixByPattern.get('[f]/**')?.fsGlobSync, ['f'])
  assert.deepEqual(matrixByPattern.get('f*/**')?.fsGlobSync, [])
  assert.deepEqual(matrixByPattern.get('?(f)/**')?.fsGlobSync, [])
  assert.deepEqual(matrixByPattern.get('f/')?.fsGlobSync, [])
  assert.deepEqual(matrixByPattern.get('f/**/')?.fsGlobSync, [])
  assert.deepEqual(matrixByPattern.get('d/f/**')?.fsGlobSync, ['d/f'])
  assert.deepEqual(matrixByPattern.get('d/f*/**')?.fsGlobSync, [])
  assert.deepEqual(matrixByPattern.get('**/f/**')?.fsGlobSync, [])

  if (report.coreCrossRuntime.pythonStatus === 'available') {
    const fRow = fsReport.crossRuntimeFsOracle.find(row => row.pattern === 'f/**')
    assert.ok(fRow)
    assert.deepEqual(fRow.nodeFsGlobSync, ['f'])
    assert.equal(fRow.nodeMatchesGlob, false)
    assert.deepEqual(fRow.pythonPathlibGlob, [])
  }
})

test('cross-runtime report generation and Markdown/JSON export are deterministic', () => {
  const first = buildCrossRuntimeReport({ coreDraws: 600, fsDraws: 400 })
  const second = buildCrossRuntimeReport({ coreDraws: 600, fsDraws: 400 })
  assert.deepEqual(first, second)

  const markdown = renderMarkdown(report)
  const json = renderCompactJson(report)
  assert.deepEqual(JSON.parse(json), report)
  assert.match(markdown, /Shared normalized core convergence/)
  assert.match(markdown, /picomatch#207/)
})

test('maxGlobUpwardDepth computes worst-case parent traversal across globstars, separators, braces, and bracket-folded dots', () => {
  assert.equal(maxGlobUpwardDepth(''), 0)
  assert.equal(maxGlobUpwardDepth('.'), 0)
  assert.equal(maxGlobUpwardDepth('**'), 0)
  assert.equal(maxGlobUpwardDepth('f/**'), 0)
  assert.equal(maxGlobUpwardDepth('./f/**'), 0)
  assert.equal(maxGlobUpwardDepth('d/../f/**'), 0)
  assert.equal(maxGlobUpwardDepth('../**'), 1)
  assert.equal(maxGlobUpwardDepth('../**/**'), 1)
  assert.equal(maxGlobUpwardDepth('**/../!(x)'), 1)
  assert.equal(maxGlobUpwardDepth('..\\**'), 1)
  assert.equal(maxGlobUpwardDepth('d/../../..'), 2)
  assert.equal(maxGlobUpwardDepth('a/b/../../../..'), 2)
  assert.equal(maxGlobUpwardDepth('../../..'), 3)

  // Brace expansion & absolute-branch escapes
  assert.equal(maxGlobUpwardDepth('{..,a}/**'), 1)
  assert.equal(maxGlobUpwardDepth('{..,../..}/**'), 2)
  assert.equal(maxGlobUpwardDepth('{..,../..}/{..,../..}/f'), 4)
  assert.equal(maxGlobUpwardDepth('{.,a}/../../../../f'), 4)
  assert.equal(maxGlobUpwardDepth('{a,}/..'), Infinity)
  assert.equal(maxGlobUpwardDepth('{/,a}etc/hosts'), Infinity)
  assert.equal(maxGlobUpwardDepth('{a,b}\\..\\..\\f'), 1)

  // Bracket-folded dot segments (while keeping negated brackets & extglobs intact)
  assert.equal(maxGlobUpwardDepth('[.][.]/[.][.]/[.][.]/[.][.]/**'), 4)
  assert.equal(maxGlobUpwardDepth('[.-.][.-.]/f'), 1)
  assert.equal(maxGlobUpwardDepth('[.]/../../../../f'), 4)
  assert.equal(maxGlobUpwardDepth('.[.]/f'), 1)
  assert.equal(maxGlobUpwardDepth('[.]./f'), 1)
  assert.equal(maxGlobUpwardDepth('[!a]/../f'), 0)
  assert.equal(maxGlobUpwardDepth('!(x)/../f'), 0)
})

test('keeps generated fs.globSync probes inside a private enclosing directory away from sibling tmpdir files', () => {
  if (typeof fs.globSync !== 'function') {
    return
  }

  const fakeTmp = fs.mkdtempSync(path.join(os.tmpdir(), 'glasshouse-tmpdir-probe-'))
  const envKeys = ['TMPDIR', 'TMP', 'TEMP'] as const
  const savedEnv = new Map<string, string | undefined>()
  for (const key of envKeys) {
    savedEnv.set(key, process.env[key])
  }
  const originalGlobSync = fs.globSync

  try {
    fs.mkdirSync(path.join(fakeTmp, 'unrelated-sibling'), { recursive: true })
    fs.writeFileSync(path.join(fakeTmp, 'unrelated-sibling', 'sentinel.txt'), 'sibling', 'utf8')
    fs.writeFileSync(path.join(fakeTmp, 'sentinel-root.txt'), 'root', 'utf8')

    // Non-vacuity check: a direct child of fakeTmp leaks sibling files under '../**'
    const unisolatedCwd = path.join(fakeTmp, 'unisolated-cwd')
    fs.mkdirSync(unisolatedCwd, { recursive: true })
    const unisolatedLeak = originalGlobSync.call(fs, '../**', { cwd: unisolatedCwd }) as string[]
    assert.ok(unisolatedLeak.some(entry => entry.includes('sentinel-root.txt')))
    assert.ok(unisolatedLeak.some(entry => entry.includes('unrelated-sibling')))
    fs.rmSync(unisolatedCwd, { recursive: true, force: true })

    process.env.TMPDIR = fakeTmp
    process.env.TMP = fakeTmp
    process.env.TEMP = fakeTmp

    let callCount = 0
    const observedPatterns = new Set<string>()
    const violations: string[] = []
    const fakeTmpPrefix = fakeTmp.endsWith(path.sep) ? fakeTmp : `${fakeTmp}${path.sep}`

    fs.globSync = ((
      pattern: string | string[],
      options?: { cwd?: string; withFileTypes?: boolean }
    ) => {
      callCount++
      const patterns = Array.isArray(pattern) ? pattern : [pattern]
      for (const p of patterns) observedPatterns.add(p)

      const results = originalGlobSync.call(fs, pattern, options)
      const cwd = options?.cwd
      if (typeof cwd !== 'string' || !cwd.startsWith(fakeTmpPrefix)) {
        violations.push(`cwd escaped fakeTmp: ${String(cwd)}`)
        return results
      }

      const firstSegment = path.relative(fakeTmp, cwd).split(path.sep)[0]
      const sandboxRoot = path.join(fakeTmp, firstSegment)
      const sandboxPrefix = `${sandboxRoot}${path.sep}`

      for (const item of results) {
        const entryName = typeof item === 'string' ? item : item.name
        if (entryName.includes('unrelated-sibling') || entryName.includes('sentinel')) {
          violations.push(`leaked sibling entry ${entryName} via ${patterns.join(',')}`)
        }
        if (typeof item === 'string') {
          const resolved = path.resolve(cwd, item)
          if (!resolved.startsWith(sandboxPrefix)) {
            violations.push(
              `resolved entry ${resolved} escaped sandboxRoot ${sandboxRoot} via ${patterns.join(',')}`
            )
          }
        } else {
          const parentPath =
            typeof (item as { parentPath?: unknown }).parentPath === 'string'
              ? (item as { parentPath: string }).parentPath
              : cwd
          const resolved = path.resolve(parentPath, item.name)
          if (!resolved.startsWith(sandboxPrefix)) {
            violations.push(
              `dirent ${resolved} escaped sandboxRoot ${sandboxRoot} via ${patterns.join(',')}`
            )
          }
        }
      }

      return results
    }) as typeof fs.globSync

    const probed = buildCrossRuntimeReport({ coreDraws: 20, fsSeed: 808, fsDraws: 4000 })

    assert.ok(callCount >= 1810)
    assert.equal(observedPatterns.has('../**'), true)
    assert.equal(observedPatterns.has('../**/**'), true)
    assert.equal(observedPatterns.has('**/../!(x)'), true)
    assert.equal(observedPatterns.has('../../..'), true)
    assert.deepEqual(violations, [])

    assert.equal(probed.fsGlobSoundness.status, 'available')
    assert.equal(probed.fsGlobSoundness.uniquePatterns, 1810)
    assert.equal(probed.fsGlobSoundness.regularFileTrailingGlobstar.count, 13)
    assert.equal(probed.fsGlobSoundness.regularFileTrailingGlobstar.shrunkAllToCanonical, true)
    // The exact trailing-slash symlink count differs between Node 22 and 24.
    // This test checks that sibling tmpdir contents cannot change the result.
    assert.equal(
      probed.fsGlobSoundness.trailingSlashViolations.nonDirSymlinks,
      report.fsGlobSoundness.status === 'available'
        ? report.fsGlobSoundness.trailingSlashViolations.nonDirSymlinks
        : 0
    )
  } finally {
    fs.globSync = originalGlobSync
    for (const key of envKeys) {
      const prior = savedEnv.get(key)
      if (prior === undefined) {
        delete process.env[key]
      } else {
        process.env[key] = prior
      }
    }
    fs.rmSync(fakeTmp, { recursive: true, force: true })
  }
})
