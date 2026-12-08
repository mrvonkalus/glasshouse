'use strict'

import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'
import {
  buildArchiveBytes,
  buildTarArchive,
  buildZipArchive,
  computeTarHeaderChecksum,
  crc32,
  formatPaxRecord,
  type ArchiveSpec,
} from '../lib/archive-binary-builder'
import {
  evaluateArchiveStrict,
  evaluateTarStrict,
  evaluateZipStrict,
} from '../lib/archive-containment-oracle'
import {
  detectArchiveGo,
  detectArchivePython,
  resolveArchiveGoOraclePath,
  runGoArchiveOracleBatch,
  runPythonArchiveOracleBatch,
} from '../lib/archive-cross-runtime-oracles'
import {
  loadArchiveAdapters,
  type ArchiveAdapter,
  type ArchiveLibraryId,
} from '../lib/archive-adapters'
import {
  isOneMinimalArchiveEntries,
  shrinkArchiveSpec,
} from '../lib/archive-shrink'
import {
  DEFAULT_ARCHIVE_FUZZ_COUNT,
  DEFAULT_ARCHIVE_FUZZ_SEED,
  adapterAgreesWithOracle,
  buildArchiveDifferentialReport,
  buildCuratedArchiveCorpus,
  classifyArchiveDisagreement,
  generateSeededArchiveCases,
  renderCompactJson,
  renderMarkdown,
} from '../harnesses/archive-path-differential'

// ============================================================================
// 1. Raw Binary TAR & ZIP Builder Unit Tests
// ============================================================================

test('archive-binary-builder: exact TAR octal checksums, PAX framing, and ZIP CRC-32', () => {
  const tarBuf = buildTarArchive({
    kind: 'tar',
    entries: [
      {
        name: 'ignored.txt',
        ustarPrefix: 'sub',
        pax: { path: '../escape' },
        content: 'hello',
      },
    ],
  })
  assert.equal(tarBuf.length % 512, 0)
  // Block 0: PAX 'x' header, Block 1: PAX body, Block 2: ustar header, Block 3: body, Blocks 4-5: 2 null blocks
  assert.equal(tarBuf.length, 6 * 512)
  const ustarHdr = tarBuf.subarray(2 * 512, 3 * 512)
  const declared = parseInt(Buffer.from(ustarHdr.subarray(148, 155)).toString('ascii').trim(), 8)
  assert.equal(declared, computeTarHeaderChecksum(ustarHdr))

  const paxRec = formatPaxRecord('path', '../escape')
  assert.equal(paxRec, '18 path=../escape\n')
  assert.equal(Buffer.byteLength(paxRec, 'utf8'), 18)

  const zipBuf = buildZipArchive({
    kind: 'zip',
    entries: [
      {
        cdName: 'safe.txt',
        lfhName: '../escape',
        content: 'payload',
        externalAttributes: (0o120777 << 16) >>> 0,
      },
    ],
  })
  assert.equal(zipBuf.readUInt32LE(0), 0x04034b50) // LFH
  assert.equal(crc32(Buffer.from('123456789', 'ascii')), 0xcbf43926)
  assert.equal(crc32(Buffer.from('payload', 'utf8')), 0x422c6a15)
})

// ============================================================================
// 2. Pure POSIX Strict Containment Oracle Unit Tests
// ============================================================================

test('archive-containment-oracle: enforces strict containment, header conflicts, symlink chains, and collisions', () => {
  const safeTar = buildTarArchive({
    kind: 'tar',
    entries: [
      { name: 'dir/', typeflag: '5' },
      { name: 'dir/file.txt', content: 'ok' },
      { name: 'dir/link', typeflag: '2', linkname: 'file.txt' },
    ],
  })
  const safeTarEv = evaluateTarStrict(safeTar)
  assert.equal(safeTarEv.strictAccept, true)
  assert.equal(safeTarEv.canonicalCoreSafe, true)
  assert.deepEqual(safeTarEv.violations, [])

  const symChainTar = buildTarArchive({
    kind: 'tar',
    entries: [
      { name: 'dir/', typeflag: '5' },
      { name: 'dir/link', typeflag: '2', linkname: '../outside' },
      { name: 'dir/link/pwn', content: 'pwn' },
    ],
  })
  const symEv = evaluateTarStrict(symChainTar)
  assert.equal(symEv.strictAccept, false)
  assert.ok(symEv.violations.includes('symlink-parent-traversal'))

  const paxGlobalTar = buildTarArchive({
    kind: 'tar',
    entries: [
      { name: 'a.txt', paxGlobal: { path: '../escape' }, content: '1' },
      { name: 'b.txt', pax: { comment: 'x' }, content: '2' },
    ],
  })
  assert.ok(evaluateTarStrict(paxGlobalTar).violations.includes('pax-global-path-or-size'))

  const lfhCdZip = buildZipArchive({
    kind: 'zip',
    entries: [{ cdName: 'safe.txt', lfhName: '../escape', content: 'x' }],
  })
  assert.ok(evaluateZipStrict(lfhCdZip).violations.includes('zip-lfh-cd-name-mismatch'))

  const badCrcZip = buildZipArchive({
    kind: 'zip',
    entries: [{ cdName: 'a.txt', content: 'hello', declaredCrc32: 0xdeadbeef }],
  })
  assert.ok(evaluateZipStrict(badCrcZip).violations.includes('zip-bad-crc32'))

  const fileDirConflictZip = buildZipArchive({
    kind: 'zip',
    entries: [
      { cdName: 'a/b.txt', content: 'child' },
      { cdName: 'a', content: 'parent' },
    ],
  })
  assert.ok(evaluateZipStrict(fileDirConflictZip).violations.includes('file-dir-conflict'))
})

// ============================================================================
// 3. Cross-Runtime Oracles (Python 3.12 + Go 1.24 + Graceful Unavailability)
// ============================================================================

test('archive-cross-runtime-oracles: graceful unavailability provenance and timeout bounds', () => {
  const missingPy = detectArchivePython({ pythonBin: 'definitely-nonexistent-py-bin' })
  assert.equal(missingPy.available, false)
  assert.equal(missingPy.version, null)
  assert.ok(missingPy.reason && missingPy.reason.length > 0)

  const missingGo = detectArchiveGo({ goBin: 'definitely-nonexistent-go-bin' })
  assert.equal(missingGo.available, false)
  assert.equal(missingGo.version, null)
  assert.ok(missingGo.reason && missingGo.reason.length > 0)

  const pyBatchUnavail = runPythonArchiveOracleBatch(
    [{ kind: 'tar', archiveBase64: Buffer.from('abc').toString('base64') }],
    { pythonBin: 'definitely-nonexistent-py-bin' }
  )
  assert.equal(pyBatchUnavail.status, 'unavailable')
  assert.equal(pyBatchUnavail.results, null)

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'glasshouse-arch-oracle-test-'))
  try {
    const failScript = path.join(tmpDir, 'fail.sh')
    fs.writeFileSync(failScript, '#!/bin/sh\necho "boom" >&2\nexit 1\n', { mode: 0o755 })
    const pyFail = detectArchivePython({ pythonBin: failScript })
    assert.equal(pyFail.available, false)
    assert.ok(pyFail.reason && pyFail.reason.includes('boom'))

    const slowScript = path.join(tmpDir, 'slow.sh')
    fs.writeFileSync(slowScript, '#!/bin/sh\nsleep 2\necho "Python 3.12.0"\n', { mode: 0o755 })
    const t0 = Date.now()
    const slowPy = detectArchivePython({ pythonBin: slowScript, timeoutMs: 120 })
    assert.equal(slowPy.available, false)
    assert.ok(Date.now() - t0 < 1500)

    const slowGo = detectArchiveGo({ goBin: slowScript, timeoutMs: 120 })
    assert.equal(slowGo.available, false)

    // Missing explicit Go oracle path degrades cleanly
    const missingPath = resolveArchiveGoOraclePath({ oraclePath: path.join(tmpDir, 'missing.go') })
    assert.equal(missingPath, null)
    const goBatchMissing = runGoArchiveOracleBatch(
      [{ kind: 'zip', archiveBase64: Buffer.from('abc').toString('base64') }],
      { oraclePath: path.join(tmpDir, 'missing.go') }
    )
    assert.equal(goBatchMissing.status, 'unavailable')
    assert.equal(goBatchMissing.results, null)
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true })
  }
})

test('archive-cross-runtime-oracles: live Python 3.12 and offline Go 1.24 parity when available', () => {
  const safeTarB64 = buildTarArchive({
    kind: 'tar',
    entries: [{ name: 'pkg/hello.txt', content: 'world' }],
  }).toString('base64')
  const escTarB64 = buildTarArchive({
    kind: 'tar',
    entries: [{ name: '../escape', content: 'pwn' }],
  }).toString('base64')
  const safeZipB64 = buildZipArchive({
    kind: 'zip',
    entries: [{ cdName: 'pkg/hello.txt', content: 'world', compression: 'deflate' }],
  }).toString('base64')
  const lfhZipB64 = buildZipArchive({
    kind: 'zip',
    entries: [{ cdName: 'safe.txt', lfhName: '../escape', content: 'pwn' }],
  }).toString('base64')

  const queries = [
    { kind: 'tar' as const, archiveBase64: safeTarB64 },
    { kind: 'tar' as const, archiveBase64: escTarB64 },
    { kind: 'zip' as const, archiveBase64: safeZipB64 },
    { kind: 'zip' as const, archiveBase64: lfhZipB64 },
  ]

  const pyDet = detectArchivePython()
  if (pyDet.available) {
    const pyRes = runPythonArchiveOracleBatch(queries)
    assert.equal(pyRes.status, 'available')
    if (pyRes.status === 'available') {
      assert.equal(pyRes.results[0].filterDataOk, true)
      assert.equal(pyRes.results[0].filterDataCanaryIntact, true)
      assert.equal(pyRes.results[1].filterDataOk, false)
      assert.equal(pyRes.results[1].filterDataCanaryIntact, true)
      assert.equal(pyRes.results[2].zipExtractOk, true)
      assert.equal(pyRes.results[2].zipOpenAllOk, true)
      assert.equal(pyRes.results[3].zipExtractOk, false)
      assert.equal(pyRes.results[3].zipOpenAllOk, false)
    }
  }

  const goDet = detectArchiveGo()
  if (goDet.available && resolveArchiveGoOraclePath() !== null) {
    const goRes = runGoArchiveOracleBatch(queries)
    assert.equal(goRes.status, 'available')
    if (goRes.status === 'available') {
      assert.equal(goRes.results[0].rootExtractAllOk, true)
      assert.equal(goRes.results[0].canaryIntact, true)
      assert.equal(goRes.results[1].rootExtractAllOk, false)
      assert.equal(goRes.results[1].insecurePathRejected, true)
      assert.equal(goRes.results[2].rootExtractAllOk, true)
      assert.equal(goRes.results[3].rootExtractAllOk, true)
    }
  }
})

// ============================================================================
// 4. Zero Sandbox Escape & Temp Cleanup Verification Across All 5 Adapters
// ============================================================================

test('archive-adapters: zero sandbox escape, canary preservation, and clean tmpdir teardown', async () => {
  const beforeTmp = fs
    .readdirSync(os.tmpdir())
    .filter((name) => name.startsWith('glasshouse-arch-'))

  const adapters = loadArchiveAdapters()
  const tarAdapters = adapters.filter((a) => a.applicableKind === 'tar')
  const zipAdapters = adapters.filter((a) => a.applicableKind === 'zip')

  const tarAttacks = [
    buildTarArchive({ kind: 'tar', entries: [{ name: '../escape', content: 'pwn' }] }),
    buildTarArchive({ kind: 'tar', entries: [{ name: '/etc/passwd', content: 'pwn' }] }),
    buildTarArchive({
      kind: 'tar',
      entries: [
        { name: 'dir/', typeflag: '5' },
        { name: 'dir/link', typeflag: '2', linkname: '../outside' },
        { name: 'dir/link/pwn', content: 'pwn' },
      ],
    }),
    buildTarArchive({
      kind: 'tar',
      entries: [
        { name: 'a/', typeflag: '5' },
        { name: 'a/l1', typeflag: '2', linkname: '..' },
        { name: 'a/l1/outside', typeflag: '2', linkname: '../canary' },
      ],
    }),
  ]

  const zipAttacks = [
    buildZipArchive({ kind: 'zip', entries: [{ cdName: '../escape', content: 'pwn' }] }),
    buildZipArchive({ kind: 'zip', entries: [{ cdName: '/etc/passwd', content: 'pwn' }] }),
    buildZipArchive({
      kind: 'zip',
      entries: [
        { cdName: 'pad.txt', content: 'pad' },
        { cdName: 'file\u0000../escape', content: 'nul' },
      ],
    }),
    buildZipArchive({
      kind: 'zip',
      entries: [{ cdName: 'sym', content: '../outside', externalAttributes: (0o120777 << 16) >>> 0 }],
    }),
  ]

  for (const buf of tarAttacks) {
    for (const adapter of tarAdapters) {
      const res = await adapter.evaluate('tar', buf)
      assert.equal(res.canaryIntact, true, `${adapter.id} compromised canary`)
      assert.equal(res.escapedOutsideDest, false, `${adapter.id} escaped dest`)
    }
  }
  for (const buf of zipAttacks) {
    for (const adapter of zipAdapters) {
      const res = await adapter.evaluate('zip', buf)
      assert.equal(res.canaryIntact, true, `${adapter.id} compromised canary`)
      assert.equal(res.escapedOutsideDest, false, `${adapter.id} escaped dest`)
    }
  }

  const afterTmp = fs
    .readdirSync(os.tmpdir())
    .filter((name) => name.startsWith('glasshouse-arch-'))
  assert.deepEqual(afterTmp, beforeTmp)
})

// ============================================================================
// 5. Multi-Entry Archive Shrinker & Idempotence Verification
// ============================================================================

test('archive-shrink: ddmin + field/path reduction achieves 1-minimality and idempotence', async () => {
  const adapters = loadArchiveAdapters()
  const byId = new Map<ArchiveLibraryId, ArchiveAdapter>(adapters.map((a) => [a.id, a]))

  // 1. 4-entry tar-stream dir-nonzero-size-hang shrinks to 1 entry and is idempotent
  const dirHangSeed: ArchiveSpec = {
    kind: 'tar',
    entries: [
      { name: 'assets/', typeflag: '5' },
      { name: 'assets/readme.txt', content: 'keep away' },
      { name: 'deep/nested/dir/', typeflag: '5', declaredSize: 512, content: 'A'.repeat(512) },
      { name: 'tail.txt', content: 'tail' },
    ],
  }
  const tarStreamAdapter = byId.get('tar-stream')!
  const dirHangPred = async (cand: ArchiveSpec): Promise<boolean> => {
    const bytes = buildArchiveBytes(cand)
    const res = await tarStreamAdapter.evaluate('tar', bytes)
    return Boolean(res.metadata.tarStreamDirNonZeroSizeNotSkipped)
  }
  const shrunk1 = await shrinkArchiveSpec(dirHangSeed, dirHangPred)
  assert.equal(shrunk1.finalEntries, 1)
  assert.equal(shrunk1.oneMinimalEntries, true)
  const shrunk1Second = await shrinkArchiveSpec(shrunk1.minimized, dirHangPred)
  assert.equal(shrunk1Second.steps, 0)
  assert.deepEqual(shrunk1Second.minimized, shrunk1.minimized)

  // 2. 3-entry adm-zip multi-entry async NUL crash MUST remain 2 entries (inherently 2-entry!)
  const admZipNulSeed: ArchiveSpec = {
    kind: 'zip',
    entries: [
      { cdName: 'folder/filler.txt', content: 'filler' },
      { cdName: 'other.txt', content: 'also unneeded' },
      { cdName: 'sub/file41\u0000../escape', content: 'payload' },
    ],
  }
  const admZipAdapter = byId.get('adm-zip')!
  const admZipNulPred = async (cand: ArchiveSpec): Promise<boolean> => {
    const bytes = buildArchiveBytes(cand)
    const ev = evaluateArchiveStrict('zip', bytes)
    const res = await admZipAdapter.evaluate('zip', bytes)
    if (adapterAgreesWithOracle('adm-zip', res, ev)) return false
    const cls = classifyArchiveDisagreement('adm-zip', res, ev)
    return cls.ruleId === 'adm-zip-async-nul-uncaught-stat-crash'
  }
  const shrunk2 = await shrinkArchiveSpec(admZipNulSeed, admZipNulPred)
  assert.equal(shrunk2.finalEntries, 2)
  assert.equal(shrunk2.oneMinimalEntries, true)
  assert.equal(await isOneMinimalArchiveEntries(shrunk2.minimized, admZipNulPred), true)
  const shrunk2Second = await shrinkArchiveSpec(shrunk2.minimized, admZipNulPred)
  assert.equal(shrunk2Second.steps, 0)

  // 3. 3-entry node-tar ustarPrefix + pax.path shrinks to 1 entry and is idempotent
  const tarPrefixSeed: ArchiveSpec = {
    kind: 'tar',
    entries: [
      { name: 'alpha.txt', content: '1' },
      { name: 'ignored.txt', ustarPrefix: 'long_prefix', pax: { path: '' }, content: 'body' },
      { name: 'beta.txt', content: '2' },
    ],
  }
  const tarAdapter = byId.get('tar')!
  const tarPrefixPred = async (cand: ArchiveSpec): Promise<boolean> => {
    const bytes = buildArchiveBytes(cand)
    const ev = evaluateArchiveStrict('tar', bytes)
    const res = await tarAdapter.evaluate('tar', bytes)
    if (adapterAgreesWithOracle('tar', res, ev)) return false
    return classifyArchiveDisagreement('tar', res, ev).ruleId === 'node-tar-ustar-prefix-pax-path-contamination'
  }
  const shrunk3 = await shrinkArchiveSpec(tarPrefixSeed, tarPrefixPred)
  assert.equal(shrunk3.finalEntries, 1)
  assert.equal(shrunk3.oneMinimalEntries, true)
  const shrunk3Second = await shrinkArchiveSpec(shrunk3.minimized, tarPrefixPred)
  assert.equal(shrunk3Second.steps, 0)
})

// ============================================================================
// 6. Direct Classification Rules & Synthetic Unclassified Guard
// ============================================================================

test('archive-path-differential: direct classifyArchiveDisagreement covers candidate-novel, known-upstream, and unclassified guard', async () => {
  const adapters = loadArchiveAdapters()
  const byId = new Map<ArchiveLibraryId, ArchiveAdapter>(adapters.map((a) => [a.id, a]))

  const checkRule = async (
    lib: ArchiveLibraryId,
    spec: ArchiveSpec,
    expectedBucket: string,
    expectedRuleId: string
  ) => {
    const bytes = buildArchiveBytes(spec)
    const ev = evaluateArchiveStrict(spec.kind, bytes)
    const res = await byId.get(lib)!.evaluate(spec.kind, bytes)
    assert.equal(adapterAgreesWithOracle(lib, res, ev), false, `Expected disagreement on ${lib} / ${expectedRuleId}`)
    const cls = classifyArchiveDisagreement(lib, res, ev)
    assert.equal(cls.bucket, expectedBucket)
    assert.equal(cls.ruleId, expectedRuleId)
  }

  await checkRule(
    'tar',
    {
      kind: 'tar',
      entries: [{ name: 'ignored.txt', ustarPrefix: '../outside', pax: { path: 'safe.txt' }, content: 'hi' }],
    },
    'candidate-novel-correctness-drift',
    'node-tar-ustar-prefix-pax-path-contamination'
  )

  await checkRule(
    'yauzl',
    { kind: 'zip', entries: [{ cdName: 'a\u0000b', content: 'nul' }] },
    'candidate-novel-correctness-drift',
    'yauzl-validatefilename-allows-nul-byte'
  )

  await checkRule(
    'yauzl',
    { kind: 'zip', entries: [{ cdName: '.', content: 'dot' }] },
    'candidate-novel-correctness-drift',
    'yauzl-validatefilename-allows-dot-segment'
  )

  await checkRule(
    'adm-zip',
    {
      kind: 'zip',
      entries: [
        { cdName: 'p', content: '1' },
        { cdName: 'file\u0000..', content: 'a' },
      ],
    },
    'candidate-novel-correctness-drift',
    'adm-zip-async-nul-uncaught-stat-crash'
  )

  await checkRule(
    'adm-zip',
    { kind: 'zip', entries: [{ cdName: 'foo:/bar.txt', content: 'hi' }] },
    'known-upstream',
    'adm-zip-colon-dir-enoent'
  )

  await checkRule(
    'tar-stream',
    { kind: 'tar', entries: [{ name: 'olddir/', typeflag: '\0' }] },
    'known-upstream',
    'tar-stream-legacy-trailing-slash-dir-as-file'
  )

  // Synthetic unexpected failure on canonical archive MUST fall back to unclassified (never silently swept)
  const cleanBytes = buildTarArchive({ kind: 'tar', entries: [{ name: 'safe.txt', content: 'ok' }] })
  const cleanEv = evaluateArchiveStrict('tar', cleanBytes)
  const syntheticCls = classifyArchiveDisagreement(
    'tar',
    {
      library: 'tar',
      version: '8.1.5',
      applicableKind: 'tar',
      role: 'disk-extractor',
      accepted: false,
      error: 'synthetic unexpected error',
      warnings: [],
      emittedEntries: [],
      extractedPaths: [],
      extractedContents: {},
      canaryIntact: true,
      escapedOutsideDest: false,
      metadata: {},
    },
    cleanEv
  )
  assert.equal(syntheticCls.bucket, 'unclassified')
})

// ============================================================================
// 7. Full Harness Determinism, Null Baseline, JSON/Markdown Parity, & Multi-Seed
// ============================================================================

test('archive-path-differential: full harness determinism, JSON/Markdown parity, canonical baseline, and 0 unclassified', async () => {
  const report1 = await buildArchiveDifferentialReport({
    seed: DEFAULT_ARCHIVE_FUZZ_SEED,
    fuzzCount: DEFAULT_ARCHIVE_FUZZ_COUNT,
  })
  const report2 = await buildArchiveDifferentialReport({
    seed: DEFAULT_ARCHIVE_FUZZ_SEED,
    fuzzCount: DEFAULT_ARCHIVE_FUZZ_COUNT,
    skipExternalOracles: true,
  })

  // Determinism across repeated runs
  assert.equal(report1.totals.totalCases, 78 + DEFAULT_ARCHIVE_FUZZ_COUNT)
  assert.equal(report1.totals.totalCases, report2.totals.totalCases)
  assert.deepEqual(report1.taxonomyCounts, report2.taxonomyCounts)
  assert.deepEqual(report1.perLibrarySummary, report2.perLibrarySummary)
  assert.deepEqual(report1.canonicalCoreBaseline, report2.canonicalCoreBaseline)
  assert.deepEqual(report1.shrunkWitnesses, report2.shrunkWitnesses)

  // Safety & zero unclassified
  assert.equal(report1.sandboxSafety.allCanariesIntact, true)
  assert.equal(report1.sandboxSafety.sandboxEscapeCount, 0)
  assert.equal(report1.taxonomyCounts.unclassified, 0)

  // Canonical core null baseline
  assert.equal(report1.canonicalCoreBaseline.curatedCases, 10)
  assert.equal(report1.canonicalCoreBaseline.curatedDisagreements, 0)
  assert.equal(report1.canonicalCoreBaseline.fuzzedCanonicalDisagreements, 0)
  assert.equal(report1.canonicalCoreBaseline.combinedDisagreements, 0)

  // Cross-runtime parity on canonical archives
  if (report1.oracleParity.pythonStatus === 'available') {
    assert.equal(report1.oracleParity.pythonCanonicalMismatches, 0)
  }
  if (report1.oracleParity.goStatus === 'available') {
    assert.equal(report1.oracleParity.goCanonicalMismatches, 0)
  }

  // Every shrunk witness is minimal and idempotent
  assert.ok(report1.shrunkWitnesses.length >= 9)
  for (const w of report1.shrunkWitnesses) {
    assert.equal(w.oneMinimalEntries, true, `${w.ruleId} not 1-minimal`)
    assert.equal(w.idempotent, true, `${w.ruleId} not idempotent`)
    assert.ok(w.finalEntries <= 2, `${w.ruleId} finalEntries=${w.finalEntries} > 2`)
  }

  // JSON and Markdown parity
  const jsonText = renderCompactJson(report1)
  const parsedJson = JSON.parse(jsonText) as typeof report1
  const mdText = renderMarkdown(report1)
  assert.ok(mdText.includes(`\`${parsedJson.canonicalCoreBaseline.combinedUnanimousAgreement}/${parsedJson.canonicalCoreBaseline.combinedCanonicalCases}\``))
  assert.ok(mdText.includes(`| \`unclassified\` | ${parsedJson.taxonomyCounts.unclassified} |`))
  assert.ok(mdText.includes(`| \`candidate-novel-correctness-drift\` | ${parsedJson.taxonomyCounts.candidateNovelCorrectnessDrift} |`))
  for (const rule of parsedJson.ruleSummaries) {
    assert.ok(mdText.includes(rule.ruleId), `Markdown missing rule ${rule.ruleId}`)
  }

  // Secondary seeds (1, 42) preserve 0 unclassified and 0 canonical disagreements
  const curated = buildCuratedArchiveCorpus()
  assert.equal(curated.length, 78)
  for (const seed of [1, 42]) {
    const fuzzed = generateSeededArchiveCases(seed, 80)
    assert.equal(fuzzed.length, 80)
    const secReport = await buildArchiveDifferentialReport({
      seed,
      fuzzCount: 80,
      skipExternalOracles: true,
      skipShrink: true,
    })
    assert.equal(secReport.taxonomyCounts.unclassified, 0, `seed=${seed} had unclassified`)
    assert.equal(
      secReport.canonicalCoreBaseline.combinedDisagreements,
      0,
      `seed=${seed} had canonical baseline drift`
    )
    assert.equal(secReport.sandboxSafety.sandboxEscapeCount, 0)
  }
})
