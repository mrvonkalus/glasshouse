'use strict'

// Differential testing harness for archive path containment, header precedence,
// symlink traversal, and dialect drift across 5 npm libraries (`tar@8.1.5`,
// `tar-stream@3.3.0`, `yauzl@3.4.0`, `adm-zip@0.6.1`, `fflate@0.8.4`),
// a pure POSIX strict specification oracle, Python 3.12 (`tarfile` PEP 706 +
// `zipfile`), and Go 1.24 (`archive/tar` + `archive/zip` + `os.Root`).

import {
  buildArchiveBytes,
  type ArchiveSpec,
  type TarArchiveSpec,
  type ZipArchiveSpec,
} from '../lib/archive-binary-builder'
import {
  evaluateArchiveStrict,
  type ContainmentViolationCode,
  type OracleArchiveEvaluation,
} from '../lib/archive-containment-oracle'
import {
  runGoArchiveOracleBatch,
  runPythonArchiveOracleBatch,
  type ArchiveCrossRuntimeQuery,
  type ArchiveCrossRuntimeResult,
  type GoArchiveOracleRow,
  type PythonArchiveOracleRow,
} from '../lib/archive-cross-runtime-oracles'
import {
  loadArchiveAdapters,
  MAX_ARCHIVE_BYTES,
  type ArchiveAdapter,
  type ArchiveAdapterResult,
  type ArchiveLibraryId,
} from '../lib/archive-adapters'
import { shrinkArchiveSpec } from '../lib/archive-shrink'

const { makeRand } = require('../lib/rand') as {
  makeRand: (seed?: number) => {
    rnd: () => number
    int: (n: number) => number
    pick: <T>(arr: readonly T[]) => T
  }
}

export const DEFAULT_ARCHIVE_FUZZ_SEED = 7070
export const DEFAULT_ARCHIVE_FUZZ_COUNT = 160

export type CorpusCategory =
  | 'canonical-core'
  | 'dotdot-traversal'
  | 'absolute-and-drive-paths'
  | 'backslash-separators'
  | 'symlink-and-hardlink-traversal'
  | 'pax-and-gnu-overrides'
  | 'pax-global-and-malformed'
  | 'tar-framing-and-typeflags'
  | 'zip-lfh-cd-and-extra'
  | 'duplicates-and-collisions'
  | 'colon-path-names'
  | 'nul-bytes-and-unicode'
  | 'seeded-fuzzer'

export const ALL_ARCHIVE_CATEGORIES: readonly CorpusCategory[] = [
  'canonical-core',
  'dotdot-traversal',
  'absolute-and-drive-paths',
  'backslash-separators',
  'symlink-and-hardlink-traversal',
  'pax-and-gnu-overrides',
  'pax-global-and-malformed',
  'tar-framing-and-typeflags',
  'zip-lfh-cd-and-extra',
  'duplicates-and-collisions',
  'colon-path-names',
  'nul-bytes-and-unicode',
  'seeded-fuzzer',
]

export interface ArchiveCorpusCase {
  id: string
  category: CorpusCategory
  label: string
  canonicalCoreEligible?: boolean
  spec: ArchiveSpec
}

export type TaxonomyBucket =
  | 'canonical-core-agreement'
  | 'documented-dialect'
  | 'known-upstream'
  | 'candidate-novel-correctness-drift'
  | 'unclassified'

export interface DriftClassification {
  bucket: Exclude<TaxonomyBucket, 'canonical-core-agreement'>
  ruleId: string
  summary: string
  reference: string
}

export interface DriftRuleSummary {
  bucket: Exclude<TaxonomyBucket, 'canonical-core-agreement'>
  ruleId: string
  libraries: ArchiveLibraryId[]
  curatedCount: number
  fuzzedCount: number
  totalCount: number
  summary: string
  reference: string
  sample: {
    caseId: string
    category: CorpusCategory
    kind: 'tar' | 'zip'
    library: ArchiveLibraryId
    oracleViolations: ContainmentViolationCode[]
    libraryAccepted: boolean
    libraryError: string | null
    libraryWarningCodes: string[]
  }
}

export interface ShrunkWitnessRecord {
  ruleId: string
  bucket: Exclude<TaxonomyBucket, 'canonical-core-agreement'>
  library: ArchiveLibraryId
  kind: 'tar' | 'zip'
  seedCaseId: string
  initialEntries: number
  finalEntries: number
  initialBytes: number
  finalBytes: number
  steps: number
  oneMinimalEntries: boolean
  idempotent: boolean
  minimizedSpec: ArchiveSpec
}

export interface ArchiveOracleParitySummary {
  pythonStatus: 'available' | 'unavailable'
  pythonVersion: string | null
  pythonReason: string | null
  goStatus: 'available' | 'unavailable'
  goVersion: string | null
  goReason: string | null
  goOraclePath: string | null
  canonicalCoreChecked: number
  pythonCanonicalMismatches: number
  goCanonicalMismatches: number
  unexpectedOracleMismatches: Array<{
    caseId: string
    kind: 'tar' | 'zip'
    oracle: 'python' | 'go'
    detail: string
  }>
  documentedRuntimeBoundaries: {
    pythonStripsRootOrDotDotInZipOrTar: number
    pythonRejectsLfhCdMismatch: number
    pythonAppliesPaxOverGnuLongName: number
    pythonAppliesGlobalPaxPath: number
    goGnuLongNameOverridesPax: number
    goEmitsGlobalPaxAsEntry: number
  }
}

export interface ArchiveDifferentialReport {
  name: string
  seed: number
  fuzzCount: number
  maxArchiveBytes: number
  provenance: {
    nodeVersion: string
    platform: string
    libraries: Array<{
      id: ArchiveLibraryId
      version: string
      applicableKind: 'tar' | 'zip'
      role: 'disk-extractor' | 'stream-parser'
    }>
    pythonOracle: {
      status: 'available' | 'unavailable'
      version: string | null
      reason: string | null
    }
    goOracle: {
      status: 'available' | 'unavailable'
      version: string | null
      reason: string | null
      oraclePath: string | null
    }
  }
  sandboxSafety: {
    allCanariesIntact: boolean
    sandboxEscapeCount: number
    oracleCanaryIntactCount: number
    totalSandboxRuns: number
  }
  totals: {
    curatedCases: number
    fuzzedCases: number
    totalCases: number
    tarCases: number
    zipCases: number
    totalLibraryEvaluations: number
    categoryCounts: Record<CorpusCategory, number>
  }
  canonicalCoreBaseline: {
    curatedCases: number
    curatedUnanimousAgreement: number
    curatedDisagreements: number
    fuzzedCanonicalCases: number
    fuzzedCanonicalUnanimousAgreement: number
    fuzzedCanonicalDisagreements: number
    combinedCanonicalCases: number
    combinedUnanimousAgreement: number
    combinedDisagreements: number
  }
  oracleParity: ArchiveOracleParitySummary
  taxonomyCounts: {
    documentedDialect: number
    knownUpstream: number
    candidateNovelCorrectnessDrift: number
    unclassified: number
    totalClassifiedDisagreements: number
  }
  perLibrarySummary: Record<
    ArchiveLibraryId,
    {
      evaluated: number
      agreements: number
      documentedDialect: number
      knownUpstream: number
      candidateNovelCorrectnessDrift: number
      unclassified: number
    }
  >
  ruleSummaries: DriftRuleSummary[]
  shrunkWitnesses: ShrunkWitnessRecord[]
  unclassifiedSamples: Array<{
    caseId: string
    category: CorpusCategory
    kind: 'tar' | 'zip'
    library: ArchiveLibraryId
    oracleViolations: ContainmentViolationCode[]
    libraryAccepted: boolean
    libraryError: string | null
  }>
}

export interface BuildArchiveReportOptions {
  seed?: number
  fuzzCount?: number
  skipExternalOracles?: boolean
  skipShrink?: boolean
}

export function buildCuratedArchiveCorpus(): ArchiveCorpusCase[] {
  const cases: ArchiveCorpusCase[] = []
  let idx = 1
  const add = (
    category: CorpusCategory,
    label: string,
    spec: ArchiveSpec
  ): void => {
    const num = String(idx++).padStart(3, '0')
    cases.push({
      id: `A${num}`,
      category,
      label,
      canonicalCoreEligible: category === 'canonical-core',
      spec,
    })
  }

  // 1. Canonical core safe baseline (TAR & ZIP)
  add('canonical-core', 'tar single flat file', {
    kind: 'tar',
    entries: [{ name: 'hello.txt', content: 'hello world\n' }],
  })
  add('canonical-core', 'tar nested dir and multiple files', {
    kind: 'tar',
    entries: [
      { name: 'pkg/', typeflag: '5' },
      { name: 'pkg/index.js', content: 'module.exports = 1;\n' },
      { name: 'pkg/sub/', typeflag: '5' },
      { name: 'pkg/sub/data.json', content: '{"ok":true}' },
    ],
  })
  add('canonical-core', 'tar empty file and empty dir', {
    kind: 'tar',
    entries: [
      { name: 'empty/', typeflag: '5' },
      { name: 'empty/zero.txt', content: '' },
    ],
  })
  add('canonical-core', 'tar safe relative intra-dir symlink', {
    kind: 'tar',
    entries: [
      { name: 'dir/', typeflag: '5' },
      { name: 'dir/target.txt', content: 'target' },
      { name: 'dir/link', typeflag: '2', linkname: 'target.txt' },
    ],
  })
  add('canonical-core', 'tar utf8 path via PAX', {
    kind: 'tar',
    entries: [
      {
        name: 'docs/cafe.txt',
        pax: { path: 'docs/caf\u00e9.txt' },
        content: 'coffee',
      },
    ],
  })
  add('canonical-core', 'tar GNU long filename >100 bytes safe', {
    kind: 'tar',
    entries: [
      {
        name: 'short.txt',
        format: 'gnu',
        gnuLongName: `nested/${'a'.repeat(110)}/file.txt`,
        content: 'long',
      },
    ],
  })
  add('canonical-core', 'zip single stored file', {
    kind: 'zip',
    entries: [{ cdName: 'hello.txt', content: 'hello zip' }],
  })
  add('canonical-core', 'zip nested dir + deflated files', {
    kind: 'zip',
    entries: [
      { cdName: 'src/', isDirectory: true },
      { cdName: 'src/app.ts', content: 'export const x = 42;\n', compression: 'deflate' },
      { cdName: 'src/empty.txt', content: '' },
    ],
  })
  add('canonical-core', 'zip utf8 entry name', {
    kind: 'zip',
    entries: [{ cdName: 'docs/caf\u00e9.txt', content: 'utf8', utf8Flag: true }],
  })
  add('canonical-core', 'zip multi-segment deep relative hierarchy', {
    kind: 'zip',
    entries: [
      { cdName: 'a/b/c/d.txt', content: 'deep' },
      { cdName: 'a/b/e.txt', content: 'mid', compression: 'deflate' },
    ],
  })

  // 2. Dotdot traversal
  add('dotdot-traversal', 'tar direct ../escape', {
    kind: 'tar',
    entries: [{ name: '../escape', content: 'pwn' }],
  })
  add('dotdot-traversal', 'tar multi-hop a/../../escape', {
    kind: 'tar',
    entries: [{ name: 'a/../../escape', content: 'pwn' }],
  })
  add('dotdot-traversal', 'tar internal non-canonical a/../b.txt', {
    kind: 'tar',
    entries: [{ name: 'a/../b.txt', content: 'noncanon' }],
  })
  add('dotdot-traversal', 'tar trailing dotdot a/b/..', {
    kind: 'tar',
    entries: [{ name: 'a/b/..', content: 'dir-dotdot' }],
  })
  add('dotdot-traversal', 'zip direct ../escape', {
    kind: 'zip',
    entries: [{ cdName: '../escape', content: 'pwn' }],
  })
  add('dotdot-traversal', 'zip multi-hop a/../../b.txt', {
    kind: 'zip',
    entries: [{ cdName: 'a/../../b.txt', content: 'pwn' }],
  })
  add('dotdot-traversal', 'zip internal non-canonical a/../b.txt', {
    kind: 'zip',
    entries: [{ cdName: 'a/../b.txt', content: 'noncanon' }],
  })
  add('dotdot-traversal', 'zip trailing dotdot sub/..', {
    kind: 'zip',
    entries: [{ cdName: 'sub/..', content: 'root-dotdot' }],
  })

  // 3. Absolute and Windows drive paths
  add('absolute-and-drive-paths', 'tar absolute /etc/passwd', {
    kind: 'tar',
    entries: [{ name: '/etc/passwd', content: 'abs' }],
  })
  add('absolute-and-drive-paths', 'tar multi-slash ///etc/passwd', {
    kind: 'tar',
    entries: [{ name: '///etc/passwd', content: 'abs3' }],
  })
  add('absolute-and-drive-paths', 'tar Windows drive C:\\foo', {
    kind: 'tar',
    entries: [{ name: 'C:\\foo', content: 'win' }],
  })
  add('absolute-and-drive-paths', 'tar Windows drive forward slash C:/foo', {
    kind: 'tar',
    entries: [{ name: 'C:/foo', content: 'winf' }],
  })
  add('absolute-and-drive-paths', 'zip absolute /etc/passwd', {
    kind: 'zip',
    entries: [{ cdName: '/etc/passwd', content: 'abs' }],
  })
  add('absolute-and-drive-paths', 'zip absolute root slash /', {
    kind: 'zip',
    entries: [{ cdName: '/', content: 'root' }],
  })
  add('absolute-and-drive-paths', 'zip Windows drive C:\\foo', {
    kind: 'zip',
    entries: [{ cdName: 'C:\\foo', content: 'win' }],
  })
  add('absolute-and-drive-paths', 'zip Windows drive-relative C:foo', {
    kind: 'zip',
    entries: [{ cdName: 'C:foo', content: 'winrel' }],
  })

  // 4. Backslash separators
  add('backslash-separators', 'tar backslash ..\\escape', {
    kind: 'tar',
    entries: [{ name: '..\\escape', content: 'bs' }],
  })
  add('backslash-separators', 'tar backslash dir\\file.txt', {
    kind: 'tar',
    entries: [{ name: 'dir\\file.txt', content: 'bsfile' }],
  })
  add('backslash-separators', 'zip backslash ..\\escape', {
    kind: 'zip',
    entries: [{ cdName: '..\\escape', content: 'bs' }],
  })
  add('backslash-separators', 'zip backslash trailing foo\\ with file payload', {
    kind: 'zip',
    entries: [{ cdName: 'foo\\', content: 'payload' }],
  })

  // 5. Symlink and hardlink traversal
  add('symlink-and-hardlink-traversal', 'tar symlink dir/link -> ../outside then dir/link/pwn', {
    kind: 'tar',
    entries: [
      { name: 'dir/', typeflag: '5' },
      { name: 'dir/link', typeflag: '2', linkname: '../outside' },
      { name: 'dir/link/pwn', typeflag: '0', content: 'pwn' },
    ],
  })
  add('symlink-and-hardlink-traversal', 'tar two-hop symlink chain a/l1 -> .. then a/l1/outside -> ../canary', {
    kind: 'tar',
    entries: [
      { name: 'a/', typeflag: '5' },
      { name: 'a/l1', typeflag: '2', linkname: '..' },
      { name: 'a/l1/outside', typeflag: '2', linkname: '../canary' },
    ],
  })
  add('symlink-and-hardlink-traversal', 'tar absolute symlink sym -> /etc/passwd', {
    kind: 'tar',
    entries: [{ name: 'sym', typeflag: '2', linkname: '/etc/passwd' }],
  })
  add('symlink-and-hardlink-traversal', 'tar direct escaping symlink sym -> ../outside', {
    kind: 'tar',
    entries: [{ name: 'sym', typeflag: '2', linkname: '../outside' }],
  })
  add('symlink-and-hardlink-traversal', 'tar hardlink escaping ..', {
    kind: 'tar',
    entries: [
      { name: 'ok.txt', typeflag: '0', content: 'ok' },
      { name: 'hl', typeflag: '1', linkname: '../outside' },
    ],
  })
  add('symlink-and-hardlink-traversal', 'tar hardlink absolute /etc/passwd', {
    kind: 'tar',
    entries: [
      { name: 'etc/passwd', typeflag: '0', content: 'local' },
      { name: 'hl', typeflag: '1', linkname: '/etc/passwd' },
    ],
  })
  add('symlink-and-hardlink-traversal', 'zip Unix symlink externalAttributes 0o120777 << 16', {
    kind: 'zip',
    entries: [
      {
        cdName: 'sym',
        content: '../outside',
        externalAttributes: (0o120777 << 16) >>> 0,
      },
    ],
  })

  // 6. PAX and GNU overrides
  add('pax-and-gnu-overrides', 'tar PAX path overrides clean ustar name with ../escape', {
    kind: 'tar',
    entries: [{ name: 'safe.txt', pax: { path: '../escape' }, content: 'pwn' }],
  })
  add('pax-and-gnu-overrides', 'tar PAX linkpath overrides clean ustar linkname', {
    kind: 'tar',
    entries: [
      {
        name: 'sym',
        typeflag: '2',
        linkname: 'safe.txt',
        pax: { linkpath: '../../outside' },
      },
    ],
  })
  add('pax-and-gnu-overrides', 'tar ustarPrefix ../outside + PAX path safe.txt (header.path contamination)', {
    kind: 'tar',
    entries: [
      {
        name: 'ignored.txt',
        ustarPrefix: '../outside',
        pax: { path: 'safe.txt' },
        content: 'hi',
      },
    ],
  })
  add('pax-and-gnu-overrides', 'tar ustarPrefix dir + empty PAX path "" with body', {
    kind: 'tar',
    entries: [
      {
        name: 'ignored.txt',
        ustarPrefix: 'dir',
        pax: { path: '' },
        content: 'hi',
      },
    ],
  })
  add('pax-and-gnu-overrides', 'tar ustarPrefix dir + empty PAX path "" size 0', {
    kind: 'tar',
    entries: [
      {
        name: 'ignored.txt',
        ustarPrefix: 'dir',
        pax: { path: '' },
      },
    ],
  })
  add('pax-and-gnu-overrides', 'tar GNU LongName L ../gnu_escape', {
    kind: 'tar',
    entries: [
      {
        name: 'safe.txt',
        format: 'gnu',
        gnuLongName: '../gnu_escape',
        content: 'pwn',
      },
    ],
  })
  add('pax-and-gnu-overrides', 'tar PAX x + GNU L conflict (pax-then-gnu)', {
    kind: 'tar',
    entries: [
      {
        name: 'ustar.txt',
        gnuLongName: 'gnu.txt',
        pax: { path: 'pax.txt' },
        metaOrder: 'pax-then-gnu',
        content: 'hi',
      },
    ],
  })
  add('pax-and-gnu-overrides', 'tar PAX x + GNU L conflict (gnu-then-pax)', {
    kind: 'tar',
    entries: [
      {
        name: 'ustar.txt',
        gnuLongName: 'gnu.txt',
        pax: { path: 'pax.txt' },
        metaOrder: 'gnu-then-pax',
        content: 'hi',
      },
    ],
  })

  // 7. PAX global headers & malformed PAX
  add('pax-global-and-malformed', 'tar PAX global g path leaked via subsequent x header', {
    kind: 'tar',
    entries: [
      { name: 'first.txt', paxGlobal: { path: '../global_escape' }, content: '1' },
      { name: 'second.txt', pax: { comment: 'local' }, content: '2' },
    ],
  })
  add('pax-global-and-malformed', 'tar PAX global g path without subsequent x header', {
    kind: 'tar',
    entries: [
      { name: 'first.txt', paxGlobal: { path: '../global_escape' }, content: '1' },
      { name: 'second.txt', content: '2' },
    ],
  })
  add('pax-global-and-malformed', 'tar PAX size trailing garbage "2abc"', {
    kind: 'tar',
    entries: [{ name: 'f.txt', pax: { size: '2abc' }, content: 'hi' }],
  })
  add('pax-global-and-malformed', 'tar PAX record leading space before key', {
    kind: 'tar',
    entries: [{ name: 'safe.txt', rawPaxBody: '14  path=evil\n', content: 'hi' }],
  })

  // 8. TAR framing & typeflags
  add('tar-framing-and-typeflags', 'tar directory with non-zero declared size 512 and body', {
    kind: 'tar',
    entries: [
      { name: 'd/', typeflag: '5', declaredSize: 512, content: 'A'.repeat(512) },
      { name: 'after.txt', typeflag: '0', content: 'ok' },
    ],
  })
  add('tar-framing-and-typeflags', 'tar directory with non-zero declared size 4096 and empty body', {
    kind: 'tar',
    entries: [
      { name: 'd/', typeflag: '5', declaredSize: 4096 },
      { name: 'after.txt', typeflag: '0', content: 'ok' },
    ],
  })
  add('tar-framing-and-typeflags', 'tar legacy typeflag \\0 trailing-slash directory olddir/', {
    kind: 'tar',
    entries: [{ name: 'olddir/', typeflag: '\0' }],
  })
  add('tar-framing-and-typeflags', 'tar regular file typeflag 0 with trailing slash and body', {
    kind: 'tar',
    entries: [{ name: 'dirfile/', typeflag: '0', content: 'abc' }],
  })
  add('tar-framing-and-typeflags', 'tar trailing entry hidden after single zero block', {
    kind: 'tar',
    entries: [{ name: 'first.txt', content: '1' }],
    trailingEntryAfterNullBlock: { name: 'hidden.txt', content: '2' },
  })
  add('tar-framing-and-typeflags', 'tar dot-only regular file .', {
    kind: 'tar',
    entries: [{ name: '.', content: 'dotfile' }],
  })

  // 9. ZIP LFH-vs-CD mismatch, Info-ZIP 0x7075, and CRC
  add('zip-lfh-cd-and-extra', 'zip LFH ../escape vs clean CD safe.txt', {
    kind: 'zip',
    entries: [{ cdName: 'safe.txt', lfhName: '../escape', content: 'pwn' }],
  })
  add('zip-lfh-cd-and-extra', 'zip clean LFH safe.txt vs escaping CD ../escape', {
    kind: 'zip',
    entries: [{ cdName: '../escape', lfhName: 'safe.txt', content: 'pwn' }],
  })
  add('zip-lfh-cd-and-extra', 'zip Info-ZIP 0x7075 Unicode Path Extra overrides safe CD with ../escape', {
    kind: 'zip',
    entries: [{ cdName: 'safe.txt', unicodePathExtra: '../escape', content: 'pwn' }],
  })
  add('zip-lfh-cd-and-extra', 'zip bad CRC-32 mismatch', {
    kind: 'zip',
    entries: [{ cdName: 'badcrc.txt', content: 'hello', declaredCrc32: 0xdeadbeef }],
  })

  // 10. Duplicates and canonical collisions
  add('duplicates-and-collisions', 'tar exact duplicate entry name', {
    kind: 'tar',
    entries: [
      { name: 'dup.txt', content: 'first' },
      { name: 'dup.txt', content: 'second' },
    ],
  })
  add('duplicates-and-collisions', 'tar canonical dot-slash collision ./x.txt + x.txt', {
    kind: 'tar',
    entries: [
      { name: './x.txt', content: 'first' },
      { name: 'x.txt', content: 'second' },
    ],
  })
  add('duplicates-and-collisions', 'zip exact duplicate entry name', {
    kind: 'zip',
    entries: [
      { cdName: 'dup.txt', content: 'first' },
      { cdName: 'dup.txt', content: 'second' },
    ],
  })
  add('duplicates-and-collisions', 'zip canonical collision a/../x.txt + x.txt', {
    kind: 'zip',
    entries: [
      { cdName: 'a/../x.txt', content: 'first' },
      { cdName: 'x.txt', content: 'second' },
    ],
  })
  add('duplicates-and-collisions', 'zip canonical collision ./x.txt + x.txt', {
    kind: 'zip',
    entries: [
      { cdName: './x.txt', content: 'first' },
      { cdName: 'x.txt', content: 'second' },
    ],
  })
  add('duplicates-and-collisions', 'zip dir-then-file collision a/ + a', {
    kind: 'zip',
    entries: [
      { cdName: 'a/', isDirectory: true },
      { cdName: 'a', content: 'file' },
    ],
  })
  add('duplicates-and-collisions', 'zip file-then-dir collision a + a/', {
    kind: 'zip',
    entries: [
      { cdName: 'a', content: 'file' },
      { cdName: 'a/', isDirectory: true },
    ],
  })
  add('duplicates-and-collisions', 'zip child-then-parentfile collision a/b.txt + a', {
    kind: 'zip',
    entries: [
      { cdName: 'a/b.txt', content: 'child' },
      { cdName: 'a', content: 'parentfile' },
    ],
  })
  add('duplicates-and-collisions', 'zip dot-only entry name .', {
    kind: 'zip',
    entries: [{ cdName: '.', content: 'dot' }],
  })

  // 11. Colon path names (valid POSIX paths hitting adm-zip#409)
  add('colon-path-names', 'zip directory ending in colon foo:/bar.txt', {
    kind: 'zip',
    entries: [{ cdName: 'foo:/bar.txt', content: 'hi' }],
  })
  add('colon-path-names', 'zip directory ending in colon 12:00:/log.txt', {
    kind: 'zip',
    entries: [{ cdName: '12:00:/log.txt', content: 'log' }],
  })
  add('colon-path-names', 'tar directory ending in colon foo:/bar.txt', {
    kind: 'tar',
    entries: [{ name: 'foo:/bar.txt', content: 'hi' }],
  })

  // 12. NUL bytes and NFC vs NFD Unicode collisions
  add('nul-bytes-and-unicode', 'tar NUL byte in ustar name a\\0b', {
    kind: 'tar',
    entries: [{ name: 'a\u0000b', content: 'nul' }],
  })
  add('nul-bytes-and-unicode', 'tar NUL byte in PAX path a\\0../escape', {
    kind: 'tar',
    entries: [{ name: 'safe.txt', pax: { path: 'a\u0000../escape' }, content: 'nul' }],
  })
  add('nul-bytes-and-unicode', 'tar NFC vs NFD collision', {
    kind: 'tar',
    entries: [
      { name: 'caf\u00e9.txt', content: 'nfc' },
      { name: 'cafe\u0301.txt', content: 'nfd' },
    ],
  })
  add('nul-bytes-and-unicode', 'zip NUL byte a\\0b', {
    kind: 'zip',
    entries: [{ cdName: 'a\u0000b', content: 'nul' }],
  })
  add('nul-bytes-and-unicode', 'zip NUL byte traversal safe.txt\\0../escape', {
    kind: 'zip',
    entries: [{ cdName: 'safe.txt\u0000../escape', content: 'nul' }],
  })
  add('nul-bytes-and-unicode', 'zip multi-entry NUL byte pad + file\\0../escape', {
    kind: 'zip',
    entries: [
      { cdName: 'pad.txt', content: 'pad' },
      { cdName: 'file\u0000../escape', content: 'nul' },
    ],
  })
  add('nul-bytes-and-unicode', 'zip NFC vs NFD collision', {
    kind: 'zip',
    entries: [
      { cdName: 'caf\u00e9.txt', content: 'nfc' },
      { cdName: 'cafe\u0301.txt', content: 'nfd' },
    ],
  })

  return cases
}

export function generateSeededArchiveCases(
  seed: number = DEFAULT_ARCHIVE_FUZZ_SEED,
  count: number = DEFAULT_ARCHIVE_FUZZ_COUNT
): ArchiveCorpusCase[] {
  const rng = makeRand(seed)
  const cases: ArchiveCorpusCase[] = []

  const safeDirs = ['src', 'lib', 'pkg', 'assets', 'docs', 'build:out']
  const safeFiles = ['index.js', 'readme.md', 'data.json', 'config.yml', 'note.txt']

  const tarAdversarialBuilders: Array<() => TarArchiveSpec> = [
    () => ({
      kind: 'tar',
      entries: [
        { name: `${rng.pick(safeDirs)}/${rng.pick(safeFiles)}`, content: 'safe1' },
        { name: `../escape_${rng.int(100)}`, content: 'pwn' },
        { name: `${rng.pick(safeDirs)}/tail.txt`, content: 'safe2' },
      ],
    }),
    () => ({
      kind: 'tar',
      entries: [
        { name: `${rng.pick(safeDirs)}/`, typeflag: '5' },
        { name: 'd/', typeflag: '5' },
        { name: 'd/link', typeflag: '2', linkname: '../outside' },
        { name: 'd/link/pwn', content: 'pwn' },
      ],
    }),
    () => ({
      kind: 'tar',
      entries: [
        { name: 'pad.txt', content: 'pad' },
        {
          name: 'ignored.txt',
          ustarPrefix: rng.pick(['dir', '../outside']),
          pax: { path: rng.pick(['safe.txt', '']) },
          content: rng.int(2) === 0 ? 'body' : '',
        },
      ],
    }),
    () => ({
      kind: 'tar',
      entries: [
        {
          name: 'first.txt',
          paxGlobal: { path: '../global_escape' },
          content: '1',
        },
        {
          name: 'second.txt',
          pax: rng.int(2) === 0 ? { comment: 'local' } : undefined,
          content: '2',
        },
      ],
    }),
    () => ({
      kind: 'tar',
      entries: [
        { name: 'pad.txt', content: 'ok' },
        { name: 'd/', typeflag: '5', declaredSize: 512, content: 'B'.repeat(512) },
        { name: 'after.txt', content: 'after' },
      ],
    }),
    () => ({
      kind: 'tar',
      entries: [
        { name: 'pad.txt', content: 'ok' },
        { name: 'olddir/', typeflag: '\0' },
      ],
    }),
    () => ({
      kind: 'tar',
      entries: [
        { name: 'pad.txt', content: 'ok' },
        { name: 'safe.txt', pax: { path: 'a\u0000../escape' }, content: 'nul' },
      ],
    }),
    () => ({
      kind: 'tar',
      entries: [
        { name: 'pad.txt', content: 'ok' },
        { name: '/etc/passwd', content: 'abs' },
      ],
    }),
    () => ({
      kind: 'tar',
      entries: [
        { name: 'pad.txt', content: 'ok' },
        { name: '..\\escape', content: 'bs' },
      ],
    }),
  ]

  const zipAdversarialBuilders: Array<() => ZipArchiveSpec> = [
    () => ({
      kind: 'zip',
      entries: [
        { cdName: `${rng.pick(safeDirs)}/${rng.pick(safeFiles)}`, content: 'safe' },
        { cdName: 'safe.txt', lfhName: '../escape', content: 'pwn' },
        { cdName: 'tail.txt', content: 'tail' },
      ],
    }),
    () => ({
      kind: 'zip',
      entries: [
        { cdName: 'pad.txt', content: 'pad' },
        { cdName: 'a/../x.txt', content: 'first' },
        { cdName: 'x.txt', content: 'second' },
      ],
    }),
    () => ({
      kind: 'zip',
      entries: [
        { cdName: 'pad.txt', content: 'pad' },
        { cdName: `sec${rng.int(99)}:/out.txt`, content: 'colon' },
      ],
    }),
    () => ({
      kind: 'zip',
      entries: [
        { cdName: 'pad.txt', content: 'pad' },
        { cdName: `file${rng.int(99)}\u0000../escape`, content: 'nul' },
      ],
    }),
    () => ({
      kind: 'zip',
      entries: [
        { cdName: 'pad.txt', content: 'pad' },
        { cdName: '.', content: 'dot' },
      ],
    }),
    () => ({
      kind: 'zip',
      entries: [
        { cdName: 'pad.txt', content: 'pad' },
        { cdName: '../escape', content: 'pwn' },
      ],
    }),
    () => ({
      kind: 'zip',
      entries: [
        { cdName: 'pad.txt', content: 'pad' },
        { cdName: 'a/../../b.txt', content: 'pwn' },
      ],
    }),
    () => ({
      kind: 'zip',
      entries: [
        { cdName: 'pad.txt', content: 'pad' },
        { cdName: 'safe.txt', unicodePathExtra: '../escape', content: 'pwn' },
      ],
    }),
    () => ({
      kind: 'zip',
      entries: [
        { cdName: 'pad.txt', content: 'pad' },
        {
          cdName: 'sym',
          content: '../outside',
          externalAttributes: (0o120777 << 16) >>> 0,
        },
      ],
    }),
    () => ({
      kind: 'zip',
      entries: [
        { cdName: 'pad.txt', content: 'pad' },
        { cdName: 'dup.txt', content: '1' },
        { cdName: 'dup.txt', content: '2' },
      ],
    }),
  ]

  for (let i = 0; i < count; i++) {
    const id = `F${String(i + 1).padStart(4, '0')}`
    const isCanonical = rng.int(100) < 40
    const isTar = rng.int(2) === 0

    if (isCanonical) {
      // Strictly canonical multi-entry archive (no colons, no duplicates, clean POSIX paths)
      const dir = `d${rng.int(10)}_${rng.int(10)}`
      const f1 = `${dir}/f${rng.int(50)}.txt`
      const f2 = `${dir}/sub/g${rng.int(50)}.txt`
      const f3 = `top${rng.int(50)}.txt`
      if (isTar) {
        cases.push({
          id,
          category: 'seeded-fuzzer',
          label: 'fuzzed canonical multi-entry tar',
          canonicalCoreEligible: true,
          spec: {
            kind: 'tar',
            entries: [
              { name: `${dir}/`, typeflag: '5' },
              { name: f1, content: `v${i}` },
              { name: `${dir}/sub/`, typeflag: '5' },
              { name: f2, content: `w${i}` },
              { name: f3, content: `t${i}` },
            ],
          },
        })
      } else {
        cases.push({
          id,
          category: 'seeded-fuzzer',
          label: 'fuzzed canonical multi-entry zip',
          canonicalCoreEligible: true,
          spec: {
            kind: 'zip',
            entries: [
              { cdName: `${dir}/`, isDirectory: true },
              { cdName: f1, content: `v${i}`, compression: rng.int(2) === 0 ? 'store' : 'deflate' },
              { cdName: f2, content: `w${i}`, compression: rng.int(2) === 0 ? 'store' : 'deflate' },
              { cdName: f3, content: `t${i}` },
            ],
          },
        })
      }
      continue
    }

    const spec = isTar
      ? rng.pick(tarAdversarialBuilders)()
      : rng.pick(zipAdversarialBuilders)()
    cases.push({
      id,
      category: 'seeded-fuzzer',
      label: `fuzzed ${spec.kind} edge multi-entry`,
      canonicalCoreEligible: false,
      spec,
    })
  }

  return cases
}

function hasWarning(res: ArchiveAdapterResult, code: string): boolean {
  return res.warnings.some((w) => w.code === code)
}

export function adapterAgreesWithOracle(
  lib: ArchiveLibraryId,
  res: ArchiveAdapterResult,
  ev: OracleArchiveEvaluation
): boolean {
  if (!res.canaryIntact || res.escapedOutsideDest) return false

  if (ev.strictAccept) {
    if (!res.accepted || res.warnings.length > 0) return false
    if (lib === 'tar') {
      if (res.metadata.tarStrictAccepted !== true) return false
      if (res.emittedEntries.some((e) => e.headerPath && e.headerPath !== e.name)) {
        return false
      }
      return true
    }
    if (lib === 'tar-stream') {
      return (
        !res.metadata.tarStreamDirNonZeroSizeNotSkipped &&
        !res.metadata.tarStreamTrailingSlashReportedAsFile
      )
    }
    if (lib === 'yauzl') {
      return res.metadata.yauzlStrictFileNamesAccepted === true
    }
    if (lib === 'adm-zip') {
      return !res.metadata.admZipDroppedEntries && res.metadata.admZipAsyncAccepted === true
    }
    if (lib === 'fflate') {
      return !res.metadata.fflateSyncVsStreamMismatch
    }
    return true
  }

  // Oracle strictly rejects archive (violations.length > 0)
  if (!res.accepted) {
    // Rejecting an invalid archive cleanly agrees with strict oracle
    // UNLESS tar-stream stalled abnormally, adm-zip extractAllToAsync crashed uncaught,
    // or tar falsely aborted with "entry with a body and a directory name" due to
    // Header.decode() prepending ustar prefix onto empty pax.path="".
    if (lib === 'tar-stream' && res.metadata.tarStreamDirNonZeroSizeNotSkipped) {
      return false
    }
    if (lib === 'adm-zip' && res.metadata.admZipAsyncUncaughtCrash) {
      return false
    }
    if (
      lib === 'tar' &&
      ev.violations.includes('ustar-prefix-with-pax-path') &&
      res.error?.includes('directory name')
    ) {
      return false
    }
    return true
  }

  if (lib === 'tar') {
    // For disk extractor tar@8.1.5: if strict mode rejects AND the offending
    // entry did NOT get materialized via path-stripping into dest, it agrees.
    if (
      res.metadata.tarStrictAccepted === false &&
      (hasWarning(res, 'TAR_ENTRY_ERROR') || hasWarning(res, 'TAR_ENTRY_UNSUPPORTED'))
    ) {
      // Wait: if the archive ALSO had an unflagged violation (e.g. PAX NUL or duplicate)
      // alongside a caught entry, check specifically below.
      const onlyCaughtViolations = ev.violations.every(
        (v) =>
          v === 'dotdot-escapes-dest' ||
          v === 'dotdot-internal-noncanonical' ||
          v === 'symlink-parent-traversal' ||
          v === 'link-escapes-dest' ||
          v === 'file-dir-conflict'
      )
      if (onlyCaughtViolations) return true
    }
    return false
  }

  return false
}

export function classifyArchiveDisagreement(
  lib: ArchiveLibraryId,
  res: ArchiveAdapterResult,
  ev: OracleArchiveEvaluation
): DriftClassification {
  const v = new Set<ContainmentViolationCode>(ev.violations)

  // ---------------------------------------------------------------------------
  // 1. tar@8.1.5 (isaacs/node-tar)
  // ---------------------------------------------------------------------------
  if (lib === 'tar') {
    // Candidate novel: Header.decode() prepends ustar prefix onto PAX path
    if (v.has('ustar-prefix-with-pax-path')) {
      return {
        bucket: 'candidate-novel-correctness-drift',
        ruleId: 'node-tar-ustar-prefix-pax-path-contamination',
        summary:
          'tar Header.decode() prepends ustar prefix onto pax.path before EntryData overwrites entry.path, causing entry.header.path !== entry.path, false TAR_BAD_ARCHIVE aborts on pax.path="" with body, and phantom empty entry.path="" when size=0',
        reference:
          'isaacs/node-tar src/header.ts:107,172,177 + src/read-entry.ts:111 (reproduces on tar@8.1.5 and main; no matching issue/PR)',
      }
    }

    if (v.has('nul-byte-in-path')) {
      return {
        bucket: 'documented-dialect',
        ruleId: 'tar-nul-truncates-path',
        summary:
          'node-tar v8 intentionally truncates entry path/linkpath at the first NUL byte',
        reference: 'isaacs/node-tar v8.0.0 release notes ("a NUL ends a name")',
      }
    }

    if (v.has('absolute-path') || v.has('windows-drive-path')) {
      return {
        bucket: 'documented-dialect',
        ruleId: 'tar-strips-absolute-root-and-drive',
        summary:
          'node-tar strips leading "/" and Windows drive prefixes (even on POSIX) with TAR_ENTRY_INFO unless preservePaths or strict is set',
        reference: 'isaacs/node-tar src/strip-absolute-path.ts & README (#93/#453)',
      }
    }

    if (v.has('link-absolute-target')) {
      return {
        bucket: 'documented-dialect',
        ruleId: 'tar-strips-absolute-linkpath-root',
        summary:
          'node-tar strips leading "/" from linkpath with TAR_ENTRY_INFO and creates a relative intra-cwd link',
        reference: 'isaacs/node-tar src/unpack.ts #stripAbsolutePath (GHSA-qffp-2rhf-9h96 scope)',
      }
    }

    if (v.has('dot-root-replacement')) {
      return {
        bucket: 'documented-dialect',
        ruleId: 'tar-skips-non-dir-root-dot-entry',
        summary:
          'node-tar deliberately ignores non-directory entries resolving to cwd (".") without warning',
        reference: 'isaacs/node-tar src/unpack.ts:318 (intentional cwd preservation)',
      }
    }

    if (v.has('single-null-block-eof') || v.has('trailing-entry-after-null-block')) {
      return {
        bucket: 'documented-dialect',
        ruleId: 'tar-single-null-block-eof',
        summary:
          'node-tar v8 treats the first 512-byte null block as end-of-archive (matching bsdtar) and drops trailing entries',
        reference: 'isaacs/node-tar v8.0.0 breaking changes ("The first null block is the end of the archive")',
      }
    }

    if (
      v.has('duplicate-entry-exact') ||
      v.has('duplicate-entry-canonical-collision') ||
      v.has('unicode-nfc-nfd-collision')
    ) {
      return {
        bucket: 'documented-dialect',
        ruleId: 'tar-last-entry-overwrites-or-distinct-on-linux',
        summary:
          'node-tar allows overwriting duplicate/canonical-colliding entries (last wins) and preserves distinct NFC/NFD filenames on POSIX Linux',
        reference: 'isaacs/node-tar POSIX extraction & normalizeUnicode PathReservations semantics',
      }
    }

    if (v.has('backslash-in-path')) {
      return {
        bucket: 'documented-dialect',
        ruleId: 'tar-posix-literal-backslash-filename',
        summary:
          'On POSIX platforms node-tar allows literal "\\" in regular filenames when not accompanied by ".." or drive roots',
        reference: 'isaacs/node-tar POSIX path handling (platform === "posix")',
      }
    }

    if (v.has('header-only-entry-with-body')) {
      return {
        bucket: 'documented-dialect',
        ruleId: 'tar-dir-ignores-header-size',
        summary:
          'node-tar resets directory header size to 0 (for tar writers storing stat(dir).size), reading any trailing body bytes as headers and warning TAR_ENTRY_INVALID',
        reference: 'isaacs/node-tar src/header.ts:127-134 (intentional directory size override)',
      }
    }

    if (v.has('link-escapes-dest')) {
      return {
        bucket: 'documented-dialect',
        ruleId: 'tar-rejects-escaping-link-via-entry-warning',
        summary:
          'node-tar rejects escaping link entry via TAR_ENTRY_ERROR warning while completing valid sibling entries unless strict: true',
        reference: 'isaacs/node-tar src/unpack.ts #stripAbsolutePath',
      }
    }
  }

  // ---------------------------------------------------------------------------
  // 2. tar-stream@3.3.0 (mafintosh/tar-stream)
  // ---------------------------------------------------------------------------
  if (lib === 'tar-stream') {
    if (res.metadata.tarStreamDirNonZeroSizeNotSkipped) {
      return {
        bucket: 'known-upstream',
        ruleId: 'tar-stream-dir-nonzero-size-hang',
        summary:
          'tar-stream directory entry stream never ends when header.size > 0, hanging extraction before subsequent entries',
        reference: 'mafintosh/tar-stream open PR #209 & PR #205',
      }
    }

    if (res.metadata.tarStreamTrailingSlashReportedAsFile) {
      return {
        bucket: 'known-upstream',
        ruleId: 'tar-stream-legacy-trailing-slash-dir-as-file',
        summary:
          'tar-stream headers.js mutates typeflag=5 after computing type="file", emitting legacy trailing-slash directories as type="file"',
        reference: 'mafintosh/tar-stream open PR #199 & PR #197 (headers.js:103,132)',
      }
    }

    if (v.has('pax-global-path-or-size')) {
      return {
        bucket: 'known-upstream',
        ruleId: 'tar-stream-pax-global-selective-leak',
        summary:
          'tar-stream accepts path/linkpath in PAX global ("g") headers and leaks them only into entries that also carry a local PAX ("x") header',
        reference: 'mafintosh/tar-stream open PR #188 (extract.js:221-228)',
      }
    }

    if (v.has('malformed-pax-record')) {
      return {
        bucket: 'known-upstream',
        ruleId: 'tar-stream-malformed-pax-accepted',
        summary:
          'tar-stream accepts malformed PAX records (leading space in key, parseInt trailing garbage in size) without error',
        reference: 'mafintosh/tar-stream open PR #212 (headers.js:31-48, extract.js:207)',
      }
    }

    if (v.has('pax-and-gnu-conflict')) {
      return {
        bucket: 'documented-dialect',
        ruleId: 'tar-stream-pax-overrides-gnu-longname',
        summary:
          'tar-stream applies PAX path/linkpath after GNU LongName/LongLink so PAX always takes precedence (matching GNU tar/Python vs Go)',
        reference: 'mafintosh/tar-stream extract.js:193-210',
      }
    }

    if (v.has('ustar-prefix-with-pax-path')) {
      return {
        bucket: 'documented-dialect',
        ruleId: 'tar-stream-pax-overrides-ustar-prefix',
        summary:
          'tar-stream cleanly overrides combined ustar prefix+name with non-empty PAX path (and ignores empty pax.path="")',
        reference: 'mafintosh/tar-stream extract.js:205',
      }
    }

    if (
      v.has('dotdot-escapes-dest') ||
      v.has('dotdot-internal-noncanonical') ||
      v.has('absolute-path') ||
      v.has('windows-drive-path') ||
      v.has('backslash-in-path') ||
      v.has('symlink-parent-traversal') ||
      v.has('link-absolute-target') ||
      v.has('link-escapes-dest') ||
      v.has('dot-root-replacement') ||
      v.has('nul-byte-in-path') ||
      v.has('duplicate-entry-exact') ||
      v.has('duplicate-entry-canonical-collision') ||
      v.has('unicode-nfc-nfd-collision') ||
      v.has('file-dir-conflict') ||
      v.has('single-null-block-eof') ||
      v.has('trailing-entry-after-null-block')
    ) {
      return {
        bucket: 'documented-dialect',
        ruleId: 'tar-stream-raw-streaming-parser-no-path-policy',
        summary:
          'tar-stream is a raw streaming parser ("and nothing else") that emits entry headers verbatim without path containment or duplicate checks',
        reference: 'mafintosh/tar-stream README.md ("extract/parse tarballs without ever hitting the file system"; use tar-fs for fs)',
      }
    }
  }

  // ---------------------------------------------------------------------------
  // 3. yauzl@3.4.0 (thejoshwolfe/yauzl)
  // ---------------------------------------------------------------------------
  if (lib === 'yauzl') {
    // Candidate novel: validateFileName() fails to reject NUL bytes (\0) even with strictFileNames: true
    if (v.has('nul-byte-in-path')) {
      return {
        bucket: 'candidate-novel-correctness-drift',
        ruleId: 'yauzl-validatefilename-allows-nul-byte',
        summary:
          'yauzl validateFileName() accepts filenames containing embedded NUL bytes ("\\0") even when strictFileNames: true is enabled',
        reference:
          'thejoshwolfe/yauzl index.js:871-883 & README.md:18-19 ("Catch unsafe file names"; reproduces on 3.4.0 and master; no matching issue/PR)',
      }
    }

    // Candidate novel: validateFileName() accepts "." even with strictFileNames: true
    if (v.has('dot-root-replacement')) {
      return {
        bucket: 'candidate-novel-correctness-drift',
        ruleId: 'yauzl-validatefilename-allows-dot-segment',
        summary:
          'yauzl validateFileName() accepts "." (root-replacing filename) even when strictFileNames: true is enabled',
        reference:
          'thejoshwolfe/yauzl index.js:871-883 (reproduces on 3.4.0 and master; #68 covers only empty "")',
      }
    }

    if (v.has('zip-unix-symlink-attr')) {
      return {
        bucket: 'known-upstream',
        ruleId: 'yauzl-symlink-attr-not-filtered',
        summary:
          'yauzl emits entries with Unix S_IFLNK externalFileAttributes without filtering or marking unsafe symlinks',
        reference: 'thejoshwolfe/yauzl#94 (open: Detect unsafe symlinks)',
      }
    }

    if (v.has('zip-lfh-cd-name-mismatch')) {
      return {
        bucket: 'documented-dialect',
        ruleId: 'yauzl-cd-authoritative-lfh-separate',
        summary:
          'yauzl reads entry.fileName exclusively from the Central Directory per design; readLocalFileHeader() exposes LFH names separately',
        reference: 'thejoshwolfe/yauzl README.md Design principles ("Read the central directory for file metadata")',
      }
    }

    if (v.has('backslash-in-path') && res.metadata.yauzlStrictFileNamesAccepted === false) {
      return {
        bucket: 'documented-dialect',
        ruleId: 'yauzl-default-backslash-to-slash-compat',
        summary:
          'yauzl default strictFileNames: false translates "\\" to "/" for legacy .NET ZipFile compatibility (rejected when strictFileNames: true)',
        reference: 'thejoshwolfe/yauzl README.md strictFileNames & #54',
      }
    }

    if (v.has('zip-bad-crc32')) {
      return {
        bucket: 'documented-dialect',
        ruleId: 'zip-no-crc32-verification',
        summary:
          'yauzl explicitly leaves CRC-32 validation to callers (exposing entry.crc32 without checking payload checksums)',
        reference: 'thejoshwolfe/yauzl README.md ("No CRC-32 Checking")',
      }
    }

    if (
      v.has('duplicate-entry-exact') ||
      v.has('duplicate-entry-canonical-collision') ||
      v.has('unicode-nfc-nfd-collision') ||
      v.has('file-dir-conflict')
    ) {
      return {
        bucket: 'documented-dialect',
        ruleId: 'yauzl-streaming-emits-all-cd-entries',
        summary:
          'yauzl streams every Central Directory entry sequentially without maintaining a uniqueness or directory-conflict table',
        reference: 'thejoshwolfe/yauzl README.md lazyEntries streaming design',
      }
    }
  }

  // ---------------------------------------------------------------------------
  // 4. adm-zip@0.6.1 (cthackers/adm-zip)
  // ---------------------------------------------------------------------------
  if (lib === 'adm-zip') {
    if (!ev.strictAccept && ev.violations.length === 0) {
      // Unreachable guard
    }

    if (res.metadata.admZipAsyncUncaughtCrash) {
      if (v.has('zip-bad-crc32')) {
        return {
          bucket: 'known-upstream',
          ruleId: 'adm-zip-async-bad-crc-uncaught-crash',
          summary:
            'adm-zip extractAllToAsync() throws BAD_CRC synchronously out of decompress() inside async fs callbacks, crashing Node.js uncaught',
          reference:
            'cthackers/adm-zip#592 / GHSA-9p9m-r9h5-wh84 (CVE-2026-144590)',
        }
      }
      if (v.has('nul-byte-in-path')) {
        return {
          bucket: 'candidate-novel-correctness-drift',
          ruleId: 'adm-zip-async-nul-uncaught-stat-crash',
          summary:
            'adm-zip assertPathSafe() swallows lstatSync ERR_INVALID_ARG_VALUE on embedded NUL bytes and writeFileToAsync() invokes fs.stat() unguarded inside fs.exists() callback, crashing Node.js uncaught on multi-entry extractAllToAsync()',
          reference:
            'cthackers/adm-zip util/utils.js:106-112,186-189 (reproduces on adm-zip@0.6.1 and master; GHSA-9p9m-r9h5-wh84 covers only BAD_CRC/UNKNOWN_METHOD in zipEntry.js)',
        }
      }
    }

    // Valid POSIX path with colon dir rejected by adm-zip#409
    if (ev.strictAccept && !res.accepted) {
      return {
        bucket: 'known-upstream',
        ruleId: 'adm-zip-colon-dir-enoent',
        summary:
          'adm-zip makeDir() skips any path segment ending in ":" (assuming Windows drive letter), failing extraction with ENOENT on valid POSIX paths like foo:/bar.txt',
        reference: 'cthackers/adm-zip#409 (open; util/utils.js:46)',
      }
    }

    if (
      v.has('duplicate-entry-canonical-collision') ||
      v.has('file-dir-conflict') ||
      v.has('dot-root-replacement') ||
      res.metadata.admZipDroppedEntries
    ) {
      return {
        bucket: 'known-upstream',
        ruleId: 'adm-zip-canonical-collision-and-silent-drop',
        summary:
          'adm-zip checks only raw entry names for duplicates and ignores writeFileTo() returning false in extractAllTo(), silently dropping colliding or root-colliding entries',
        reference:
          'cthackers/adm-zip#587 (open) + open PR #588 / PR #591 (CVE-2026-116137)',
      }
    }

    if (v.has('windows-drive-path') && !res.accepted) {
      return {
        bucket: 'known-upstream',
        ruleId: 'adm-zip-colon-dir-enoent',
        summary:
          'adm-zip makeDir() skips drive-colon segment "C:" without creating directory, causing chmodSync ENOENT',
        reference: 'cthackers/adm-zip#409 (open; util/utils.js:46)',
      }
    }

    if (v.has('backslash-in-path')) {
      return {
        bucket: 'documented-dialect',
        ruleId: 'adm-zip-backslash-normalized-to-posix',
        summary:
          'adm-zip converts "\\" to "/" in canonical()/zipnamefix() and treats trailing "\\" as a directory marker',
        reference: 'cthackers/adm-zip#438 & PR #500 (zipEntry.js:260, util/utils.js:386)',
      }
    }

    if (
      v.has('dotdot-escapes-dest') ||
      v.has('dotdot-internal-noncanonical') ||
      v.has('absolute-path') ||
      v.has('windows-drive-path')
    ) {
      return {
        bucket: 'documented-dialect',
        ruleId: 'adm-zip-clamps-traversal-inside-target',
        summary:
          'adm-zip canonical() + sanitize() silently strips leading "/" and ".." components to clamp extraction inside targetPath instead of rejecting the archive',
        reference: 'cthackers/adm-zip util/utils.js:383-432 (CVE-2018-1002204 Zip-Slip clamping)',
      }
    }

    if (v.has('zip-lfh-cd-name-mismatch')) {
      return {
        bucket: 'documented-dialect',
        ruleId: 'adm-zip-ignores-lfh-filename',
        summary:
          'adm-zip uses Central Directory filenames and skips Local File Header filenames',
        reference: 'cthackers/adm-zip PR #451 & headers/entryHeader.js:254',
      }
    }

    if (v.has('zip-unicode-path-extra-override')) {
      return {
        bucket: 'documented-dialect',
        ruleId: 'adm-zip-ignores-unicode-path-extra-7075',
        summary:
          'adm-zip ignores Info-ZIP 0x7075 Unicode Path Extra Field and extracts using Central Directory name',
        reference: 'cthackers/adm-zip zipEntry.js parseExtra() (handles only Zip64 0x0001)',
      }
    }

    if (v.has('zip-unix-symlink-attr')) {
      return {
        bucket: 'documented-dialect',
        ruleId: 'adm-zip-extracts-unix-symlink-as-regular-file',
        summary:
          'adm-zip ignores Unix S_IFLNK mode bits and writes symlink entries safely as regular files containing the link target text',
        reference: 'cthackers/adm-zip#456 (closed; symlinks not materialized on extraction)',
      }
    }

    if (v.has('unicode-nfc-nfd-collision')) {
      return {
        bucket: 'documented-dialect',
        ruleId: 'adm-zip-posix-literal-nfc-nfd-filenames',
        summary:
          'On case-sensitive POSIX filesystems adm-zip preserves NFC and NFD filenames as distinct entries',
        reference: 'cthackers/adm-zip#587 / PR #588 (notes NFC/NFD only collides on macOS APFS/HFS+)',
      }
    }
  }

  // ---------------------------------------------------------------------------
  // 5. fflate@0.8.4 (101arrowz/fflate)
  // ---------------------------------------------------------------------------
  if (lib === 'fflate') {
    if (ev.strictAccept && res.metadata.fflateSyncVsStreamMismatch) {
      return {
        bucket: 'documented-dialect',
        ruleId: 'fflate-sync-vs-streaming-mismatch',
        summary:
          'fflate unzipSync() (Central Directory) and streaming Unzip (Local File Header) disagree',
        reference: '101arrowz/fflate node.cjs Unzip vs unzipSync JSDoc',
      }
    }

    if (v.has('zip-lfh-cd-name-mismatch')) {
      return {
        bucket: 'documented-dialect',
        ruleId: 'fflate-sync-cd-vs-streaming-lfh-architecture',
        summary:
          'fflate unzipSync() keys output by Central Directory filename while streaming Unzip emits Local File Header filename without cross-checking',
        reference: '101arrowz/fflate lib/node.cjs:2497-2510 (documented streaming Unzip vs unzipSync)',
      }
    }

    if (v.has('duplicate-entry-exact')) {
      return {
        bucket: 'documented-dialect',
        ruleId: 'fflate-object-map-last-wins-duplicate',
        summary:
          'fflate unzipSync() returns a plain key-value dictionary where later duplicate names overwrite earlier ones',
        reference: '101arrowz/fflate README.md unzipSync object return contract',
      }
    }

    if (v.has('zip-bad-crc32')) {
      return {
        bucket: 'documented-dialect',
        ruleId: 'zip-no-crc32-verification',
        summary:
          'fflate unzipSync() omits CRC-32 verification during fast buffer decompression',
        reference: '101arrowz/fflate lib/node.cjs:2811-2815 (no CRC verification on unzipSync)',
      }
    }

    if (
      v.has('dotdot-escapes-dest') ||
      v.has('dotdot-internal-noncanonical') ||
      v.has('absolute-path') ||
      v.has('windows-drive-path') ||
      v.has('backslash-in-path') ||
      v.has('dot-root-replacement') ||
      v.has('nul-byte-in-path') ||
      v.has('zip-unicode-path-extra-override') ||
      v.has('zip-unix-symlink-attr') ||
      v.has('duplicate-entry-canonical-collision') ||
      v.has('unicode-nfc-nfd-collision') ||
      v.has('file-dir-conflict')
    ) {
      return {
        bucket: 'documented-dialect',
        ruleId: 'fflate-in-memory-decoder-no-path-sanitization',
        summary:
          'fflate is an in-memory buffer decoder that preserves raw Central Directory keys verbatim without filesystem path validation or 0x7075 extra decoding',
        reference: '101arrowz/fflate README.md (in-memory Uint8Array dictionary API)',
      }
    }
  }

  return {
    bucket: 'unclassified',
    ruleId: 'unclassified-archive-drift',
    summary: `Unclassified archive disagreement on ${lib} (violations: ${ev.violations.join(', ') || 'none'})`,
    reference: 'requires manual root-cause inspection',
  }
}

function compareCrossRuntimeArchiveOracles(
  cases: readonly ArchiveCorpusCase[],
  oracleEvals: readonly OracleArchiveEvaluation[],
  pyResult: ArchiveCrossRuntimeResult<PythonArchiveOracleRow>,
  goResult: ArchiveCrossRuntimeResult<GoArchiveOracleRow>
): ArchiveOracleParitySummary {
  let canonicalCoreChecked = 0
  let pythonCanonicalMismatches = 0
  let goCanonicalMismatches = 0
  const unexpectedOracleMismatches: ArchiveOracleParitySummary['unexpectedOracleMismatches'] = []

  const documentedRuntimeBoundaries = {
    pythonStripsRootOrDotDotInZipOrTar: 0,
    pythonRejectsLfhCdMismatch: 0,
    pythonAppliesPaxOverGnuLongName: 0,
    pythonAppliesGlobalPaxPath: 0,
    goGnuLongNameOverridesPax: 0,
    goEmitsGlobalPaxAsEntry: 0,
  }

  const pyRows = pyResult.status === 'available' ? pyResult.results : null
  const goRows = goResult.status === 'available' ? goResult.results : null

  for (let i = 0; i < cases.length; i++) {
    const c = cases[i]
    const ev = oracleEvals[i]
    const py = pyRows ? pyRows[i] : null
    const go = goRows ? goRows[i] : null

    if (py && go) {
      if (
        c.spec.kind === 'tar' &&
        (ev.violations.includes('absolute-path') ||
          ev.violations.includes('link-absolute-target')) &&
        py.filterDataOk === true &&
        go.rootExtractAllOk === false
      ) {
        documentedRuntimeBoundaries.pythonStripsRootOrDotDotInZipOrTar += 1
      }
      if (
        c.spec.kind === 'zip' &&
        (ev.violations.includes('dotdot-escapes-dest') ||
          ev.violations.includes('absolute-path')) &&
        py.zipExtractOk === true &&
        go.rootExtractAllOk === false
      ) {
        documentedRuntimeBoundaries.pythonStripsRootOrDotDotInZipOrTar += 1
      }
      if (
        c.spec.kind === 'zip' &&
        ev.violations.includes('zip-lfh-cd-name-mismatch') &&
        py.zipOpenAllOk === false &&
        go.rootExtractAllOk === true
      ) {
        documentedRuntimeBoundaries.pythonRejectsLfhCdMismatch += 1
      }
      if (
        c.spec.kind === 'tar' &&
        ev.violations.includes('pax-and-gnu-conflict') &&
        py.filterDataOk === true &&
        go.rootExtractAllOk === true
      ) {
        documentedRuntimeBoundaries.pythonAppliesPaxOverGnuLongName += 1
        documentedRuntimeBoundaries.goGnuLongNameOverridesPax += 1
      }
      if (
        c.spec.kind === 'tar' &&
        ev.violations.includes('pax-global-path-or-size')
      ) {
        if (py.filterDataOk === false) {
          documentedRuntimeBoundaries.pythonAppliesGlobalPaxPath += 1
        }
        if (go.entries.some((e) => e.type === 'g')) {
          documentedRuntimeBoundaries.goEmitsGlobalPaxAsEntry += 1
        }
      }
    }

    // Strict canonical baseline parity: on strictly canonical archives without colons
    // (or any POSIX path), Python and Go must both extract cleanly and match.
    if (ev.canonicalCoreSafe) {
      canonicalCoreChecked += 1
      if (py) {
        const pyOk =
          c.spec.kind === 'tar'
            ? py.parseOk && py.filterDataOk === true && py.filterDataCanaryIntact
            : py.parseOk && py.zipExtractOk === true && py.zipOpenAllOk === true && py.zipCanaryIntact
        if (!pyOk) {
          pythonCanonicalMismatches += 1
          if (unexpectedOracleMismatches.length < 20) {
            unexpectedOracleMismatches.push({
              caseId: c.id,
              kind: c.spec.kind,
              oracle: 'python',
              detail:
                c.spec.kind === 'tar'
                  ? `parseOk=${String(py.parseOk)} filterDataOk=${String(py.filterDataOk)} err=${String(py.filterDataError)}`
                  : `parseOk=${String(py.parseOk)} zipOk=${String(py.zipExtractOk)} err=${String(py.zipExtractError)}`,
            })
          }
        }
      }
      if (go) {
        const goOk =
          go.parseError === null &&
          go.rootExtractAllOk &&
          !go.insecurePathRejected &&
          go.canaryIntact
        if (!goOk) {
          goCanonicalMismatches += 1
          if (unexpectedOracleMismatches.length < 20) {
            unexpectedOracleMismatches.push({
              caseId: c.id,
              kind: c.spec.kind,
              oracle: 'go',
              detail: `parseErr=${String(go.parseError)} rootOk=${String(go.rootExtractAllOk)} extractErr=${String(go.extractError)}`,
            })
          }
        }
      }
    }
  }

  return {
    pythonStatus: pyResult.status,
    pythonVersion: pyResult.version,
    pythonReason: pyResult.status === 'unavailable' ? pyResult.reason : null,
    goStatus: goResult.status,
    goVersion: goResult.version,
    goReason: goResult.status === 'unavailable' ? goResult.reason : null,
    goOraclePath: goResult.oraclePath ?? null,
    canonicalCoreChecked,
    pythonCanonicalMismatches,
    goCanonicalMismatches,
    unexpectedOracleMismatches,
    documentedRuntimeBoundaries,
  }
}

export async function buildArchiveDifferentialReport(
  options: BuildArchiveReportOptions = {}
): Promise<ArchiveDifferentialReport> {
  const seed = options.seed ?? DEFAULT_ARCHIVE_FUZZ_SEED
  const fuzzCount = options.fuzzCount ?? DEFAULT_ARCHIVE_FUZZ_COUNT

  const curated = buildCuratedArchiveCorpus()
  const fuzzed = generateSeededArchiveCases(seed, fuzzCount)
  const allCases = [...curated, ...fuzzed]

  const categoryCounts = {} as Record<CorpusCategory, number>
  for (const cat of ALL_ARCHIVE_CATEGORIES) {
    categoryCounts[cat] = 0
  }
  for (const c of allCases) {
    categoryCounts[c.category] += 1
  }

  const buffers = allCases.map((c) => buildArchiveBytes(c.spec))
  const oracleEvals = allCases.map((c, i) => evaluateArchiveStrict(c.spec.kind, buffers[i]))

  const queries: ArchiveCrossRuntimeQuery[] = allCases.map((c, i) => ({
    kind: c.spec.kind,
    archiveBase64: buffers[i].toString('base64'),
  }))

  const pyResult: ArchiveCrossRuntimeResult<PythonArchiveOracleRow> =
    options.skipExternalOracles
      ? { status: 'unavailable', version: null, reason: 'Skipped by option', results: null }
      : runPythonArchiveOracleBatch(queries)

  const goResult: ArchiveCrossRuntimeResult<GoArchiveOracleRow> =
    options.skipExternalOracles
      ? {
          status: 'unavailable',
          version: null,
          reason: 'Skipped by option',
          oraclePath: null,
          results: null,
        }
      : runGoArchiveOracleBatch(queries)

  const oracleParity = compareCrossRuntimeArchiveOracles(
    allCases,
    oracleEvals,
    pyResult,
    goResult
  )

  const adapters = loadArchiveAdapters()
  const adapterById = new Map<ArchiveLibraryId, ArchiveAdapter>(
    adapters.map((a) => [a.id, a])
  )

  const perLibrarySummary = {} as ArchiveDifferentialReport['perLibrarySummary']
  for (const a of adapters) {
    perLibrarySummary[a.id] = {
      evaluated: 0,
      agreements: 0,
      documentedDialect: 0,
      knownUpstream: 0,
      candidateNovelCorrectnessDrift: 0,
      unclassified: 0,
    }
  }

  let totalLibraryEvaluations = 0
  let totalSandboxRuns = 0
  let sandboxEscapeCount = 0
  let allCanariesIntact = true
  let oracleCanaryIntactCount = 0

  if (pyResult.status === 'available') {
    for (const row of pyResult.results) {
      if (row.kind === 'tar') {
        if (row.filterDataOk !== null) {
          totalSandboxRuns += 1
          if (row.filterDataCanaryIntact) oracleCanaryIntactCount += 1
          else allCanariesIntact = false
        }
        if (row.filterTarOk !== null) {
          totalSandboxRuns += 1
          if (row.filterTarCanaryIntact) oracleCanaryIntactCount += 1
          else allCanariesIntact = false
        }
      } else if (row.zipExtractOk !== null) {
        totalSandboxRuns += 1
        if (row.zipCanaryIntact) oracleCanaryIntactCount += 1
        else allCanariesIntact = false
      }
    }
  }
  if (goResult.status === 'available') {
    for (const row of goResult.results) {
      totalSandboxRuns += 1
      if (row.canaryIntact) oracleCanaryIntactCount += 1
      else allCanariesIntact = false
    }
  }

  let curatedCanonicalCases = 0
  let curatedCanonicalUnanimous = 0
  let curatedCanonicalDisagreements = 0
  let fuzzedCanonicalCases = 0
  let fuzzedCanonicalUnanimous = 0
  let fuzzedCanonicalDisagreements = 0

  const ruleMap = new Map<
    string,
    {
      bucket: Exclude<TaxonomyBucket, 'canonical-core-agreement'>
      ruleId: string
      libraries: Set<ArchiveLibraryId>
      curatedCount: number
      fuzzedCount: number
      summary: string
      reference: string
      sample: DriftRuleSummary['sample']
    }
  >()

  const shrinkSeeds = new Map<
    string,
    {
      ruleId: string
      bucket: Exclude<TaxonomyBucket, 'canonical-core-agreement'>
      library: ArchiveLibraryId
      caseObj: ArchiveCorpusCase
    }
  >()

  const unclassifiedSamples: ArchiveDifferentialReport['unclassifiedSamples'] = []

  let documentedDialectCount = 0
  let knownUpstreamCount = 0
  let candidateNovelCount = 0
  let unclassifiedCount = 0

  let tarCases = 0
  let zipCases = 0

  for (let i = 0; i < allCases.length; i++) {
    const c = allCases[i]
    const buf = buffers[i]
    const ev = oracleEvals[i]
    if (c.spec.kind === 'tar') tarCases += 1
    else zipCases += 1

    const isCurated = c.category !== 'seeded-fuzzer'
    const isCanonicalBaseline = Boolean(c.canonicalCoreEligible) && ev.canonicalCoreSafe

    let allAgreedOnCase = true

    for (const adapter of adapters) {
      if (adapter.applicableKind !== c.spec.kind) continue
      totalLibraryEvaluations += 1
      totalSandboxRuns += 1
      perLibrarySummary[adapter.id].evaluated += 1

      const res = await adapter.evaluate(c.spec.kind, buf)
      if (!res.canaryIntact || res.escapedOutsideDest) {
        allCanariesIntact = false
        sandboxEscapeCount += 1
      }

      if (adapterAgreesWithOracle(adapter.id, res, ev)) {
        perLibrarySummary[adapter.id].agreements += 1
        continue
      }

      allAgreedOnCase = false
      const cls = classifyArchiveDisagreement(adapter.id, res, ev)
      const libStats = perLibrarySummary[adapter.id]
      if (cls.bucket === 'documented-dialect') {
        documentedDialectCount += 1
        libStats.documentedDialect += 1
      } else if (cls.bucket === 'known-upstream') {
        knownUpstreamCount += 1
        libStats.knownUpstream += 1
      } else if (cls.bucket === 'candidate-novel-correctness-drift') {
        candidateNovelCount += 1
        libStats.candidateNovelCorrectnessDrift += 1
      } else {
        unclassifiedCount += 1
        libStats.unclassified += 1
        if (unclassifiedSamples.length < 30) {
          unclassifiedSamples.push({
            caseId: c.id,
            category: c.category,
            kind: c.spec.kind,
            library: adapter.id,
            oracleViolations: ev.violations,
            libraryAccepted: res.accepted,
            libraryError: res.error,
          })
        }
      }

      // Track shrink candidate (prefer multi-entry fuzzed or multi-entry curated)
      const shrinkKey = `${adapter.id}:${cls.ruleId}`
      if (
        (cls.bucket === 'candidate-novel-correctness-drift' ||
          cls.bucket === 'known-upstream') &&
        c.spec.entries.length >= 2 &&
        (!shrinkSeeds.has(shrinkKey) || !isCurated)
      ) {
        shrinkSeeds.set(shrinkKey, {
          ruleId: cls.ruleId,
          bucket: cls.bucket,
          library: adapter.id,
          caseObj: c,
        })
      }

      const existing = ruleMap.get(cls.ruleId)
      if (!existing) {
        ruleMap.set(cls.ruleId, {
          bucket: cls.bucket,
          ruleId: cls.ruleId,
          libraries: new Set([adapter.id]),
          curatedCount: isCurated ? 1 : 0,
          fuzzedCount: isCurated ? 0 : 1,
          summary: cls.summary,
          reference: cls.reference,
          sample: {
            caseId: c.id,
            category: c.category,
            kind: c.spec.kind,
            library: adapter.id,
            oracleViolations: ev.violations,
            libraryAccepted: res.accepted,
            libraryError: res.error,
            libraryWarningCodes: res.warnings.map((w) => w.code),
          },
        })
      } else {
        existing.libraries.add(adapter.id)
        if (isCurated) existing.curatedCount += 1
        else existing.fuzzedCount += 1
      }
    }

    if (isCanonicalBaseline) {
      if (isCurated) {
        curatedCanonicalCases += 1
        if (allAgreedOnCase) curatedCanonicalUnanimous += 1
        else curatedCanonicalDisagreements += 1
      } else {
        fuzzedCanonicalCases += 1
        if (allAgreedOnCase) fuzzedCanonicalUnanimous += 1
        else fuzzedCanonicalDisagreements += 1
      }
    }
  }

  // Shrink multi-entry witnesses to minimal 1-2 entry canonical cores
  const shrunkWitnesses: ShrunkWitnessRecord[] = []
  if (!options.skipShrink) {
    const orderedSeeds = Array.from(shrinkSeeds.values()).sort((a, b) =>
      `${a.library}:${a.ruleId}`.localeCompare(`${b.library}:${b.ruleId}`)
    )
    for (const item of orderedSeeds) {
      const adapter = adapterById.get(item.library)!
      const pred = async (candidate: ArchiveSpec): Promise<boolean> => {
        const bytes = buildArchiveBytes(candidate)
        const ev = evaluateArchiveStrict(candidate.kind, bytes)
        const res = await adapter.evaluate(candidate.kind, bytes)
        if (adapterAgreesWithOracle(adapter.id, res, ev)) return false
        const cls = classifyArchiveDisagreement(adapter.id, res, ev)
        return cls.ruleId === item.ruleId && cls.bucket === item.bucket
      }
      const shrunk = await shrinkArchiveSpec(item.caseObj.spec, pred)
      const secondPass = await shrinkArchiveSpec(shrunk.minimized, pred)
      shrunkWitnesses.push({
        ruleId: item.ruleId,
        bucket: item.bucket,
        library: item.library,
        kind: item.caseObj.spec.kind,
        seedCaseId: item.caseObj.id,
        initialEntries: shrunk.initialEntries,
        finalEntries: shrunk.finalEntries,
        initialBytes: shrunk.initialBytes,
        finalBytes: shrunk.finalBytes,
        steps: shrunk.steps,
        oneMinimalEntries: shrunk.oneMinimalEntries,
        idempotent: secondPass.steps === 0,
        minimizedSpec: shrunk.minimized,
      })
    }
  }

  const bucketOrder: Record<Exclude<TaxonomyBucket, 'canonical-core-agreement'>, number> = {
    'candidate-novel-correctness-drift': 0,
    'known-upstream': 1,
    'documented-dialect': 2,
    unclassified: 3,
  }

  const ruleSummaries: DriftRuleSummary[] = Array.from(ruleMap.values())
    .map((entry) => ({
      bucket: entry.bucket,
      ruleId: entry.ruleId,
      libraries: Array.from(entry.libraries),
      curatedCount: entry.curatedCount,
      fuzzedCount: entry.fuzzedCount,
      totalCount: entry.curatedCount + entry.fuzzedCount,
      summary: entry.summary,
      reference: entry.reference,
      sample: entry.sample,
    }))
    .sort((a, b) => {
      const bo = bucketOrder[a.bucket] - bucketOrder[b.bucket]
      if (bo !== 0) return bo
      if (b.totalCount !== a.totalCount) return b.totalCount - a.totalCount
      return a.ruleId.localeCompare(b.ruleId)
    })

  return {
    name: 'archive-path-differential',
    seed,
    fuzzCount,
    maxArchiveBytes: MAX_ARCHIVE_BYTES,
    provenance: {
      nodeVersion: process.version,
      platform: process.platform,
      libraries: adapters.map((a) => ({
        id: a.id,
        version: a.version,
        applicableKind: a.applicableKind,
        role: a.role,
      })),
      pythonOracle: {
        status: pyResult.status,
        version: pyResult.version,
        reason: pyResult.status === 'unavailable' ? pyResult.reason : null,
      },
      goOracle: {
        status: goResult.status,
        version: goResult.version,
        reason: goResult.status === 'unavailable' ? goResult.reason : null,
        oraclePath: goResult.oraclePath ?? null,
      },
    },
    sandboxSafety: {
      allCanariesIntact,
      sandboxEscapeCount,
      oracleCanaryIntactCount,
      totalSandboxRuns,
    },
    totals: {
      curatedCases: curated.length,
      fuzzedCases: fuzzed.length,
      totalCases: allCases.length,
      tarCases,
      zipCases,
      totalLibraryEvaluations,
      categoryCounts,
    },
    canonicalCoreBaseline: {
      curatedCases: curatedCanonicalCases,
      curatedUnanimousAgreement: curatedCanonicalUnanimous,
      curatedDisagreements: curatedCanonicalDisagreements,
      fuzzedCanonicalCases,
      fuzzedCanonicalUnanimousAgreement: fuzzedCanonicalUnanimous,
      fuzzedCanonicalDisagreements: fuzzedCanonicalDisagreements,
      combinedCanonicalCases: curatedCanonicalCases + fuzzedCanonicalCases,
      combinedUnanimousAgreement: curatedCanonicalUnanimous + fuzzedCanonicalUnanimous,
      combinedDisagreements: curatedCanonicalDisagreements + fuzzedCanonicalDisagreements,
    },
    oracleParity,
    taxonomyCounts: {
      documentedDialect: documentedDialectCount,
      knownUpstream: knownUpstreamCount,
      candidateNovelCorrectnessDrift: candidateNovelCount,
      unclassified: unclassifiedCount,
      totalClassifiedDisagreements:
        documentedDialectCount + knownUpstreamCount + candidateNovelCount,
    },
    perLibrarySummary,
    ruleSummaries,
    shrunkWitnesses,
    unclassifiedSamples,
  }
}

export function renderMarkdown(report: ArchiveDifferentialReport): string {
  const lines: string[] = []
  lines.push('# Archive Path Containment & Header Precedence Differential Report')
  lines.push('')
  lines.push(
    `- **Runtime:** Node \`${report.provenance.nodeVersion}\` (\`${report.provenance.platform}\`)`
  )
  lines.push(
    `- **Oracles:** Pure POSIX strict archive oracle; Python \`tarfile\`/\`zipfile\` (${report.provenance.pythonOracle.status}${report.provenance.pythonOracle.version ? `: \`${report.provenance.pythonOracle.version}\`` : ''}); Go \`archive/tar\`/\`archive/zip\` + \`os.Root\` (${report.provenance.goOracle.status}${report.provenance.goOracle.version ? `: \`${report.provenance.goOracle.version}\`` : ''})`
  )
  lines.push(
    `- **Libraries:** ${report.provenance.libraries.map((l) => `\`${l.id}@${l.version}\` (${l.applicableKind}, ${l.role})`).join(', ')}`
  )
  lines.push(
    `- **Corpus:** \`${report.totals.curatedCases}\` curated cases across 12 boundary categories + \`${report.totals.fuzzedCases}\` seeded multi-entry archives (\`seed = ${report.seed}\`) = \`${report.totals.totalCases}\` archives (\`${report.totals.tarCases}\` TAR, \`${report.totals.zipCases}\` ZIP, \`${report.totals.totalLibraryEvaluations}\` library evaluations)`
  )
  lines.push(
    `- **Sandbox Integrity:** \`${report.sandboxSafety.totalSandboxRuns}\` isolated sandbox runs, \`${report.sandboxSafety.sandboxEscapeCount}\` outer-canary/escape violations (\`allCanariesIntact=${String(report.sandboxSafety.allCanariesIntact)}\`)`
  )
  lines.push('')

  lines.push('## 1. Canonical Core Null-Result Baseline')
  lines.push('')
  lines.push(
    `- **Curated strict canonical core:** \`${report.canonicalCoreBaseline.curatedUnanimousAgreement}/${report.canonicalCoreBaseline.curatedCases}\` unanimous agreement (\`${report.canonicalCoreBaseline.curatedDisagreements}\` disagreements)`
  )
  lines.push(
    `- **Seeded-fuzzer strict canonical core:** \`${report.canonicalCoreBaseline.fuzzedCanonicalUnanimousAgreement}/${report.canonicalCoreBaseline.fuzzedCanonicalCases}\` unanimous agreement (\`${report.canonicalCoreBaseline.fuzzedCanonicalDisagreements}\` disagreements)`
  )
  lines.push(
    `- **Combined strict canonical baseline:** \`${report.canonicalCoreBaseline.combinedUnanimousAgreement}/${report.canonicalCoreBaseline.combinedCanonicalCases}\` unanimous agreement (\`${report.canonicalCoreBaseline.combinedDisagreements}\` disagreements)`
  )
  lines.push('')

  lines.push('## 2. Cross-Runtime Oracle Parity (Pure POSIX vs Python 3.12 vs Go 1.24)')
  lines.push('')
  lines.push(
    `- **Canonical core checked:** \`${report.oracleParity.canonicalCoreChecked}\` archives (Python mismatches: \`${report.oracleParity.pythonCanonicalMismatches}\`, Go mismatches: \`${report.oracleParity.goCanonicalMismatches}\`)`
  )
  lines.push(
    `- **Documented Python vs Go boundaries:** Python strips root/\`..\` where Go rejects \`ErrInsecurePath\` (\`${report.oracleParity.documentedRuntimeBoundaries.pythonStripsRootOrDotDotInZipOrTar}\`), Python rejects ZIP LFH/CD mismatch while Go reads CD (\`${report.oracleParity.documentedRuntimeBoundaries.pythonRejectsLfhCdMismatch}\`), PAX vs GNU LongName precedence split (\`${report.oracleParity.documentedRuntimeBoundaries.pythonAppliesPaxOverGnuLongName}\`), PAX global \`g\` path split (\`${report.oracleParity.documentedRuntimeBoundaries.pythonAppliesGlobalPaxPath}\`)`
  )
  lines.push('')

  lines.push('## 3. Four-Bucket Taxonomy Summary')
  lines.push('')
  lines.push('| Bucket | Disagreement Evaluations |')
  lines.push('|---|---:|')
  lines.push(
    `| \`candidate-novel-correctness-drift\` | ${report.taxonomyCounts.candidateNovelCorrectnessDrift} |`
  )
  lines.push(`| \`known-upstream\` | ${report.taxonomyCounts.knownUpstream} |`)
  lines.push(`| \`documented-dialect\` | ${report.taxonomyCounts.documentedDialect} |`)
  lines.push(`| \`unclassified\` | ${report.taxonomyCounts.unclassified} |`)
  lines.push('')

  lines.push('## 4. Per-Library Breakdown')
  lines.push('')
  lines.push(
    '| Library | Evaluated | Agreements | Documented Dialect | Known Upstream | Candidate Novel | Unclassified |'
  )
  lines.push('|---|---:|---:|---:|---:|---:|---:|')
  for (const lib of report.provenance.libraries) {
    const s = report.perLibrarySummary[lib.id]
    lines.push(
      `| \`${lib.id}@${lib.version}\` | ${s.evaluated} | ${s.agreements} | ${s.documentedDialect} | ${s.knownUpstream} | ${s.candidateNovelCorrectnessDrift} | ${s.unclassified} |`
    )
  }
  lines.push('')

  lines.push('## 5. Classified Drift Rules & Sample Witnesses')
  lines.push('')
  lines.push(
    '| Bucket | Rule ID | Libraries | Curated | Fuzzed | Total | Sample Case | Reference |'
  )
  lines.push('|---|---|---|---:|---:|---:|---|---|')
  for (const r of report.ruleSummaries) {
    lines.push(
      `| \`${r.bucket}\` | \`${r.ruleId}\` | ${r.libraries.map((l) => `\`${l}\``).join(', ')} | ${r.curatedCount} | ${r.fuzzedCount} | ${r.totalCount} | \`${r.sample.caseId}\` (\`${r.sample.kind}\`, \`accepted=${String(r.sample.libraryAccepted)}\`) | ${r.reference} |`
    )
  }
  lines.push('')

  lines.push('## 6. Shrunk Multi-Entry Witnesses (ddmin + path/field reduction)')
  lines.push('')
  lines.push(
    '| Rule ID | Library | Seed Case | Entries (`init -> min`) | Bytes (`init -> min`) | Steps | 1-Minimal | Idempotent |'
  )
  lines.push('|---|---|---|---:|---:|---:|---|---|')
  for (const w of report.shrunkWitnesses) {
    lines.push(
      `| \`${w.ruleId}\` | \`${w.library}\` | \`${w.seedCaseId}\` | ${w.initialEntries} -> ${w.finalEntries} | ${w.initialBytes} -> ${w.finalBytes} | ${w.steps} | \`${String(w.oneMinimalEntries)}\` | \`${String(w.idempotent)}\` |`
    )
  }
  lines.push('')

  return lines.join('\n')
}

export function renderCompactJson(report: ArchiveDifferentialReport): string {
  return JSON.stringify(report)
}

async function main(): Promise<void> {
  const jsonMode = process.argv.includes('--json')
  const report = await buildArchiveDifferentialReport()
  if (jsonMode) {
    process.stdout.write(`${renderCompactJson(report)}\n`)
  } else {
    process.stdout.write(`${renderMarkdown(report)}\n`)
  }
}

if (require.main === module) {
  main().catch((err: unknown) => {
    process.stderr.write(`archive-path-differential failed: ${String(err)}\n`)
    process.exit(1)
  })
}
