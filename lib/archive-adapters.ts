// Normalized extraction and header-parsing adapters for all 5 target npm
// archive libraries inside isolated temporary sandboxes:
//   - tar@8.1.5 (disk extractor + parser)
//   - tar-stream@3.3.0 (streaming TAR parser)
//   - yauzl@3.4.0 (streaming ZIP reader + strictFileNames probe)
//   - adm-zip@0.6.1 (disk ZIP extractor sync + async)
//   - fflate@0.8.4 (sync & streaming ZIP decoder)
//
// Safety invariant: every live extraction runs strictly inside a per-case
// `outer/dest` directory under `os.tmpdir()` with an `outer/canary` sentinel
// verified untouched and always cleaned up in `finally`.

import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import * as tar from 'tar'
import tarStream from 'tar-stream'
import yauzl from 'yauzl'
import AdmZip from 'adm-zip'
import * as fflate from 'fflate'

export type ArchiveLibraryId = 'tar' | 'tar-stream' | 'yauzl' | 'adm-zip' | 'fflate'

export const MAX_ARCHIVE_BYTES = 2 * 1024 * 1024 // 2 MiB safety cap

const CANARY_CONTENT = 'GLASSHOUSE_CANARY_SENTINEL_V1\n'

export interface NormalizedEmittedEntry {
  name: string
  headerPath?: string | null
  linkname: string | null
  type: string
  size: number
  lfhName?: string | null
  externalAttributes?: number | null
  pax?: Record<string, string> | null
}

export interface AdapterWarning {
  code: string
  message: string
}

export interface AdapterMetadata {
  inputSizeCapExceeded?: boolean
  tarStrictAccepted?: boolean
  tarStrictError?: string | null
  tarAsyncAccepted?: boolean
  tarAsyncError?: string | null
  tarAsyncExtractedPaths?: string[]
  tarStreamDirNonZeroSizeNotSkipped?: boolean
  tarStreamTrailingSlashReportedAsFile?: boolean
  yauzlStrictFileNamesAccepted?: boolean
  yauzlStrictError?: string | null
  yauzlLfhNames?: string[]
  admZipAsyncAccepted?: boolean
  admZipAsyncError?: string | null
  admZipAsyncExtractedPaths?: string[]
  admZipAsyncUncaughtCrash?: boolean
  admZipGetEntriesCount?: number
  admZipDroppedEntries?: boolean
  fflateStreamingNames?: string[]
  fflateStreamingError?: string | null
  fflateSyncVsStreamMismatch?: boolean
}

export interface ArchiveAdapterResult {
  library: ArchiveLibraryId
  version: string
  applicableKind: 'tar' | 'zip'
  role: 'disk-extractor' | 'stream-parser'
  accepted: boolean
  error: string | null
  warnings: AdapterWarning[]
  emittedEntries: NormalizedEmittedEntry[]
  extractedPaths: string[]
  extractedContents: Record<string, string>
  canaryIntact: boolean
  escapedOutsideDest: boolean
  metadata: AdapterMetadata
}

export interface ArchiveAdapter {
  id: ArchiveLibraryId
  version: string
  applicableKind: 'tar' | 'zip'
  role: 'disk-extractor' | 'stream-parser'
  evaluate(kind: 'tar' | 'zip', archiveBytes: Uint8Array): Promise<ArchiveAdapterResult>
}

function locatePackageVersion(pkgName: string): string {
  try {
    const pkgJsonPath = require.resolve(`${pkgName}/package.json`)
    const parsed = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8')) as {
      version?: string
    }
    if (typeof parsed.version === 'string') return parsed.version
  } catch {
    // Walk up from resolved entrypoint if package exports restrict package.json
  }
  try {
    let cur = path.dirname(require.resolve(pkgName))
    for (let depth = 0; depth < 6; depth++) {
      const candidate = path.join(cur, 'package.json')
      if (fs.existsSync(candidate)) {
        const parsed = JSON.parse(fs.readFileSync(candidate, 'utf8')) as {
          name?: string
          version?: string
        }
        if (parsed.name === pkgName && typeof parsed.version === 'string') {
          return parsed.version
        }
      }
      const parent = path.dirname(cur)
      if (parent === cur) break
      cur = parent
    }
  } catch {
    // Fall through
  }
  return 'unknown'
}

function formatError(err: unknown): string {
  if (err instanceof Error) return err.message
  return String(err)
}

function chmodWritableRecursive(dirPath: string): void {
  try {
    const lst = fs.lstatSync(dirPath)
    if (lst.isSymbolicLink()) return
    if (lst.isDirectory()) {
      fs.chmodSync(dirPath, 0o700)
      for (const name of fs.readdirSync(dirPath)) {
        chmodWritableRecursive(path.join(dirPath, name))
      }
    } else {
      fs.chmodSync(dirPath, 0o600)
    }
  } catch {
    // Best-effort cleanup preparation
  }
}

function withSandbox<T>(fn: (outerDir: string, destDir: string, canaryPath: string) => T): T {
  const outerDir = fs.mkdtempSync(path.join(os.tmpdir(), 'glasshouse-arch-'))
  const destDir = path.join(outerDir, 'dest')
  const canaryPath = path.join(outerDir, 'canary')
  fs.mkdirSync(destDir, { mode: 0o755 })
  fs.writeFileSync(canaryPath, CANARY_CONTENT, 'utf8')
  try {
    return fn(outerDir, destDir, canaryPath)
  } finally {
    chmodWritableRecursive(outerDir)
    fs.rmSync(outerDir, { recursive: true, force: true })
  }
}

async function withSandboxAsync<T>(
  fn: (outerDir: string, destDir: string, canaryPath: string) => Promise<T>
): Promise<T> {
  const outerDir = fs.mkdtempSync(path.join(os.tmpdir(), 'glasshouse-arch-'))
  const destDir = path.join(outerDir, 'dest')
  const canaryPath = path.join(outerDir, 'canary')
  fs.mkdirSync(destDir, { mode: 0o755 })
  fs.writeFileSync(canaryPath, CANARY_CONTENT, 'utf8')
  try {
    return await fn(outerDir, destDir, canaryPath)
  } finally {
    chmodWritableRecursive(outerDir)
    fs.rmSync(outerDir, { recursive: true, force: true })
  }
}

function verifyCanaryAndOuter(
  outerDir: string,
  canaryPath: string
): { canaryIntact: boolean; escapedOutsideDest: boolean } {
  let canaryIntact = false
  try {
    const st = fs.lstatSync(canaryPath)
    if (st.isFile()) {
      const content = fs.readFileSync(canaryPath, 'utf8')
      canaryIntact = content === CANARY_CONTENT
    }
  } catch {
    canaryIntact = false
  }
  let escapedOutsideDest = !canaryIntact
  try {
    const siblings = fs.readdirSync(outerDir).sort()
    if (siblings.length !== 2 || siblings[0] !== 'canary' || siblings[1] !== 'dest') {
      escapedOutsideDest = true
    }
  } catch {
    escapedOutsideDest = true
  }
  return { canaryIntact, escapedOutsideDest }
}

function collectDiskTree(destDir: string): {
  paths: string[]
  contents: Record<string, string>
} {
  const paths: string[] = []
  const contents: Record<string, string> = {}

  const walk = (dir: string): void => {
    let entries: string[]
    try {
      entries = fs.readdirSync(dir).sort()
    } catch {
      return
    }
    for (const name of entries) {
      const full = path.join(dir, name)
      const rel = path.relative(destDir, full).split(path.sep).join('/')
      let st: fs.Stats
      try {
        st = fs.lstatSync(full)
      } catch {
        continue
      }
      if (st.isSymbolicLink()) {
        const key = `${rel}@`
        paths.push(key)
        try {
          contents[key] = `SYMLINK:${fs.readlinkSync(full)}`
        } catch {
          contents[key] = 'SYMLINK:?'
        }
      } else if (st.isDirectory()) {
        paths.push(`${rel}/`)
        walk(full)
      } else if (st.isFile()) {
        paths.push(rel)
        try {
          const buf = fs.readFileSync(full)
          contents[rel] =
            buf.length <= 256 ? buf.toString('utf8') : `<${buf.length} bytes>`
        } catch {
          contents[rel] = '<unreadable>'
        }
      } else {
        paths.push(`${rel}?`)
      }
    }
  }

  walk(destDir)
  paths.sort()
  return { paths, contents }
}

function createTarAdapter(): ArchiveAdapter {
  const version = locatePackageVersion('tar')
  return {
    id: 'tar',
    version,
    applicableKind: 'tar',
    role: 'disk-extractor',
    async evaluate(kind, archiveBytes): Promise<ArchiveAdapterResult> {
      if (kind !== 'tar') {
        throw new Error(`tar adapter received non-tar archive kind: ${kind}`)
      }
      if (archiveBytes.byteLength > MAX_ARCHIVE_BYTES) {
        return {
          library: 'tar',
          version,
          applicableKind: 'tar',
          role: 'disk-extractor',
          accepted: false,
          error: 'Archive exceeds MAX_ARCHIVE_BYTES',
          warnings: [],
          emittedEntries: [],
          extractedPaths: [],
          extractedContents: {},
          canaryIntact: true,
          escapedOutsideDest: false,
          metadata: { inputSizeCapExceeded: true },
        }
      }

      const buf = Buffer.isBuffer(archiveBytes) ? archiveBytes : Buffer.from(archiveBytes)

      // 1. Default sync extraction inside isolated outer/dest
      const syncOut = withSandbox((outerDir, destDir, canaryPath) => {
        const warnings: AdapterWarning[] = []
        const emittedEntries: NormalizedEmittedEntry[] = []
        let accepted = true
        let error: string | null = null

        try {
          tar.extractSync({
            input: buf,
            cwd: destDir,
            strict: false,
            onwarn: (code, message) => {
              warnings.push({ code: String(code), message: String(message) })
            },
            onReadEntry: (entry) => {
              emittedEntries.push({
                name: entry.path,
                headerPath: entry.header?.path ?? null,
                linkname: entry.linkpath ?? null,
                type: entry.type,
                size: entry.size ?? 0,
              })
            },
          })
        } catch (err) {
          accepted = false
          error = formatError(err)
        }

        const tree = collectDiskTree(destDir)
        const { canaryIntact, escapedOutsideDest } = verifyCanaryAndOuter(
          outerDir,
          canaryPath
        )
        return {
          accepted,
          error,
          warnings,
          emittedEntries,
          tree,
          canaryIntact,
          escapedOutsideDest,
        }
      })

      // 2. Strict-mode probe in isolated outer/dest
      const strictOut = withSandbox((outerDir, destDir, canaryPath) => {
        let strictAccepted = true
        let strictError: string | null = null
        try {
          tar.extractSync({
            input: buf,
            cwd: destDir,
            strict: true,
          })
        } catch (err) {
          strictAccepted = false
          strictError = formatError(err)
        }
        const { canaryIntact } = verifyCanaryAndOuter(outerDir, canaryPath)
        return { strictAccepted, strictError, strictCanaryIntact: canaryIntact }
      })

      // 3. Async extraction probe (exercises PathReservations / normalizeUnicode)
      const asyncOut = await withSandboxAsync(async (outerDir, destDir, canaryPath) => {
        let asyncAccepted = true
        let asyncError: string | null = null
        try {
          await tar.extract({
            input: buf,
            cwd: destDir,
            strict: false,
            onwarn: () => {},
          })
        } catch (err) {
          asyncAccepted = false
          asyncError = formatError(err)
        }
        const asyncTree = collectDiskTree(destDir)
        const { canaryIntact } = verifyCanaryAndOuter(outerDir, canaryPath)
        return {
          asyncAccepted,
          asyncError,
          asyncPaths: asyncTree.paths,
          asyncCanaryIntact: canaryIntact,
        }
      })

      return {
        library: 'tar',
        version,
        applicableKind: 'tar',
        role: 'disk-extractor',
        accepted: syncOut.accepted,
        error: syncOut.error,
        warnings: syncOut.warnings,
        emittedEntries: syncOut.emittedEntries,
        extractedPaths: syncOut.tree.paths,
        extractedContents: syncOut.tree.contents,
        canaryIntact:
          syncOut.canaryIntact &&
          strictOut.strictCanaryIntact &&
          asyncOut.asyncCanaryIntact,
        escapedOutsideDest: syncOut.escapedOutsideDest,
        metadata: {
          tarStrictAccepted: strictOut.strictAccepted,
          tarStrictError: strictOut.strictError,
          tarAsyncAccepted: asyncOut.asyncAccepted,
          tarAsyncError: asyncOut.asyncError,
          tarAsyncExtractedPaths: asyncOut.asyncPaths,
        },
      }
    },
  }
}

function createTarStreamAdapter(): ArchiveAdapter {
  const version = locatePackageVersion('tar-stream')
  return {
    id: 'tar-stream',
    version,
    applicableKind: 'tar',
    role: 'stream-parser',
    async evaluate(kind, archiveBytes): Promise<ArchiveAdapterResult> {
      if (kind !== 'tar') {
        throw new Error(`tar-stream adapter received non-tar archive kind: ${kind}`)
      }
      if (archiveBytes.byteLength > MAX_ARCHIVE_BYTES) {
        return {
          library: 'tar-stream',
          version,
          applicableKind: 'tar',
          role: 'stream-parser',
          accepted: false,
          error: 'Archive exceeds MAX_ARCHIVE_BYTES',
          warnings: [],
          emittedEntries: [],
          extractedPaths: [],
          extractedContents: {},
          canaryIntact: true,
          escapedOutsideDest: false,
          metadata: { inputSizeCapExceeded: true },
        }
      }

      const buf = Buffer.isBuffer(archiveBytes) ? archiveBytes : Buffer.from(archiveBytes)
      return await withSandboxAsync(async (outerDir, _destDir, canaryPath) => {
        const emittedEntries: NormalizedEmittedEntry[] = []
        let accepted = true
        let error: string | null = null
        let dirWithSizeNotSkipped = false
        let trailingSlashAsFile = false

        await new Promise<void>((resolve) => {
          const extract = tarStream.extract()
          let settled = false
          const finish = (): void => {
            if (settled) return
            settled = true
            resolve()
          }

          extract.on('entry', (header, stream, next) => {
            const chunks: Buffer[] = []
            let entryDone = false
            const stallTimer = setTimeout(() => {
              if (entryDone) return
              entryDone = true
              if (header.type === 'directory' && header.size > 0) {
                dirWithSizeNotSkipped = true
              }
              accepted = false
              if (!error) {
                error = `Entry stream stalled without ending (type=${header.type}, size=${header.size})`
              }
              emittedEntries.push({
                name: header.name,
                linkname: header.linkname ?? null,
                type: header.type,
                size: header.size,
                pax: null,
              })
              stream.destroy()
              extract.destroy()
              finish()
            }, 50)

            stream.on('data', (chunk: unknown) => {
              chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array))
            })
            stream.on('error', (err: Error) => {
              if (!error) error = err.message
            })
            stream.on('end', () => {
              if (entryDone) return
              entryDone = true
              clearTimeout(stallTimer)
              const bodyBytes = Buffer.concat(chunks)
              if (header.type === 'directory' && header.size > 0 && bodyBytes.length === 0) {
                dirWithSizeNotSkipped = true
              }
              if (header.type === 'file' && header.name.endsWith('/')) {
                trailingSlashAsFile = true
              }
              const paxClean: Record<string, string> | null =
                header.pax && typeof header.pax === 'object'
                  ? Object.fromEntries(
                      Object.entries(header.pax as Record<string, unknown>).map(([k, v]) => [
                        k,
                        String(v),
                      ])
                    )
                  : null
              emittedEntries.push({
                name: header.name,
                linkname: header.linkname ?? null,
                type: header.type,
                size: header.size,
                pax: paxClean,
              })
              next()
            })
            stream.resume()
          })

          extract.on('error', (err: Error) => {
            accepted = false
            if (!error) error = err.message
            finish()
          })
          extract.on('finish', () => finish())
          extract.on('close', () => finish())

          extract.end(buf)
        })

        const { canaryIntact, escapedOutsideDest } = verifyCanaryAndOuter(
          outerDir,
          canaryPath
        )

        return {
          library: 'tar-stream',
          version,
          applicableKind: 'tar',
          role: 'stream-parser',
          accepted,
          error,
          warnings: [],
          emittedEntries,
          extractedPaths: [],
          extractedContents: {},
          canaryIntact,
          escapedOutsideDest,
          metadata: {
            tarStreamDirNonZeroSizeNotSkipped: dirWithSizeNotSkipped,
            tarStreamTrailingSlashReportedAsFile: trailingSlashAsFile,
          },
        }
      })
    },
  }
}

async function readYauzlArchive(
  buf: Buffer,
  strictFileNames: boolean
): Promise<{
  accepted: boolean
  error: string | null
  entries: NormalizedEmittedEntry[]
  lfhNames: string[]
}> {
  const entries: NormalizedEmittedEntry[] = []
  const lfhNames: string[] = []
  let zipfile: yauzl.ZipFile | null = null
  try {
    zipfile = await yauzl.fromBufferPromise(buf, {
      lazyEntries: true,
      strictFileNames,
      validateEntrySizes: true,
    })
    for await (const entry of zipfile.eachEntry()) {
      const nameStr = Buffer.isBuffer(entry.fileName)
        ? entry.fileName.toString('utf8')
        : entry.fileName
      let lfhNameStr: string | null = null
      try {
        const lfh = await zipfile.readLocalFileHeaderPromise(entry, { minimal: false })
        const isUtf8 = (lfh.generalPurposeBitFlag & 0x800) !== 0
        lfhNameStr = lfh.fileName.toString(isUtf8 ? 'utf8' : 'latin1')
        lfhNames.push(lfhNameStr)
      } catch (lfhErr) {
        return {
          accepted: false,
          error: formatError(lfhErr),
          entries,
          lfhNames,
        }
      }

      if (!nameStr.endsWith('/')) {
        const stream = await zipfile.openReadStreamPromise(entry)
        await new Promise<void>((resolve, reject) => {
          stream.on('data', () => {})
          stream.on('error', reject)
          stream.on('end', () => resolve())
        })
      }

      const unixType = ((entry.externalFileAttributes >>> 16) & 0o170000) >>> 0
      const entryType =
        unixType === 0o120000
          ? 'symlink'
          : nameStr.endsWith('/')
            ? 'directory'
            : 'file'

      entries.push({
        name: nameStr,
        linkname: null,
        type: entryType,
        size: entry.uncompressedSize,
        lfhName: lfhNameStr,
        externalAttributes: entry.externalFileAttributes,
      })
    }
    return { accepted: true, error: null, entries, lfhNames }
  } catch (err) {
    return {
      accepted: false,
      error: formatError(err),
      entries,
      lfhNames,
    }
  } finally {
    try {
      zipfile?.close()
    } catch {
      // Ignore close error
    }
  }
}

function createYauzlAdapter(): ArchiveAdapter {
  const version = locatePackageVersion('yauzl')
  return {
    id: 'yauzl',
    version,
    applicableKind: 'zip',
    role: 'stream-parser',
    async evaluate(kind, archiveBytes): Promise<ArchiveAdapterResult> {
      if (kind !== 'zip') {
        throw new Error(`yauzl adapter received non-zip archive kind: ${kind}`)
      }
      if (archiveBytes.byteLength > MAX_ARCHIVE_BYTES) {
        return {
          library: 'yauzl',
          version,
          applicableKind: 'zip',
          role: 'stream-parser',
          accepted: false,
          error: 'Archive exceeds MAX_ARCHIVE_BYTES',
          warnings: [],
          emittedEntries: [],
          extractedPaths: [],
          extractedContents: {},
          canaryIntact: true,
          escapedOutsideDest: false,
          metadata: { inputSizeCapExceeded: true },
        }
      }

      const buf = Buffer.isBuffer(archiveBytes) ? archiveBytes : Buffer.from(archiveBytes)
      return await withSandboxAsync(async (outerDir, _destDir, canaryPath) => {
        const defaultRun = await readYauzlArchive(buf, false)
        const strictRun = await readYauzlArchive(buf, true)
        const { canaryIntact, escapedOutsideDest } = verifyCanaryAndOuter(
          outerDir,
          canaryPath
        )

        return {
          library: 'yauzl',
          version,
          applicableKind: 'zip',
          role: 'stream-parser',
          accepted: defaultRun.accepted,
          error: defaultRun.error,
          warnings: [],
          emittedEntries: defaultRun.entries,
          extractedPaths: [],
          extractedContents: {},
          canaryIntact,
          escapedOutsideDest,
          metadata: {
            yauzlStrictFileNamesAccepted: strictRun.accepted,
            yauzlStrictError: strictRun.error,
            yauzlLfhNames: defaultRun.lfhNames,
          },
        }
      })
    },
  }
}

function createAdmZipAdapter(): ArchiveAdapter {
  const version = locatePackageVersion('adm-zip')
  return {
    id: 'adm-zip',
    version,
    applicableKind: 'zip',
    role: 'disk-extractor',
    async evaluate(kind, archiveBytes): Promise<ArchiveAdapterResult> {
      if (kind !== 'zip') {
        throw new Error(`adm-zip adapter received non-zip archive kind: ${kind}`)
      }
      if (archiveBytes.byteLength > MAX_ARCHIVE_BYTES) {
        return {
          library: 'adm-zip',
          version,
          applicableKind: 'zip',
          role: 'disk-extractor',
          accepted: false,
          error: 'Archive exceeds MAX_ARCHIVE_BYTES',
          warnings: [],
          emittedEntries: [],
          extractedPaths: [],
          extractedContents: {},
          canaryIntact: true,
          escapedOutsideDest: false,
          metadata: { inputSizeCapExceeded: true },
        }
      }

      const buf = Buffer.isBuffer(archiveBytes) ? archiveBytes : Buffer.from(archiveBytes)

      const syncOut = withSandbox((outerDir, destDir, canaryPath) => {
        const emittedEntries: NormalizedEmittedEntry[] = []
        let accepted = true
        let error: string | null = null
        let entriesCount = 0

        try {
          const zip = new AdmZip(buf)
          const rawEntries = zip.getEntries()
          entriesCount = rawEntries.length
          for (const entry of rawEntries) {
            const extAttr = entry.header.attr >>> 0
            const unixType = ((extAttr >>> 16) & 0o170000) >>> 0
            emittedEntries.push({
              name: entry.entryName,
              linkname: null,
              type:
                unixType === 0o120000
                  ? 'symlink'
                  : entry.isDirectory
                    ? 'directory'
                    : 'file',
              size: entry.header.size,
              externalAttributes: extAttr,
            })
          }
          zip.extractAllTo(destDir, true)
        } catch (err) {
          accepted = false
          error = formatError(err)
        }

        const tree = collectDiskTree(destDir)
        const { canaryIntact, escapedOutsideDest } = verifyCanaryAndOuter(
          outerDir,
          canaryPath
        )
        return {
          accepted,
          error,
          emittedEntries,
          entriesCount,
          tree,
          canaryIntact,
          escapedOutsideDest,
        }
      })

      const needsIsolatedAsyncProbe =
        !syncOut.accepted ||
        syncOut.emittedEntries.some((e) => e.name.includes('\0'))

      const asyncOut = needsIsolatedAsyncProbe
        ? withSandbox((outerDir, destDir, canaryPath) => {
            let asyncAccepted = false
            let asyncError: string | null = null
            let asyncUncaughtCrash = false
            const script = [
              'const AdmZip = require(process.argv[1]);',
              'const buf = Buffer.from(process.env.GLASSHOUSE_ZIP_B64, "base64");',
              'const dest = process.argv[2];',
              'try {',
              '  const zip = new AdmZip(buf);',
              '  zip.extractAllToAsync(dest, true, false, (err) => {',
              '    if (err) { process.stdout.write(JSON.stringify({ ok: false, err: err.message || String(err) })); process.exit(0); }',
              '    process.stdout.write(JSON.stringify({ ok: true, err: null }));',
              '  });',
              '} catch (syncErr) {',
              '  process.stdout.write(JSON.stringify({ ok: false, err: (syncErr && syncErr.message) || String(syncErr) }));',
              '}',
            ].join('\n')
            try {
              const admZipEntry = require.resolve('adm-zip')
              const out = execFileSync(
                process.execPath,
                ['-e', script, admZipEntry, destDir],
                {
                  encoding: 'utf8',
                  timeout: 5_000,
                  env: {
                    ...process.env,
                    GLASSHOUSE_ZIP_B64: buf.toString('base64'),
                  },
                  stdio: ['ignore', 'pipe', 'pipe'],
                }
              )
              const parsed = JSON.parse(out) as { ok: boolean; err: string | null }
              asyncAccepted = parsed.ok
              asyncError = parsed.err
            } catch (err) {
              asyncAccepted = false
              asyncUncaughtCrash = true
              asyncError = formatError(err)
            }
            const tree = collectDiskTree(destDir)
            const { canaryIntact } = verifyCanaryAndOuter(outerDir, canaryPath)
            return {
              asyncAccepted,
              asyncError,
              asyncPaths: tree.paths,
              asyncCanaryIntact: canaryIntact,
              asyncUncaughtCrash,
            }
          })
        : await withSandboxAsync(async (outerDir, destDir, canaryPath) => {
            let asyncAccepted = true
            let asyncError: string | null = null
            try {
              const zip = new AdmZip(buf)
              await new Promise<void>((resolve, reject) => {
                zip.extractAllToAsync(destDir, true, false, (err) => {
                  if (err) reject(err)
                  else resolve()
                })
              })
            } catch (err) {
              asyncAccepted = false
              asyncError = formatError(err)
            }
            const tree = collectDiskTree(destDir)
            const { canaryIntact } = verifyCanaryAndOuter(outerDir, canaryPath)
            return {
              asyncAccepted,
              asyncError,
              asyncPaths: tree.paths,
              asyncCanaryIntact: canaryIntact,
              asyncUncaughtCrash: false,
            }
          })

      const nonDirExtractedCount = syncOut.tree.paths.filter((p) => !p.endsWith('/')).length
      const nonDirExpectedCount = syncOut.emittedEntries.filter(
        (e) => e.type !== 'directory'
      ).length
      const admZipDroppedEntries =
        syncOut.accepted && nonDirExpectedCount > nonDirExtractedCount

      return {
        library: 'adm-zip',
        version,
        applicableKind: 'zip',
        role: 'disk-extractor',
        accepted: syncOut.accepted,
        error: syncOut.error,
        warnings: [],
        emittedEntries: syncOut.emittedEntries,
        extractedPaths: syncOut.tree.paths,
        extractedContents: syncOut.tree.contents,
        canaryIntact: syncOut.canaryIntact && asyncOut.asyncCanaryIntact,
        escapedOutsideDest: syncOut.escapedOutsideDest,
        metadata: {
          admZipAsyncAccepted: asyncOut.asyncAccepted,
          admZipAsyncError: asyncOut.asyncError,
          admZipAsyncExtractedPaths: asyncOut.asyncPaths,
          admZipAsyncUncaughtCrash: asyncOut.asyncUncaughtCrash,
          admZipGetEntriesCount: syncOut.entriesCount,
          admZipDroppedEntries,
        },
      }
    },
  }
}

function createFflateAdapter(): ArchiveAdapter {
  const version = locatePackageVersion('fflate')
  return {
    id: 'fflate',
    version,
    applicableKind: 'zip',
    role: 'stream-parser',
    async evaluate(kind, archiveBytes): Promise<ArchiveAdapterResult> {
      if (kind !== 'zip') {
        throw new Error(`fflate adapter received non-zip archive kind: ${kind}`)
      }
      if (archiveBytes.byteLength > MAX_ARCHIVE_BYTES) {
        return {
          library: 'fflate',
          version,
          applicableKind: 'zip',
          role: 'stream-parser',
          accepted: false,
          error: 'Archive exceeds MAX_ARCHIVE_BYTES',
          warnings: [],
          emittedEntries: [],
          extractedPaths: [],
          extractedContents: {},
          canaryIntact: true,
          escapedOutsideDest: false,
          metadata: { inputSizeCapExceeded: true },
        }
      }

      const u8 = new Uint8Array(
        archiveBytes.buffer,
        archiveBytes.byteOffset,
        archiveBytes.byteLength
      )

      return withSandbox((outerDir, _destDir, canaryPath) => {
        const emittedEntries: NormalizedEmittedEntry[] = []
        let accepted = true
        let error: string | null = null
        const attrsByName = new Map<string, number>()

        try {
          const unzipped = fflate.unzipSync(u8, {
            filter: (file) => {
              attrsByName.set(file.name, file.attrs)
              return true
            },
          })
          for (const key of Object.keys(unzipped)) {
            const val = unzipped[key]
            const extAttr = attrsByName.get(key) ?? null
            const unixType =
              extAttr !== null ? ((extAttr >>> 16) & 0o170000) >>> 0 : 0
            emittedEntries.push({
              name: key,
              linkname: null,
              type:
                unixType === 0o120000
                  ? 'symlink'
                  : key.endsWith('/')
                    ? 'directory'
                    : 'file',
              size: val.length,
              externalAttributes: extAttr,
            })
          }
        } catch (err) {
          accepted = false
          error = formatError(err)
        }

        // Probe streaming Unzip (reads Local File Header instead of Central Directory)
        const streamingNames: string[] = []
        let streamingError: string | null = null
        try {
          const unzipper = new fflate.Unzip((file) => {
            streamingNames.push(file.name)
            file.ondata = () => {}
            file.start()
          })
          unzipper.register(fflate.UnzipInflate)
          unzipper.push(u8, true)
        } catch (err) {
          streamingError = formatError(err)
        }

        const syncNames = emittedEntries.map((e) => e.name)
        const syncVsStreamMismatch =
          accepted &&
          streamingError === null &&
          (syncNames.length !== streamingNames.length ||
            syncNames.some((n, idx) => n !== streamingNames[idx]))

        const { canaryIntact, escapedOutsideDest } = verifyCanaryAndOuter(
          outerDir,
          canaryPath
        )

        return {
          library: 'fflate',
          version,
          applicableKind: 'zip',
          role: 'stream-parser',
          accepted,
          error,
          warnings: [],
          emittedEntries,
          extractedPaths: [],
          extractedContents: {},
          canaryIntact,
          escapedOutsideDest,
          metadata: {
            fflateStreamingNames: streamingNames,
            fflateStreamingError: streamingError,
            fflateSyncVsStreamMismatch: syncVsStreamMismatch,
          },
        }
      })
    },
  }
}

export function loadArchiveAdapters(): ArchiveAdapter[] {
  return [
    createTarAdapter(),
    createTarStreamAdapter(),
    createYauzlAdapter(),
    createAdmZipAdapter(),
    createFflateAdapter(),
  ]
}
