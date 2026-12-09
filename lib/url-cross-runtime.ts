// Read-only, batched URL parser probes. A missing runtime is recorded rather than
// silently removed from the comparison.
import { spawnSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

export interface UrlAst {
  scheme: string | null
  userinfo: string | null
  host: string | null
  port: string | null
  path: string
  query: string | null
  fragment: string | null
}

export type ParserResult =
  | { status: 'ok'; ast: UrlAst }
  | { status: 'error'; error: string }

export type ExternalBatch =
  | { status: 'available'; version: string; results: ParserResult[] }
  | { status: 'unavailable'; version: string | null; reason: string; results: null }

export interface ProbeOptions {
  pythonBin?: string
  goBin?: string
  timeoutMs?: number
}

const maxBuffer = 8 * 1024 * 1024

function helperPath(name: string): string | null {
  const choices = [
    path.join(__dirname, 'oracles', name),
    path.resolve(__dirname, '..', '..', 'lib', 'oracles', name),
  ]
  return choices.find((candidate) => fs.existsSync(candidate)) ?? null
}

function safeReason(error: unknown, stderr: string): string {
  if (error && typeof error === 'object' && 'code' in error) {
    return String((error as { code: unknown }).code)
  }
  const firstLine = stderr.trim().split(/\r?\n/)[0]
  if (firstLine) return firstLine.slice(0, 180)
  return 'process-failed'
}

function validAst(value: unknown): value is UrlAst {
  if (!value || typeof value !== 'object') return false
  const ast = value as Record<string, unknown>
  return ['scheme', 'userinfo', 'host', 'port', 'query', 'fragment'].every(
    (field) => ast[field] === null || typeof ast[field] === 'string'
  ) && typeof ast.path === 'string'
}

function decodeBatch(stdout: string, count: number): ParserResult[] | null {
  let raw: unknown
  try {
    raw = JSON.parse(stdout)
  } catch {
    return null
  }
  if (!Array.isArray(raw) || raw.length !== count) return null
  const rows: ParserResult[] = []
  for (const item of raw) {
    if (!item || typeof item !== 'object') return null
    const row = item as Record<string, unknown>
    if (row.status === 'ok' && validAst(row.ast)) {
      rows.push({ status: 'ok', ast: row.ast })
    } else if (row.status === 'error' && typeof row.error === 'string') {
      rows.push({ status: 'error', error: row.error })
    } else {
      return null
    }
  }
  return rows
}

export function runPythonUrlBatch(inputs: string[], options: ProbeOptions = {}): ExternalBatch {
  const bin = options.pythonBin ?? 'python3'
  const versionProbe = spawnSync(bin, ['--version'], {
    encoding: 'utf8', timeout: 5_000,
    env: { PATH: process.env.PATH, PYTHONNOUSERSITE: '1', PYTHONPATH: '' },
  })
  const version = `${versionProbe.stdout ?? ''}${versionProbe.stderr ?? ''}`.trim()
  if (versionProbe.error || versionProbe.status !== 0 || !/^Python 3\./.test(version)) {
    return { status: 'unavailable', version: null, reason: 'Python 3 unavailable', results: null }
  }
  const script = helperPath('url_oracle.py')
  if (!script) return { status: 'unavailable', version, reason: 'Python helper missing', results: null }
  const run = spawnSync(bin, [script], {
    input: JSON.stringify(inputs), encoding: 'utf8', timeout: options.timeoutMs ?? 15_000,
    maxBuffer, env: { PATH: process.env.PATH, PYTHONNOUSERSITE: '1', PYTHONPATH: '' },
  })
  const rows = run.status === 0 ? decodeBatch(run.stdout, inputs.length) : null
  if (!rows) {
    return { status: 'unavailable', version, reason: `Python probe ${safeReason(run.error, run.stderr)}`, results: null }
  }
  return { status: 'available', version, results: rows }
}

export function runGoUrlBatch(inputs: string[], options: ProbeOptions = {}): ExternalBatch {
  const bin = options.goBin ?? 'go'
  const goEnv = {
    PATH: process.env.PATH,
    GOCACHE: path.join(os.tmpdir(), 'glasshouse-url-go-cache'),
    GOPROXY: 'off', GOSUMDB: 'off', GOTOOLCHAIN: 'local', GOWORK: 'off',
    GOENV: 'off', CGO_ENABLED: '0',
  }
  const versionProbe = spawnSync(bin, ['version'], {
    encoding: 'utf8', timeout: 5_000, env: goEnv,
  })
  const version = `${versionProbe.stdout ?? ''}${versionProbe.stderr ?? ''}`.trim()
  if (versionProbe.error || versionProbe.status !== 0 || !/^go version go\d+/.test(version)) {
    return { status: 'unavailable', version: null, reason: 'Go toolchain unavailable', results: null }
  }
  const script = helperPath('url_oracle.go')
  if (!script) return { status: 'unavailable', version, reason: 'Go helper missing', results: null }
  const run = spawnSync(bin, ['run', script], {
    input: JSON.stringify(inputs), encoding: 'utf8', timeout: options.timeoutMs ?? 45_000,
    maxBuffer, env: goEnv,
  })
  const rows = run.status === 0 ? decodeBatch(run.stdout, inputs.length) : null
  if (!rows) {
    return { status: 'unavailable', version, reason: `Go probe ${safeReason(run.error, run.stderr)}`, results: null }
  }
  return { status: 'available', version, results: rows }
}
