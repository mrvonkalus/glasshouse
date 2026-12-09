import { spawnSync } from 'node:child_process'
import os from 'node:os'
import path from 'node:path'
import { isTypedNode, normalizeYamlValue, type TypedNode } from './yaml-typed-ast'

export type YamlParserId = 'js-yaml' | 'yaml' | 'pyyaml' | 'ruamel.yaml' | 'go-yaml.v3'
export interface ParserResult { node: TypedNode; error: string | null }
export interface ParserBatch {
  id: YamlParserId
  version: string | null
  runtimeVersion: string | null
  status: 'available' | 'unavailable'
  reason: string | null
  results: ParserResult[] | null
}
export interface YamlAdapterOptions {
  pythonExecutable?: string
  goExecutable?: string
  skipExternal?: boolean
}

const jsYaml = require('js-yaml') as { load: (document: string) => unknown }
const yaml = require('yaml') as { parse: (document: string, options?: Record<string, unknown>) => unknown }

function errorResult(exception: unknown): ParserResult {
  return {
    node: { kind: 'error', code: 'parse-error' },
    error: (exception instanceof Error ? exception.message : String(exception)).split('\n')[0].slice(0, 400),
  }
}

function runJs(document: string, parse: (document: string) => unknown): ParserResult {
  try {
    return { node: normalizeYamlValue(parse(document)), error: null }
  } catch (exception) {
    return errorResult(exception)
  }
}

function validResults(value: unknown, expectedLength: number): value is ParserResult[] {
  return Array.isArray(value) && value.length === expectedLength && value.every(
    row => !!row && typeof row === 'object' && isTypedNode(row.node) &&
      (row.error === null || typeof row.error === 'string')
  )
}

function unavailable(id: YamlParserId, reason: string): ParserBatch {
  return { id, version: null, runtimeVersion: null, status: 'unavailable', reason, results: null }
}

function pythonBatches(documents: string[], options: YamlAdapterOptions): ParserBatch[] {
  const executable = options.pythonExecutable ?? process.env.YAML_PYTHON ?? 'python3'
  const script = path.resolve(__dirname, '../../lib/yaml-python-oracle.py')
  const child = spawnSync(executable, [script], {
    input: JSON.stringify({ documents }), encoding: 'utf8', timeout: 15_000,
    maxBuffer: 8 * 1024 * 1024,
  })
  if (child.error || child.status !== 0) {
    const reason = child.error?.message ?? `Python oracle exited ${child.status}: ${child.stderr.trim().slice(0, 200)}`
    return [unavailable('pyyaml', reason), unavailable('ruamel.yaml', reason)]
  }
  try {
    const data = JSON.parse(child.stdout) as {
      pythonVersion?: string
      parsers?: Record<string, { status?: string; version?: string | null; reason?: string; results?: unknown }>
    }
    return (['pyyaml', 'ruamel.yaml'] as const).map(id => {
      const source = data.parsers?.[id === 'ruamel.yaml' ? 'ruamel' : id]
      if (!source || source.status !== 'available' || !validResults(source.results, documents.length)) {
        return unavailable(id, source?.reason ?? 'Python parser returned an invalid or unavailable batch')
      }
      return {
        id, status: 'available' as const, version: source.version ?? null,
        runtimeVersion: data.pythonVersion ?? null, reason: null, results: source.results,
      }
    })
  } catch (exception) {
    const reason = `Invalid Python oracle JSON: ${String(exception)}`
    return [unavailable('pyyaml', reason), unavailable('ruamel.yaml', reason)]
  }
}

function goBatch(documents: string[], options: YamlAdapterOptions): ParserBatch {
  const executable = options.goExecutable ?? process.env.YAML_GO ?? 'go'
  const detection = spawnSync(executable, ['version'], { encoding: 'utf8', timeout: 3_000 })
  if (detection.error || detection.status !== 0 || !/^go version go\d/.test(detection.stdout)) {
    return unavailable('go-yaml.v3', detection.error?.message ?? 'Go toolchain unavailable')
  }
  const cwd = path.resolve(__dirname, '../../lib/oracles/yaml')
  const cacheRoot = path.join(os.tmpdir(), 'glasshouse-yaml-go-cache')
  const child = spawnSync(executable, ['run', '-mod=readonly', '.'], {
    cwd, input: JSON.stringify({ documents }), encoding: 'utf8', timeout: 45_000,
    maxBuffer: 8 * 1024 * 1024,
    env: {
      ...process.env,
      GOCACHE: process.env.GOCACHE ?? path.join(cacheRoot, 'build'),
      GOMODCACHE: process.env.GOMODCACHE ?? path.join(cacheRoot, 'mod'),
      GOWORK: 'off',
      GOTOOLCHAIN: 'local',
    },
  })
  if (child.error || child.status !== 0) {
    return unavailable('go-yaml.v3', child.error?.message ??
      `Go oracle exited ${child.status}: ${child.stderr.trim().slice(0, 300)}`)
  }
  try {
    const data = JSON.parse(child.stdout) as { goVersion?: string; results?: unknown }
    if (!validResults(data.results, documents.length)) {
      return unavailable('go-yaml.v3', 'Go oracle returned an invalid batch')
    }
    return { id: 'go-yaml.v3', status: 'available', version: '3.0.1',
      runtimeVersion: data.goVersion ?? null, reason: null, results: data.results }
  } catch (exception) {
    return unavailable('go-yaml.v3', `Invalid Go oracle JSON: ${String(exception)}`)
  }
}

/** One bounded batch per external runtime; no shells or per-case subprocesses. */
export function runYamlAdapters(documents: string[], options: YamlAdapterOptions = {}): ParserBatch[] {
  if (documents.length > 1_000 || documents.some(doc => doc.length > 4_096)) {
    throw new RangeError('YAML corpus exceeds 1,000 documents or 4,096 characters per document')
  }
  const batches: ParserBatch[] = [
    {
      id: 'js-yaml', version: require('js-yaml/package.json').version,
      runtimeVersion: process.version,
      status: 'available', reason: null,
      results: documents.map(doc => runJs(doc, jsYaml.load)),
    },
    {
      id: 'yaml', version: require('yaml/package.json').version,
      runtimeVersion: process.version,
      status: 'available', reason: null,
      results: documents.map(doc => runJs(doc, text => yaml.parse(text, {
        version: '1.2', uniqueKeys: true, merge: false, maxAliasCount: 100,
      }))),
    },
  ]
  if (options.skipExternal) {
    batches.push(unavailable('pyyaml', 'Skipped by option'))
    batches.push(unavailable('ruamel.yaml', 'Skipped by option'))
    batches.push(unavailable('go-yaml.v3', 'Skipped by option'))
  } else {
    batches.push(...pythonBatches(documents, options), goBatch(documents, options))
  }
  return batches
}
