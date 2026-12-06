// Batched cross-runtime CIDR/IP oracle runners for Python stdlib `ipaddress`
// and Go stdlib `net/netip` (single JSON stdin/stdout batch per invocation).

import { execFileSync, spawnSync } from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'

export interface CrossRuntimeQuery {
  ip: string
  cidr: string
}

export interface PythonIpOracleRow {
  ipValid: boolean
  ipFamily: 4 | 6 | null
  ipCanonical: string | null
  ipZone: string | null
  ipIs4In6: boolean | null
  ipError: string | null
  strictCidrValid: boolean
  strictCidrFamily: 4 | 6 | null
  strictCidrCanonical: string | null
  strictCidrError: string | null
  strictContains: boolean | null
  maskedCidrValid: boolean
  maskedCidrFamily: 4 | 6 | null
  maskedCidrCanonical: string | null
  maskedCidrError: string | null
  maskedContains: boolean | null
}

export interface GoNetipOracleRow {
  ipValid: boolean
  ipFamily: 4 | 6 | null
  ipCanonical: string | null
  ipZone: string | null
  ipIs4In6: boolean | null
  ipError: string | null
  cidrValid: boolean
  cidrFamily: 4 | 6 | null
  cidrCanonical: string | null
  cidrIsCanonical: boolean | null
  cidrError: string | null
  prefixContains: boolean | null
  maskedContains: boolean | null
}

export type CrossRuntimeOracleResult<T> =
  | {
      status: 'available'
      version: string
      oraclePath?: string
      results: T[]
    }
  | {
      status: 'unavailable'
      version: string | null
      reason: string
      oraclePath?: string | null
      results: null
    }

export interface RuntimeDetectionResult {
  available: boolean
  version: string | null
  reason: string | null
}

export interface PythonOracleOptions {
  pythonBin?: string
  timeoutMs?: number
  maxBufferBytes?: number
  env?: NodeJS.ProcessEnv
}

export interface GoOracleOptions {
  goBin?: string
  oraclePath?: string
  timeoutMs?: number
  maxBufferBytes?: number
  cwd?: string
  env?: NodeJS.ProcessEnv
}

const DEFAULT_MAX_BUFFER_BYTES = 50 * 1024 * 1024
const DEFAULT_PYTHON_TIMEOUT_MS = 15_000
const DEFAULT_GO_TIMEOUT_MS = 30_000
const MAX_CWD_WALK_UP = 4

const PY_BATCH_SCRIPT = [
  'import ipaddress, json, sys',
  'queries = json.load(sys.stdin)',
  'out = []',
  'for q in queries:',
  '    ip_s = q["ip"]',
  '    cidr_s = q["cidr"]',
  '    row = {',
  '        "ipValid": False, "ipFamily": None, "ipCanonical": None,',
  '        "ipZone": None, "ipIs4In6": None, "ipError": None,',
  '        "strictCidrValid": False, "strictCidrFamily": None, "strictCidrCanonical": None,',
  '        "strictCidrError": None, "strictContains": None,',
  '        "maskedCidrValid": False, "maskedCidrFamily": None, "maskedCidrCanonical": None,',
  '        "maskedCidrError": None, "maskedContains": None,',
  '    }',
  '    addr = None',
  '    try:',
  '        addr = ipaddress.ip_address(ip_s)',
  '        row["ipValid"] = True',
  '        row["ipFamily"] = addr.version',
  '        row["ipCanonical"] = addr.compressed',
  '        row["ipZone"] = getattr(addr, "scope_id", None)',
  '        row["ipIs4In6"] = (getattr(addr, "ipv4_mapped", None) is not None) if addr.version == 6 else False',
  '    except Exception as exc:',
  '        row["ipError"] = str(exc)',
  '    try:',
  '        snet = ipaddress.ip_network(cidr_s, strict=True)',
  '        row["strictCidrValid"] = True',
  '        row["strictCidrFamily"] = snet.version',
  '        row["strictCidrCanonical"] = snet.compressed',
  '        if addr is not None:',
  '            row["strictContains"] = bool(addr in snet)',
  '    except Exception as exc:',
  '        row["strictCidrError"] = str(exc)',
  '    try:',
  '        mnet = ipaddress.ip_network(cidr_s, strict=False)',
  '        row["maskedCidrValid"] = True',
  '        row["maskedCidrFamily"] = mnet.version',
  '        row["maskedCidrCanonical"] = mnet.compressed',
  '        if addr is not None:',
  '            row["maskedContains"] = bool(addr in mnet)',
  '    except Exception as exc:',
  '        row["maskedCidrError"] = str(exc)',
  '    out.append(row)',
  'json.dump(out, sys.stdout)',
].join('\n')

function formatExecError(err: unknown): string {
  if (err && typeof err === 'object') {
    const e = err as { message?: string; stderr?: string | Buffer }
    const stderrStr =
      typeof e.stderr === 'string'
        ? e.stderr.trim()
        : Buffer.isBuffer(e.stderr)
          ? e.stderr.toString('utf8').trim()
          : ''
    if (stderrStr.length > 0) {
      return stderrStr.split(/\r?\n/)[0]
    }
    if (typeof e.message === 'string' && e.message.trim().length > 0) {
      return e.message.trim().split(/\r?\n/)[0]
    }
  }
  return String(err)
}

function buildOfflineGoEnv(baseEnv?: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  // Preserve host GOCACHE and CGO_ENABLED while enforcing strictly offline
  // compilation and isolating from ambient GOTOOLCHAIN / GOWORK / go.mod leaks.
  return {
    ...(baseEnv ?? process.env),
    GOPROXY: 'off',
    GOSUMDB: 'off',
    GOTOOLCHAIN: 'local',
    GOWORK: 'off',
  }
}

function isRegularFile(filePath: string): boolean {
  try {
    return fs.statSync(filePath).isFile()
  } catch {
    return false
  }
}

function resolveDetectTimeoutMs(timeoutMs: number | undefined): number {
  return timeoutMs !== undefined ? Math.min(5_000, timeoutMs) : 5_000
}

export function detectPython(options: PythonOracleOptions = {}): RuntimeDetectionResult {
  const pythonBin = options.pythonBin ?? 'python3'
  const env = options.env ?? process.env
  const timeout = resolveDetectTimeoutMs(options.timeoutMs)
  try {
    const res = spawnSync(pythonBin, ['--version'], {
      encoding: 'utf8',
      timeout,
      stdio: ['ignore', 'pipe', 'pipe'],
      env,
    })
    if (res.error) {
      return {
        available: false,
        version: null,
        reason: formatExecError(res.error),
      }
    }
    if (res.status !== 0) {
      const errMsg =
        (res.stderr && res.stderr.trim().length > 0 ? res.stderr.trim().split(/\r?\n/)[0] : '') ||
        (res.stdout && res.stdout.trim().length > 0 ? res.stdout.trim().split(/\r?\n/)[0] : '') ||
        `python3 --version exited with status ${String(res.status)}`
      return {
        available: false,
        version: null,
        reason: errMsg,
      }
    }
    const version = (res.stdout ?? '').trim() || (res.stderr ?? '').trim()
    if (version.length > 0) {
      return { available: true, version, reason: null }
    }
    return {
      available: false,
      version: null,
      reason: 'python3 --version produced empty output',
    }
  } catch (err) {
    return {
      available: false,
      version: null,
      reason: formatExecError(err),
    }
  }
}

export function detectGo(options: GoOracleOptions = {}): RuntimeDetectionResult {
  const goBin = options.goBin ?? 'go'
  const env = buildOfflineGoEnv(options.env)
  const timeout = resolveDetectTimeoutMs(options.timeoutMs)
  try {
    const out = execFileSync(goBin, ['version'], {
      encoding: 'utf8',
      timeout,
      stdio: ['ignore', 'pipe', 'pipe'],
      env,
    })
    const version = out.trim()
    if (version.length > 0) {
      return { available: true, version, reason: null }
    }
    return {
      available: false,
      version: null,
      reason: 'go version produced empty output',
    }
  } catch (err) {
    return {
      available: false,
      version: null,
      reason: formatExecError(err),
    }
  }
}

export function resolveGoOraclePath(options: GoOracleOptions = {}): string | null {
  const env = options.env ?? process.env
  const baseCwd = path.resolve(options.cwd ?? process.cwd())

  // 1. Explicit override: never silently fall back if caller named a path.
  if (options.oraclePath !== undefined) {
    const trimmed = options.oraclePath.trim()
    if (trimmed.length === 0) {
      return null
    }
    const explicit = path.resolve(baseCwd, trimmed)
    return isRegularFile(explicit) ? explicit : null
  }

  // 2. Environment variable override: explicit, no silent fallback.
  const envOverride = env.GLASSHOUSE_NETIP_ORACLE_PATH?.trim()
  if (envOverride && envOverride.length > 0) {
    const resolvedEnv = path.resolve(baseCwd, envOverride)
    return isRegularFile(resolvedEnv) ? resolvedEnv : null
  }

  // 3. Direct source layout: lib/oracles/netip_oracle.go beside lib/*.ts
  const besideSource = path.resolve(__dirname, 'oracles', 'netip_oracle.go')
  if (isRegularFile(besideSource)) {
    return besideSource
  }

  // 4. Compiled .build/lib/ layout relative to repo root
  const fromBuildLib = path.resolve(__dirname, '..', '..', 'lib', 'oracles', 'netip_oracle.go')
  if (isRegularFile(fromBuildLib)) {
    return fromBuildLib
  }

  // 5. Bounded upward walk from cwd (handles isolated verifier tsc --outDir builds)
  let cur = baseCwd
  for (let depth = 0; depth <= MAX_CWD_WALK_UP; depth++) {
    const candidate = path.join(cur, 'lib', 'oracles', 'netip_oracle.go')
    if (isRegularFile(candidate)) {
      return candidate
    }
    const parent = path.dirname(cur)
    if (parent === cur) {
      break
    }
    cur = parent
  }

  return null
}

export function runPythonIpOracleBatch(
  queries: readonly CrossRuntimeQuery[],
  options: PythonOracleOptions = {}
): CrossRuntimeOracleResult<PythonIpOracleRow> {
  const detection = detectPython(options)
  if (!detection.available || detection.version === null) {
    return {
      status: 'unavailable',
      version: null,
      reason: detection.reason ?? 'python3 not available',
      results: null,
    }
  }

  if (queries.length === 0) {
    return {
      status: 'available',
      version: detection.version,
      results: [],
    }
  }

  const pythonBin = options.pythonBin ?? 'python3'
  const env = options.env ?? process.env
  const timeout = options.timeoutMs ?? DEFAULT_PYTHON_TIMEOUT_MS
  const maxBuffer = options.maxBufferBytes ?? DEFAULT_MAX_BUFFER_BYTES

  try {
    const raw = execFileSync(pythonBin, ['-c', PY_BATCH_SCRIPT], {
      input: JSON.stringify(queries),
      encoding: 'utf8',
      timeout,
      maxBuffer,
      stdio: ['pipe', 'pipe', 'pipe'],
      env,
    })
    const parsed: unknown = JSON.parse(raw)
    if (!Array.isArray(parsed) || parsed.length !== queries.length) {
      return {
        status: 'unavailable',
        version: detection.version,
        reason: `Python oracle returned unexpected result length (expected ${queries.length})`,
        results: null,
      }
    }
    return {
      status: 'available',
      version: detection.version,
      results: parsed as PythonIpOracleRow[],
    }
  } catch (err) {
    return {
      status: 'unavailable',
      version: detection.version,
      reason: formatExecError(err),
      results: null,
    }
  }
}

export function runGoNetipOracleBatch(
  queries: readonly CrossRuntimeQuery[],
  options: GoOracleOptions = {}
): CrossRuntimeOracleResult<GoNetipOracleRow> {
  const detection = detectGo(options)
  if (!detection.available || detection.version === null) {
    return {
      status: 'unavailable',
      version: null,
      reason: detection.reason ?? 'go not available',
      oraclePath: null,
      results: null,
    }
  }

  const oraclePath = resolveGoOraclePath(options)
  if (oraclePath === null) {
    return {
      status: 'unavailable',
      version: detection.version,
      reason: 'Go net/netip oracle source file not found',
      oraclePath: null,
      results: null,
    }
  }

  if (queries.length === 0) {
    return {
      status: 'available',
      version: detection.version,
      oraclePath,
      results: [],
    }
  }

  const goBin = options.goBin ?? 'go'
  const timeout = options.timeoutMs ?? DEFAULT_GO_TIMEOUT_MS
  const maxBuffer = options.maxBufferBytes ?? DEFAULT_MAX_BUFFER_BYTES
  const goEnv = buildOfflineGoEnv(options.env)

  try {
    const raw = execFileSync(goBin, ['run', oraclePath], {
      cwd: path.dirname(oraclePath),
      input: JSON.stringify(queries),
      encoding: 'utf8',
      timeout,
      maxBuffer,
      stdio: ['pipe', 'pipe', 'pipe'],
      env: goEnv,
    })
    const parsed: unknown = JSON.parse(raw)
    if (!Array.isArray(parsed) || parsed.length !== queries.length) {
      return {
        status: 'unavailable',
        version: detection.version,
        reason: `Go net/netip oracle returned unexpected result length (expected ${queries.length})`,
        oraclePath,
        results: null,
      }
    }
    return {
      status: 'available',
      version: detection.version,
      oraclePath,
      results: parsed as GoNetipOracleRow[],
    }
  } catch (err) {
    return {
      status: 'unavailable',
      version: detection.version,
      reason: formatExecError(err),
      oraclePath,
      results: null,
    }
  }
}
