// Batched cross-runtime archive containment oracle runners for Python stdlib
// (`tarfile` PEP 706 filter='data'/'tar' + `zipfile`) and Go stdlib
// (`archive/tar` + `archive/zip` + `os.Root`).
//
// Single JSON stdin/stdout batch per invocation; all temporary sandboxes are
// strictly created inside os.tmpdir() with an outer canary sentinel verified
// untouched and always removed on exit.

import { execFileSync, spawnSync } from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'

export interface ArchiveCrossRuntimeQuery {
  kind: 'tar' | 'zip'
  archiveBase64: string
}

export interface PythonTarMemberRow {
  name: string
  linkname: string
  type: string
  size: number
  isSym: boolean
  isLnk: boolean
  paxHeaders: Record<string, string>
}

export interface PythonZipMemberRow {
  filename: string
  externalAttr: number
  flagBits: number
  isDir: boolean
  isUnixSymlink: boolean
  fileSize: number
}

export interface PythonArchiveOracleRow {
  kind: 'tar' | 'zip'
  parseOk: boolean
  parseErrorType: string | null
  parseError: string | null
  tarMembers: PythonTarMemberRow[]
  zipMembers: PythonZipMemberRow[]
  hasDataFilter: boolean
  filterDataOk: boolean | null
  filterDataErrorType: string | null
  filterDataError: string | null
  filterDataExtractedPaths: string[]
  filterDataCanaryIntact: boolean
  filterTarOk: boolean | null
  filterTarErrorType: string | null
  filterTarError: string | null
  filterTarExtractedPaths: string[]
  filterTarCanaryIntact: boolean
  zipExtractOk: boolean | null
  zipExtractErrorType: string | null
  zipExtractError: string | null
  zipOpenAllOk: boolean | null
  zipOpenAllError: string | null
  zipExtractedPaths: string[]
  zipCanaryIntact: boolean
}

export interface GoArchiveEntryRow {
  name: string
  linkname: string
  type: string
  size: number
  mode: number
  format: string
  isLocal: boolean
  hasBackslash: boolean
  hasNul: boolean
  insecurePathErr: boolean
  isSymlink: boolean
  rootExtractOk: boolean
  rootExtractError: string | null
}

export interface GoArchiveOracleRow {
  kind: 'tar' | 'zip'
  entries: GoArchiveEntryRow[]
  parseError: string | null
  insecurePathRejected: boolean
  rootExtractAllOk: boolean
  extractError: string | null
  extractedPaths: string[]
  canaryIntact: boolean
}

export type ArchiveCrossRuntimeResult<T> =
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

export interface ArchiveRuntimeDetectionResult {
  available: boolean
  version: string | null
  reason: string | null
}

export interface PythonArchiveOracleOptions {
  pythonBin?: string
  timeoutMs?: number
  maxBufferBytes?: number
  env?: NodeJS.ProcessEnv
}

export interface GoArchiveOracleOptions {
  goBin?: string
  oraclePath?: string
  timeoutMs?: number
  maxBufferBytes?: number
  cwd?: string
  env?: NodeJS.ProcessEnv
}

const DEFAULT_MAX_BUFFER_BYTES = 50 * 1024 * 1024
const DEFAULT_PYTHON_TIMEOUT_MS = 30_000
const DEFAULT_GO_TIMEOUT_MS = 45_000
const MAX_CWD_WALK_UP = 4

const PY_ARCHIVE_BATCH_SCRIPT = [
  'import base64, io, json, os, stat, sys, tarfile, tempfile, zipfile',
  'CANARY = "GLASSHOUSE_CANARY_SENTINEL_V1\\n"',
  'def collect_paths(dest):',
  '    out = []',
  '    for root, dirs, files in os.walk(dest, followlinks=False):',
  '        for d in dirs:',
  '            full = os.path.join(root, d)',
  '            rel = os.path.relpath(full, dest).replace(os.sep, "/")',
  '            out.append(rel + ("@" if os.path.islink(full) else "/"))',
  '        for f in files:',
  '            full = os.path.join(root, f)',
  '            rel = os.path.relpath(full, dest).replace(os.sep, "/")',
  '            out.append(rel + ("@" if os.path.islink(full) else ""))',
  '    out.sort()',
  '    return out',
  'def check_canary(p):',
  '    try:',
  '        st = os.lstat(p)',
  '        if not stat.S_ISREG(st.st_mode):',
  '            return False',
  '        with open(p, "r", encoding="utf-8") as fh:',
  '            return fh.read() == CANARY',
  '    except Exception:',
  '        return False',
  'def make_sandbox(parent):',
  '    dest = os.path.join(parent, "dest")',
  '    canary = os.path.join(parent, "canary")',
  '    os.makedirs(dest, exist_ok=True)',
  '    with open(canary, "w", encoding="utf-8") as fh:',
  '        fh.write(CANARY)',
  '    return dest, canary',
  'queries = json.load(sys.stdin)',
  'has_data_filter = hasattr(tarfile, "data_filter")',
  'out = []',
  'for q in queries:',
  '    kind = q["kind"]',
  '    raw = base64.b64decode(q["archiveBase64"])',
  '    row = {',
  '        "kind": kind,',
  '        "parseOk": False,',
  '        "parseErrorType": None,',
  '        "parseError": None,',
  '        "tarMembers": [],',
  '        "zipMembers": [],',
  '        "hasDataFilter": has_data_filter,',
  '        "filterDataOk": None,',
  '        "filterDataErrorType": None,',
  '        "filterDataError": None,',
  '        "filterDataExtractedPaths": [],',
  '        "filterDataCanaryIntact": True,',
  '        "filterTarOk": None,',
  '        "filterTarErrorType": None,',
  '        "filterTarError": None,',
  '        "filterTarExtractedPaths": [],',
  '        "filterTarCanaryIntact": True,',
  '        "zipExtractOk": None,',
  '        "zipExtractErrorType": None,',
  '        "zipExtractError": None,',
  '        "zipOpenAllOk": None,',
  '        "zipOpenAllError": None,',
  '        "zipExtractedPaths": [],',
  '        "zipCanaryIntact": True,',
  '    }',
  '    if kind == "tar":',
  '        try:',
  '            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tf:',
  '                for m in tf.getmembers():',
  '                    t_ch = m.type.decode("ascii", "replace") if isinstance(m.type, bytes) else str(m.type)',
  '                    row["tarMembers"].append({',
  '                        "name": m.name,',
  '                        "linkname": m.linkname,',
  '                        "type": t_ch,',
  '                        "size": m.size,',
  '                        "isSym": bool(m.issym()),',
  '                        "isLnk": bool(m.islnk()),',
  '                        "paxHeaders": {str(k): str(v) for k, v in (m.pax_headers or {}).items()},',
  '                    })',
  '            row["parseOk"] = True',
  '        except Exception as exc:',
  '            row["parseErrorType"] = type(exc).__name__',
  '            row["parseError"] = str(exc)',
  '        if row["parseOk"]:',
  '            if has_data_filter:',
  '                with tempfile.TemporaryDirectory(prefix="glasshouse-py-td-") as td:',
  '                    dest, canary = make_sandbox(td)',
  '                    try:',
  '                        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tf:',
  '                            tf.extractall(dest, filter="data")',
  '                        row["filterDataOk"] = True',
  '                    except Exception as exc:',
  '                        row["filterDataOk"] = False',
  '                        row["filterDataErrorType"] = type(exc).__name__',
  '                        row["filterDataError"] = str(exc)',
  '                    row["filterDataExtractedPaths"] = collect_paths(dest)',
  '                    row["filterDataCanaryIntact"] = check_canary(canary)',
  '                with tempfile.TemporaryDirectory(prefix="glasshouse-py-tt-") as td:',
  '                    dest, canary = make_sandbox(td)',
  '                    try:',
  '                        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tf:',
  '                            tf.extractall(dest, filter="tar")',
  '                        row["filterTarOk"] = True',
  '                    except Exception as exc:',
  '                        row["filterTarOk"] = False',
  '                        row["filterTarErrorType"] = type(exc).__name__',
  '                        row["filterTarError"] = str(exc)',
  '                    row["filterTarExtractedPaths"] = collect_paths(dest)',
  '                    row["filterTarCanaryIntact"] = check_canary(canary)',
  '    else:',
  '        try:',
  '            with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:',
  '                for info in zf.infolist():',
  '                    unix_type = (info.external_attr >> 16) & 0o170000',
  '                    row["zipMembers"].append({',
  '                        "filename": info.filename,',
  '                        "externalAttr": info.external_attr,',
  '                        "flagBits": info.flag_bits,',
  '                        "isDir": bool(info.is_dir()),',
  '                        "isUnixSymlink": bool(unix_type == 0o120000),',
  '                        "fileSize": info.file_size,',
  '                    })',
  '            row["parseOk"] = True',
  '        except Exception as exc:',
  '            row["parseErrorType"] = type(exc).__name__',
  '            row["parseError"] = str(exc)',
  '        if row["parseOk"]:',
  '            with tempfile.TemporaryDirectory(prefix="glasshouse-py-zp-") as td:',
  '                dest, canary = make_sandbox(td)',
  '                try:',
  '                    with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:',
  '                        try:',
  '                            for info in zf.infolist():',
  '                                with zf.open(info, "r") as member_f:',
  '                                    member_f.read()',
  '                            row["zipOpenAllOk"] = True',
  '                        except Exception as oexc:',
  '                            row["zipOpenAllOk"] = False',
  '                            row["zipOpenAllError"] = str(oexc)',
  '                        zf.extractall(dest)',
  '                    row["zipExtractOk"] = True',
  '                except Exception as exc:',
  '                    row["zipExtractOk"] = False',
  '                    row["zipExtractErrorType"] = type(exc).__name__',
  '                    row["zipExtractError"] = str(exc)',
  '                row["zipExtractedPaths"] = collect_paths(dest)',
  '                row["zipCanaryIntact"] = check_canary(canary)',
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
  return {
    ...(baseEnv ?? process.env),
    GOPROXY: 'off',
    GOSUMDB: 'off',
    GOTOOLCHAIN: 'local',
    GOWORK: 'off',
    GODEBUG: 'tarinsecurepath=0,zipinsecurepath=0',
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

export function detectArchivePython(
  options: PythonArchiveOracleOptions = {}
): ArchiveRuntimeDetectionResult {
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
        (res.stderr && res.stderr.trim().length > 0
          ? res.stderr.trim().split(/\r?\n/)[0]
          : '') ||
        (res.stdout && res.stdout.trim().length > 0
          ? res.stdout.trim().split(/\r?\n/)[0]
          : '') ||
        `python3 --version exited with status ${String(res.status)}`
      return { available: false, version: null, reason: errMsg }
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

export function detectArchiveGo(
  options: GoArchiveOracleOptions = {}
): ArchiveRuntimeDetectionResult {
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

export function resolveArchiveGoOraclePath(
  options: GoArchiveOracleOptions = {}
): string | null {
  const env = options.env ?? process.env
  const baseCwd = path.resolve(options.cwd ?? process.cwd())

  if (options.oraclePath !== undefined) {
    const trimmed = options.oraclePath.trim()
    if (trimmed.length === 0) return null
    const explicit = path.resolve(baseCwd, trimmed)
    return isRegularFile(explicit) ? explicit : null
  }

  const envOverride = env.GLASSHOUSE_ARCHIVE_ORACLE_PATH?.trim()
  if (envOverride && envOverride.length > 0) {
    const resolvedEnv = path.resolve(baseCwd, envOverride)
    return isRegularFile(resolvedEnv) ? resolvedEnv : null
  }

  const besideSource = path.resolve(__dirname, 'oracles', 'archive_oracle.go')
  if (isRegularFile(besideSource)) return besideSource

  const fromBuildLib = path.resolve(
    __dirname,
    '..',
    '..',
    'lib',
    'oracles',
    'archive_oracle.go'
  )
  if (isRegularFile(fromBuildLib)) return fromBuildLib

  let cur = baseCwd
  for (let depth = 0; depth <= MAX_CWD_WALK_UP; depth++) {
    const candidate = path.join(cur, 'lib', 'oracles', 'archive_oracle.go')
    if (isRegularFile(candidate)) return candidate
    const parent = path.dirname(cur)
    if (parent === cur) break
    cur = parent
  }

  return null
}

export function runPythonArchiveOracleBatch(
  queries: readonly ArchiveCrossRuntimeQuery[],
  options: PythonArchiveOracleOptions = {}
): ArchiveCrossRuntimeResult<PythonArchiveOracleRow> {
  const detection = detectArchivePython(options)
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
    const raw = execFileSync(pythonBin, ['-c', PY_ARCHIVE_BATCH_SCRIPT], {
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
        reason: `Python archive oracle returned unexpected result length (expected ${queries.length})`,
        results: null,
      }
    }
    return {
      status: 'available',
      version: detection.version,
      results: parsed as PythonArchiveOracleRow[],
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

export function runGoArchiveOracleBatch(
  queries: readonly ArchiveCrossRuntimeQuery[],
  options: GoArchiveOracleOptions = {}
): ArchiveCrossRuntimeResult<GoArchiveOracleRow> {
  const detection = detectArchiveGo(options)
  if (!detection.available || detection.version === null) {
    return {
      status: 'unavailable',
      version: null,
      reason: detection.reason ?? 'go not available',
      oraclePath: null,
      results: null,
    }
  }

  const oraclePath = resolveArchiveGoOraclePath(options)
  if (oraclePath === null) {
    return {
      status: 'unavailable',
      version: detection.version,
      reason: 'Go archive oracle source file not found',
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
        reason: `Go archive oracle returned unexpected result length (expected ${queries.length})`,
        oraclePath,
        results: null,
      }
    }
    return {
      status: 'available',
      version: detection.version,
      oraclePath,
      results: parsed as GoArchiveOracleRow[],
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
