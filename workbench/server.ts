import { spawn, type ChildProcess } from 'node:child_process'
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto'
import fs from 'node:fs'
import http, { type IncomingMessage, type ServerResponse } from 'node:http'
import path from 'node:path'
import { type AddressInfo } from 'node:net'
import {
  EXPERIMENT_SCHEMA_VERSION,
  manifestDigest,
  parseRunEvent,
  runIdForManifest,
  type ExperimentManifest,
  type ExperimentReport,
  type RunEvent,
} from '../lib/experiment-contract'
import { cidrExperimentManifest, globExperimentManifest } from '../lib/experiment-adapters'
import { buildEvidenceBundle } from './bundle'
import { renderLiveShell } from './live'
import { renderReportMarkdown } from './report'
import { renderStandalone } from './ui/render'

const HOST = '127.0.0.1'
const MAX_REQUEST_BYTES = 1024
const MAX_WORKER_STREAM_BYTES = 8 * 1024 * 1024
const MAX_WORKER_MESSAGE_BYTES = 4 * 1024 * 1024
const MAX_REPORT_BYTES = 4 * 1024 * 1024
const MAX_HTTP_OUTPUT_BYTES = 8 * 1024 * 1024
const MAX_WORKER_TEXT_BYTES = 16 * 1024
const MAX_WITNESS_EVENTS = 100
const MAX_EVENT_CLIENTS = 4
const MAX_RETAINED_RUNS = 3
const DEFAULT_RUN_TIMEOUT_MS = 60_000

class HttpError extends Error {
  constructor(readonly status: number, message: string) { super(message) }
}

type RunStatus = 'running' | 'completed' | 'failed' | 'cancelled' | 'timed-out'

interface RunRecord {
  executionId: string
  manifest: ExperimentManifest
  runId: string
  status: RunStatus
  child: ChildProcess
  controller: AbortController
  timer: NodeJS.Timeout
  killTimer?: NodeJS.Timeout
  events: RunEvent[]
  subscribers: Set<ServerResponse>
  report?: ExperimentReport
  streamBytes: number
  textBytes: number
  witnessEvents: number
  childClosed: boolean
}

export interface WorkbenchServer {
  url: string
  port: number
  /** Programmatic launch secret for local integration tests. Never printed by main(). */
  token: string
  close(): Promise<void>
}

function safeEqual(left: string | undefined, right: string): boolean {
  if (left === undefined) return false
  const a = Buffer.from(left)
  const b = Buffer.from(right)
  return a.length === b.length && timingSafeEqual(a, b)
}

function htmlCsp(html: string): string {
  const hashes = (tag: string): string[] => [...html.matchAll(new RegExp(`<${tag}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${tag}>`, 'g'))]
    .map(match => `'sha256-${createHash('sha256').update(match[1]).digest('base64')}'`)
  return [
    "default-src 'none'",
    `script-src ${hashes('script').join(' ') || "'none'"}`,
    `style-src ${hashes('style').join(' ') || "'none'"}`,
    "connect-src 'self'",
    "img-src 'none'",
    "font-src 'none'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'",
  ].join('; ')
}

function baseHeaders(contentType: string): Record<string, string> {
  return {
    'Content-Type': contentType,
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'Cross-Origin-Opener-Policy': 'same-origin',
  }
}

function send(res: ServerResponse, status: number, contentType: string, body: string | Buffer, extra: Record<string, string> = {}): void {
  const bytes = Buffer.isBuffer(body) ? body : Buffer.from(body, 'utf8')
  if (bytes.length > MAX_HTTP_OUTPUT_BYTES) throw new HttpError(413, 'Response exceeds output limit')
  res.writeHead(status, { ...baseHeaders(contentType), 'Content-Length': String(bytes.length), ...extra })
  res.end(bytes)
}

function sendJson(res: ServerResponse, status: number, value: unknown): void {
  send(res, status, 'application/json; charset=utf-8', `${JSON.stringify(value)}\n`)
}

function sendHtml(res: ServerResponse, html: string): void {
  send(res, 200, 'text/html; charset=utf-8', html, { 'Content-Security-Policy': htmlCsp(html) })
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  if (!/^application\/json(?:;|$)/i.test(String(req.headers['content-type'] ?? ''))) {
    throw new HttpError(415, 'Content-Type must be application/json')
  }
  const declared = Number(req.headers['content-length'])
  if (Number.isFinite(declared) && declared > MAX_REQUEST_BYTES) throw new HttpError(413, 'Request body too large')
  const chunks: Buffer[] = []
  let size = 0
  for await (const part of req) {
    const chunk = Buffer.isBuffer(part) ? part : Buffer.from(part)
    size += chunk.length
    if (size > MAX_REQUEST_BYTES) throw new HttpError(413, 'Request body too large')
    chunks.push(chunk)
  }
  let value: unknown
  try { value = JSON.parse(Buffer.concat(chunks, size).toString('utf8')) as unknown }
  catch { throw new HttpError(400, 'Invalid JSON body') }
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new HttpError(400, 'JSON body must be an object')
  }
  return value as Record<string, unknown>
}

async function requireEmptyBody(req: IncomingMessage): Promise<void> {
  if (req.headers['content-length'] !== undefined && req.headers['content-length'] !== '0') {
    throw new HttpError(413, 'This route does not accept a request body')
  }
  for await (const chunk of req) {
    if (Buffer.byteLength(chunk) > 0) throw new HttpError(413, 'This route does not accept a request body')
  }
}

function stopProcess(record: RunRecord, signal: NodeJS.Signals): void {
  if (record.child.pid) {
    try {
      if (process.platform !== 'win32') process.kill(-record.child.pid, signal)
      else record.child.kill(signal)
      return
    } catch { /* A worker can exit just before cancellation. */ }
  }
  try { record.child.kill(signal) } catch { /* Already exited. */ }
}

function sseLine(event: RunEvent): string {
  return `id: ${event.sequence}\nevent: ${event.type}\ndata: ${JSON.stringify(event)}\n\n`
}

function publish(record: RunRecord, event: RunEvent): void {
  record.events.push(event)
  const line = sseLine(event)
  for (const res of record.subscribers) {
    if (res.destroyed || res.writableLength > MAX_WORKER_MESSAGE_BYTES) {
      res.destroy()
      record.subscribers.delete(res)
      continue
    }
    res.write(line)
    if (event.type === 'run-completed' || event.type === 'run-failed') {
      res.end()
      record.subscribers.delete(res)
    }
  }
}

export async function startWorkbenchServer(options: { runTimeoutMs?: number } = {}): Promise<WorkbenchServer> {
  const requestedTimeout = options.runTimeoutMs ?? DEFAULT_RUN_TIMEOUT_MS
  if (!Number.isSafeInteger(requestedTimeout) || requestedTimeout <= 0 || requestedTimeout > DEFAULT_RUN_TIMEOUT_MS) {
    throw new Error('runTimeoutMs must be between 1 and 60000')
  }
  const token = randomBytes(32).toString('hex')
  const records = new Map<string, RunRecord>()
  let active: RunRecord | null = null
  let expectedHost = ''
  let expectedOrigin = ''
  let closing = false

  function terminal(record: RunRecord, status: RunStatus, event: RunEvent): void {
    if (record.status !== 'running') return
    record.status = status
    clearTimeout(record.timer)
    publish(record, event)
    record.killTimer = setTimeout(() => {
      if (!record.childClosed) stopProcess(record, 'SIGKILL')
    }, 1000)
    record.killTimer.unref()
  }

  function failRun(record: RunRecord, status: RunStatus, code: string, message: string, terminate = true): void {
    if (record.status !== 'running') return
    const event = parseRunEvent({
      schemaVersion: EXPERIMENT_SCHEMA_VERSION,
      type: 'run-failed',
      runId: record.runId,
      sequence: record.events.length,
      error: { code, message: message.slice(0, 1000) },
    })
    terminal(record, status, event)
    if (terminate) {
      stopProcess(record, 'SIGTERM')
      record.controller.abort()
    }
  }

  function receiveWorkerMessage(record: RunRecord, message: unknown): void {
    if (record.status !== 'running') return
    let wire: string
    try { wire = JSON.stringify(message) }
    catch { failRun(record, 'failed', 'INVALID_WORKER_OUTPUT', 'Worker sent non-JSON output'); return }
    const size = Buffer.byteLength(wire)
    record.streamBytes += size
    if (size > MAX_WORKER_MESSAGE_BYTES || record.streamBytes > MAX_WORKER_STREAM_BYTES) {
      failRun(record, 'failed', 'OUTPUT_LIMIT', 'Worker event output exceeded limit')
      return
    }
    if (typeof message !== 'object' || message === null || !('type' in message)) {
      failRun(record, 'failed', 'INVALID_WORKER_OUTPUT', 'Worker message is invalid')
      return
    }
    if (message.type === 'worker-error') {
      const error = 'error' in message && typeof message.error === 'string' ? message.error : 'Worker failed'
      failRun(record, 'failed', 'WORKER_ERROR', error)
      return
    }
    if (message.type !== 'event' || !('event' in message)) {
      failRun(record, 'failed', 'INVALID_WORKER_OUTPUT', 'Worker message type is invalid')
      return
    }
    let event: RunEvent
    try { event = parseRunEvent(message.event) }
    catch { failRun(record, 'failed', 'INVALID_WORKER_EVENT', 'Worker event did not pass schema validation'); return }
    if (event.runId !== record.runId || event.sequence !== record.events.length ||
        (record.events.length === 0 && event.type !== 'run-started') ||
        (record.events.length > 0 && event.type === 'run-started')) {
      failRun(record, 'failed', 'INVALID_WORKER_EVENT', 'Worker event run ID or sequence is invalid')
      return
    }
    if (event.type === 'run-started' && manifestDigest(event.manifest) !== manifestDigest(record.manifest)) {
      failRun(record, 'failed', 'INVALID_WORKER_EVENT', 'Worker changed the manifest')
      return
    }
    if (event.type === 'witness-found' && ++record.witnessEvents > MAX_WITNESS_EVENTS) {
      failRun(record, 'failed', 'OUTPUT_LIMIT', 'Worker emitted too many witness events')
      return
    }
    if (event.type === 'witness-found') {
      const actors = new Set(record.manifest.subjects.map(item => item.id))
      if (event.witness.decisions.some(decision => !actors.has(decision.actorId))) {
        failRun(record, 'failed', 'INVALID_WORKER_EVENT', 'Worker witness references an unknown actor')
        return
      }
    }
    if (event.type === 'run-completed') {
      const report = event.report
      const reportBytes = Buffer.byteLength(JSON.stringify(report))
      if (reportBytes > MAX_REPORT_BYTES || manifestDigest(report.manifest) !== manifestDigest(record.manifest)) {
        failRun(record, 'failed', 'INVALID_WORKER_REPORT', 'Worker report exceeded limit or changed manifest')
        return
      }
      const streamedWitnesses = record.events.filter(item => item.type === 'witness-found')
      if (streamedWitnesses.length !== Math.min(report.witnesses.length, MAX_WITNESS_EVENTS) ||
          streamedWitnesses.some((item, index) => item.type !== 'witness-found' ||
            JSON.stringify(item.witness) !== JSON.stringify(report.witnesses[index]))) {
        failRun(record, 'failed', 'INVALID_WORKER_REPORT', 'Worker witness events disagree with final report')
        return
      }
      const progress = record.events.filter(item => item.type === 'progress')
      if (progress.length !== 1 || progress[0].type !== 'progress' ||
          progress[0].checked !== report.summary.casesChecked ||
          progress[0].total !== report.summary.casesChecked) {
        failRun(record, 'failed', 'INVALID_WORKER_REPORT', 'Worker progress disagrees with final report')
        return
      }
      record.report = report
      terminal(record, 'completed', event)
      return
    }
    if (event.type === 'run-failed') {
      terminal(record, 'failed', event)
      return
    }
    publish(record, event)
  }

  function createRun(manifest: ExperimentManifest): RunRecord {
    if (active) throw new HttpError(409, 'A run worker is active or still closing')
    const workerPath = path.join(__dirname, 'worker.js')
    if (!fs.existsSync(workerPath)) throw new HttpError(500, 'Build the Workbench worker before starting the server')
    const controller = new AbortController()
    const child = spawn(process.execPath, ['--max-old-space-size=256', workerPath], {
      cwd: path.resolve(__dirname, '..', '..'),
      env: { LANG: 'C', LC_ALL: 'C', TZ: 'UTC' },
      stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
      detached: process.platform !== 'win32',
      signal: controller.signal,
      windowsHide: true,
    })
    const executionId = randomBytes(16).toString('hex')
    const record: RunRecord = {
      executionId,
      manifest,
      runId: runIdForManifest(manifest),
      status: 'running',
      child,
      controller,
      timer: setTimeout(() => failRun(record, 'timed-out', 'TIMEOUT', 'Run exceeded its wall-clock limit'), requestedTimeout),
      events: [],
      subscribers: new Set(),
      streamBytes: 0,
      textBytes: 0,
      witnessEvents: 0,
      childClosed: false,
    }
    record.timer.unref()
    records.set(executionId, record)
    active = record
    for (const [id, old] of records) {
      if (records.size <= MAX_RETAINED_RUNS) break
      if (old !== record && old.status !== 'running') records.delete(id)
    }
    child.on('message', message => receiveWorkerMessage(record, message))
    for (const pipe of [child.stdout, child.stderr]) {
      pipe?.on('data', (chunk: Buffer) => {
        if (record.status !== 'running') return
        record.textBytes += chunk.length
        if (record.textBytes > MAX_WORKER_TEXT_BYTES) {
          failRun(record, 'failed', 'OUTPUT_LIMIT', 'Worker text output exceeded limit')
        }
      })
    }
    child.on('error', error => {
      if (record.status === 'running') failRun(record, 'failed', 'WORKER_ERROR', error.message)
    })
    child.on('close', code => {
      if (record.status === 'running') {
        failRun(record, 'failed', 'WORKER_EXIT', `Worker exited before completion (code ${String(code)})`, false)
      }
      record.childClosed = true
      if (record.killTimer) clearTimeout(record.killTimer)
      if (active === record) active = null
    })
    child.send({ type: 'run', manifest }, error => {
      if (error && record.status === 'running') failRun(record, 'failed', 'WORKER_IPC', 'Could not send manifest to worker')
    })
    return record
  }

  function getRecord(id: string): RunRecord {
    const record = records.get(id)
    if (!record) throw new HttpError(404, 'Run not found')
    return record
  }

  function requireReadToken(url: URL): void {
    const values = url.searchParams.getAll('token')
    if (values.length !== 1 || !safeEqual(values[0], token)) throw new HttpError(403, 'Invalid read token')
  }

  function requireMutation(req: IncomingMessage): void {
    if (req.headers.origin !== expectedOrigin) throw new HttpError(403, 'Origin is not the Workbench origin')
    const supplied = req.headers['x-glasshouse-token']
    if (typeof supplied !== 'string' || !safeEqual(supplied, token)) {
      throw new HttpError(403, 'Invalid Workbench token')
    }
  }

  async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    if (closing) throw new HttpError(503, 'Server is closing')
    if (req.headers.host !== expectedHost) throw new HttpError(403, 'Host is not the Workbench listener')
    if (req.headers.origin !== undefined && req.headers.origin !== expectedOrigin) {
      throw new HttpError(403, 'Origin is not the Workbench origin')
    }
    const url = new URL(req.url ?? '/', expectedOrigin)
    if (url.origin !== expectedOrigin) throw new HttpError(403, 'Request target is not the Workbench origin')
    if (req.method === 'GET' && url.pathname === '/') {
      sendHtml(res, renderLiveShell(token))
      return
    }
    if (req.method === 'POST' && url.pathname === '/api/runs') {
      requireMutation(req)
      const body = await readJsonBody(req)
      if (Object.keys(body).length !== 1 || (body.preset !== 'glob' && body.preset !== 'cidr')) {
        throw new HttpError(400, 'Choose a built-in glob or cidr preset')
      }
      const manifest = body.preset === 'glob'
        ? globExperimentManifest()
        : cidrExperimentManifest({ fuzzCount: 0, skipExternalOracles: true })
      const record = createRun(manifest)
      sendJson(res, 202, {
        executionId: record.executionId,
        eventsUrl: `/api/runs/${record.executionId}/events?token=${token}`,
        reportUrl: `/api/runs/${record.executionId}/report?token=${token}`,
        viewUrl: `/api/runs/${record.executionId}/view?token=${token}`,
      })
      return
    }
    const route = /^\/api\/runs\/([0-9a-f]{32})(?:\/(events|status|report|view|bundle))?$/.exec(url.pathname)
    if (!route) throw new HttpError(404, 'Route not found')
    const record = getRecord(route[1])
    const action = route[2]
    if (req.method === 'DELETE' && action === undefined) {
      requireMutation(req)
      await requireEmptyBody(req)
      if (record.status !== 'running') throw new HttpError(409, 'Run is already finished')
      failRun(record, 'cancelled', 'CANCELLED', 'Run cancelled by user')
      sendJson(res, 202, { executionId: record.executionId, status: record.status })
      return
    }
    if (req.method === 'GET' && action === 'events') {
      requireReadToken(url)
      if (record.subscribers.size >= MAX_EVENT_CLIENTS) throw new HttpError(429, 'Too many event subscribers')
      res.writeHead(200, {
        ...baseHeaders('text/event-stream; charset=utf-8'),
        'Connection': 'keep-alive',
        'X-Accel-Buffering': 'no',
      })
      res.flushHeaders()
      const lastId = req.headers['last-event-id']
      const after = typeof lastId === 'string' && /^(0|[1-9][0-9]*)$/.test(lastId) ? Number(lastId) : -1
      for (const event of record.events) {
        if (event.sequence > after) res.write(sseLine(event))
      }
      if (record.status !== 'running') res.end()
      else {
        record.subscribers.add(res)
        res.on('close', () => record.subscribers.delete(res))
      }
      return
    }
    if (req.method === 'GET' && action === 'status') {
      requireReadToken(url)
      const terminalEvent = record.events.at(-1)
      sendJson(res, 200, {
        executionId: record.executionId,
        runId: record.runId,
        status: record.status,
        error: terminalEvent?.type === 'run-failed' ? terminalEvent.error : null,
      })
      return
    }
    if (req.method === 'GET' && (action === 'report' || action === 'view')) {
      requireReadToken(url)
      if (!record.report || record.status !== 'completed') throw new HttpError(409, 'Report is not complete')
      if (action === 'report') send(res, 200, 'application/json; charset=utf-8', `${JSON.stringify(record.report, null, 2)}\n`)
      else sendHtml(res, renderStandalone(record.report, renderReportMarkdown(record.report)))
      return
    }
    if (req.method === 'POST' && action === 'bundle') {
      requireMutation(req)
      await requireEmptyBody(req)
      if (!record.report || record.status !== 'completed') throw new HttpError(409, 'Report is not complete')
      const bundle = buildEvidenceBundle(record.report)
      send(res, 200, 'application/gzip', bundle, {
        'Content-Disposition': `attachment; filename="glasshouse-run-${record.executionId}.tar.gz"`,
      })
      return
    }
    throw new HttpError(405, 'Method not allowed')
  }

  const server = http.createServer((req, res) => {
    void handle(req, res).catch((error: unknown) => {
      if (res.headersSent) { res.destroy(); return }
      const status = error instanceof HttpError ? error.status : 500
      const message = error instanceof HttpError ? error.message : 'Internal Workbench error'
      try { sendJson(res, status, { error: message }) }
      catch { res.destroy() }
    })
  })
  server.maxConnections = 32
  server.requestTimeout = 10_000
  server.headersTimeout = 5_000
  server.keepAliveTimeout = 5_000
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, HOST, () => { server.off('error', reject); resolve() })
  })
  const port = (server.address() as AddressInfo).port
  expectedHost = `${HOST}:${port}`
  expectedOrigin = `http://${expectedHost}`
  return {
    url: `${expectedOrigin}/`,
    port,
    token,
    async close(): Promise<void> {
      if (closing) return
      closing = true
      if (active?.status === 'running') failRun(active, 'cancelled', 'SERVER_CLOSED', 'Workbench server closed')
      for (const record of records.values()) {
        for (const res of record.subscribers) res.end()
        record.subscribers.clear()
      }
      await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()))
      const closingWorker = active
      if (closingWorker && !closingWorker.childClosed) {
        await new Promise<void>(resolve => closingWorker.child.once('close', () => resolve()))
      }
    },
  }
}

export async function main(): Promise<void> {
  const server = await startWorkbenchServer()
  process.stdout.write(`Glasshouse Workbench listening at ${server.url}\n`)
  for (const signal of ['SIGINT', 'SIGTERM'] as const) {
    process.once(signal, () => { void server.close().then(() => { process.exitCode = 0 }) })
  }
}

if (require.main === module) {
  main().catch(error => {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`)
    process.exitCode = 1
  })
}
