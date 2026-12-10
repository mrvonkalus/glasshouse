import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import fs from 'node:fs'
import { gunzipSync } from 'node:zlib'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'
import { parseExperimentReport, parseRunEvent, type RunEvent } from '../lib/experiment-contract'
import { startWorkbenchServer, type WorkbenchServer } from '../workbench/server'
import { renderReportMarkdown } from '../workbench/report'

function origin(server: WorkbenchServer): string { return server.url.slice(0, -1) }

function mutationHeaders(server: WorkbenchServer): Record<string, string> {
  return { Origin: origin(server), 'X-Glasshouse-Token': server.token }
}

async function startRun(server: WorkbenchServer, preset: 'glob' | 'cidr'): Promise<{
  executionId: string
  eventsUrl: string
  reportUrl: string
  viewUrl: string
}> {
  const response = await fetch(new URL('/api/runs', server.url), {
    method: 'POST',
    headers: { ...mutationHeaders(server), 'Content-Type': 'application/json' },
    body: JSON.stringify({ preset }),
  })
  if (response.status !== 202) throw new Error(`Expected run start 202, got ${response.status}: ${await response.text()}`)
  return response.json() as Promise<{ executionId: string; eventsUrl: string; reportUrl: string; viewUrl: string }>
}

async function readEvents(server: WorkbenchServer, url: string, headers: Record<string, string> = {}): Promise<RunEvent[]> {
  const response = await fetch(new URL(url, server.url), { headers })
  assert.equal(response.status, 200)
  const source = await response.text()
  return source.split('\n\n').filter(Boolean).map(block => {
    const line = block.split('\n').find(item => item.startsWith('data: '))
    assert.ok(line, 'SSE block has a data line')
    return parseRunEvent(JSON.parse(line.slice(6)) as unknown)
  })
}

function tarEntries(archive: Buffer): Map<string, Buffer> {
  const tar = gunzipSync(archive)
  const files = new Map<string, Buffer>()
  let offset = 0
  while (offset + 512 <= tar.length) {
    const header = tar.subarray(offset, offset + 512)
    if (header.every(byte => byte === 0)) break
    const name = header.toString('utf8', 0, 100).split('\0')[0]
    const size = parseInt(header.toString('ascii', 124, 136).split('\0')[0].trim(), 8)
    assert.ok(Number.isSafeInteger(size) && size >= 0)
    const content = tar.subarray(offset + 512, offset + 512 + size)
    files.set(name, content)
    offset += 512 + Math.ceil(size / 512) * 512
  }
  return files
}

function assertExportedRegressionReplays(files: Map<string, Buffer>): void {
  const temporary = fs.mkdtempSync(path.join(os.tmpdir(), 'glasshouse-stage-b-'))
  try {
    for (const [name, content] of files) {
      const destination = path.join(temporary, name)
      fs.mkdirSync(path.dirname(destination), { recursive: true })
      fs.writeFileSync(destination, content)
    }
    fs.symlinkSync(path.resolve('.build'), path.join(temporary, '.build'), 'dir')
    const replay = spawnSync(process.execPath, ['--test', path.join(temporary, 'run/regression/replay.test.cjs')], {
      cwd: temporary, encoding: 'utf8', timeout: 70_000, maxBuffer: 2 * 1024 * 1024,
    })
    assert.equal(replay.status, 0, replay.stderr + replay.stdout)
  } finally { fs.rmSync(temporary, { recursive: true, force: true }) }
}

async function rawRequest(server: WorkbenchServer, route: string, method: string, headers: Record<string, string>, body?: string): Promise<{ status: number; headers: http.IncomingHttpHeaders; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port: server.port, path: route, method, headers }, res => {
      const chunks: Buffer[] = []
      res.on('data', (chunk: Buffer) => chunks.push(chunk))
      res.on('end', () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }))
    })
    req.on('error', reject)
    if (body !== undefined) req.write(body)
    req.end()
  })
}

test('loopback shell and mutations enforce Host, Origin, token and request bounds', async () => {
  const server = await startWorkbenchServer()
  try {
    assert.match(server.url, /^http:\/\/127\.0\.0\.1:\d+\/$/)
    const root = await fetch(server.url)
    const shell = await root.text()
    assert.equal(root.status, 200)
    assert.match(shell, /Run experiment/)
    assert.match(shell, /Download evidence bundle/)
    assert.doesNotMatch(shell, /<script[^>]+src=|<link[^>]+href=/i)
    assert.match(root.headers.get('content-security-policy') ?? '', /script-src 'sha256-/)
    assert.doesNotMatch(root.headers.get('content-security-policy') ?? '', /unsafe-inline/)
    assert.equal(root.headers.get('cache-control'), 'no-store')
    assert.equal(root.headers.get('access-control-allow-origin'), null)

    const badHost = await rawRequest(server, '/', 'GET', { Host: `localhost:${server.port}` })
    assert.equal(badHost.status, 403)
    const noOrigin = await rawRequest(server, '/api/runs', 'POST', { Host: `127.0.0.1:${server.port}`, 'X-Glasshouse-Token': server.token, 'Content-Type': 'application/json' }, '{"preset":"cidr"}')
    assert.equal(noOrigin.status, 403)
    const foreignOrigin = await rawRequest(server, '/api/runs', 'POST', { Host: `127.0.0.1:${server.port}`, Origin: 'http://localhost:9999', 'X-Glasshouse-Token': server.token, 'Content-Type': 'application/json' }, '{"preset":"cidr"}')
    assert.equal(foreignOrigin.status, 403)
    const badToken = await rawRequest(server, '/api/runs', 'POST', { Host: `127.0.0.1:${server.port}`, Origin: origin(server), 'X-Glasshouse-Token': 'bad', 'Content-Type': 'application/json' }, '{"preset":"cidr"}')
    assert.equal(badToken.status, 403)
    const unknownPreset = await rawRequest(server, '/api/runs', 'POST', { Host: `127.0.0.1:${server.port}`, ...mutationHeaders(server), 'Content-Type': 'application/json' }, '{"preset":"archive"}')
    assert.equal(unknownPreset.status, 400)
    const malformed = await rawRequest(server, '/api/runs', 'POST', { Host: `127.0.0.1:${server.port}`, ...mutationHeaders(server), 'Content-Type': 'application/json' }, '{')
    assert.equal(malformed.status, 400)
    const oversized = await rawRequest(server, '/api/runs', 'POST', { Host: `127.0.0.1:${server.port}`, ...mutationHeaders(server), 'Content-Type': 'application/json', 'Transfer-Encoding': 'chunked' }, ' '.repeat(2048))
    assert.equal(oversized.status, 413)
  } finally { await server.close() }
})

test('live CIDR run streams validated events and exports a replayable in-memory bundle', async () => {
  const server = await startWorkbenchServer()
  try {
    const launched = await startRun(server, 'cidr')
    const events = await readEvents(server, launched.eventsUrl)
    assert.equal(events[0].type, 'run-started')
    assert.equal(events.at(-1)?.type, 'run-completed')
    assert.deepEqual(events.map(event => event.sequence), events.map((_, index) => index))
    const terminal = events.at(-1)
    if (terminal?.type !== 'run-completed') throw new Error('Expected completed run')
    assert.equal(terminal.report.summary.casesChecked, 221)
    assert.equal(terminal.report.summary.evaluations, 1105)
    assert.equal(terminal.report.manifest.options.skipExternalOracles, true)
    assert.notEqual(launched.executionId, terminal.report.runId)
    assert.deepEqual(parseExperimentReport(terminal.report), terminal.report)

    const late = await readEvents(server, launched.eventsUrl)
    assert.deepEqual(late, events)
    const resumed = await readEvents(server, launched.eventsUrl, { 'Last-Event-ID': '0' })
    assert.deepEqual(resumed, events.slice(1))
    const statusResponse = await fetch(new URL(`/api/runs/${launched.executionId}/status?token=${server.token}`, server.url))
    assert.equal((await statusResponse.json() as { status: string }).status, 'completed')
    assert.equal((await fetch(new URL(`/api/runs/${launched.executionId}/status`, server.url))).status, 403)
    const reportResponse = await fetch(new URL(launched.reportUrl, server.url))
    assert.equal(reportResponse.status, 200)
    assert.deepEqual(await reportResponse.json(), terminal.report)
    const viewResponse = await fetch(new URL(launched.viewUrl, server.url))
    const view = await viewResponse.text()
    assert.equal(viewResponse.status, 200)
    assert.match(view, /id="guided-view"/)
    assert.match(view, /id="advanced-view"/)
    assert.match(viewResponse.headers.get('content-security-policy') ?? '', /script-src 'sha256-/)

    const bundleResponse = await fetch(new URL(`/api/runs/${launched.executionId}/bundle`, server.url), {
      method: 'POST', headers: mutationHeaders(server),
    })
    assert.equal(bundleResponse.status, 200)
    assert.match(bundleResponse.headers.get('content-disposition') ?? '', /\.tar\.gz/)
    const files = tarEntries(Buffer.from(await bundleResponse.arrayBuffer()))
    assert.deepEqual([...files.keys()], [
      'run/manifest.json', 'run/report.json', 'run/report.md', 'run/replay.txt',
      'run/witnesses.ndjson', 'run/regression/README.md', 'run/regression/replay.test.cjs',
    ])
    assert.deepEqual(JSON.parse(files.get('run/manifest.json')!.toString('utf8')), terminal.report.manifest)
    assert.deepEqual(JSON.parse(files.get('run/report.json')!.toString('utf8')), terminal.report)
    assert.equal(files.get('run/report.md')!.toString('utf8'), `${renderReportMarkdown(terminal.report)}\n`)
    assert.equal(files.get('run/replay.txt')!.toString('utf8'), `${terminal.report.replay.command}\n`)
    const ndjson = files.get('run/witnesses.ndjson')!.toString('utf8').trim().split('\n').map(row => JSON.parse(row) as unknown)
    assert.deepEqual(ndjson, terminal.report.witnesses)

    assertExportedRegressionReplays(files)
  } finally { await server.close() }
})

test('successful glob preset exports the same report and a replayable witness bundle', async () => {
  const server = await startWorkbenchServer()
  try {
    const launched = await startRun(server, 'glob')
    const events = await readEvents(server, launched.eventsUrl)
    const terminal = events.at(-1)
    assert.equal(terminal?.type, 'run-completed')
    if (terminal?.type !== 'run-completed') throw new Error('Expected completed glob run')
    assert.equal(terminal.report.manifest.adapter, 'glob-middleware-drift')
    assert.equal(terminal.report.summary.casesChecked, 40_000)
    assert.equal(terminal.report.summary.evaluations, 360)
    assert.ok(terminal.report.witnesses.some(witness => witness.compiler?.length))
    const reportResponse = await fetch(new URL(launched.reportUrl, server.url))
    assert.deepEqual(await reportResponse.json(), terminal.report)
    const viewResponse = await fetch(new URL(launched.viewUrl, server.url))
    const view = await viewResponse.text()
    assert.match(view, /id="guided-view"/)
    assert.match(view, /id="advanced-view"/)
    const bundleResponse = await fetch(new URL(`/api/runs/${launched.executionId}/bundle`, server.url), {
      method: 'POST', headers: mutationHeaders(server),
    })
    assert.equal(bundleResponse.status, 200)
    const files = tarEntries(Buffer.from(await bundleResponse.arrayBuffer()))
    assert.deepEqual(JSON.parse(files.get('run/report.json')!.toString('utf8')), terminal.report)
    assertExportedRegressionReplays(files)
  } finally { await server.close() }
})

test('cancellation and timeout terminate the worker and release the single-run slot', async () => {
  const server = await startWorkbenchServer()
  try {
    const launched = await startRun(server, 'glob')
    const second = await fetch(new URL('/api/runs', server.url), {
      method: 'POST',
      headers: { ...mutationHeaders(server), 'Content-Type': 'application/json' },
      body: '{"preset":"cidr"}',
    })
    assert.equal(second.status, 409)
    const cancel = await fetch(new URL(`/api/runs/${launched.executionId}`, server.url), {
      method: 'DELETE', headers: mutationHeaders(server),
    })
    assert.equal(cancel.status, 202)
    const events = await readEvents(server, launched.eventsUrl)
    assert.equal(events.at(-1)?.type, 'run-failed')
    const terminal = events.at(-1)
    if (terminal?.type !== 'run-failed') throw new Error('Expected cancellation event')
    assert.equal(terminal.error.code, 'CANCELLED')
    const noReport = await fetch(new URL(launched.reportUrl, server.url))
    assert.equal(noReport.status, 409)
    const cancelledStatus = await fetch(new URL(`/api/runs/${launched.executionId}/status?token=${server.token}`, server.url))
    assert.equal((await cancelledStatus.json() as { status: string }).status, 'cancelled')
    let followup: Awaited<ReturnType<typeof startRun>> | undefined
    for (let attempt = 0; attempt < 40 && !followup; attempt++) {
      const response = await fetch(new URL('/api/runs', server.url), {
        method: 'POST',
        headers: { ...mutationHeaders(server), 'Content-Type': 'application/json' },
        body: '{"preset":"cidr"}',
      })
      if (response.status === 202) followup = await response.json() as Awaited<ReturnType<typeof startRun>>
      else {
        assert.equal(response.status, 409)
        await new Promise(resolve => setTimeout(resolve, 25))
      }
    }
    assert.ok(followup, 'The worker slot must clear when the cancelled child exits')
    const followupEvents = await readEvents(server, followup.eventsUrl)
    assert.equal(followupEvents.at(-1)?.type, 'run-completed')
  } finally { await server.close() }

  const short = await startWorkbenchServer({ runTimeoutMs: 1 })
  try {
    const launched = await startRun(short, 'glob')
    const events = await readEvents(short, launched.eventsUrl)
    const terminal = events.at(-1)
    assert.equal(terminal?.type, 'run-failed')
    if (terminal?.type !== 'run-failed') throw new Error('Expected timeout event')
    assert.equal(terminal.error.code, 'TIMEOUT')
    assert.equal((await fetch(new URL(launched.reportUrl, short.url))).status, 409)
  } finally { await short.close() }
})
