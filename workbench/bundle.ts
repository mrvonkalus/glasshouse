import { gzipSync } from 'node:zlib'
import { parseExperimentReport, type ExperimentReport } from '../lib/experiment-contract'
import { renderReportMarkdown } from './report'

const MAX_UNCOMPRESSED_BYTES = 8 * 1024 * 1024
const MAX_BUNDLE_BYTES = 8 * 1024 * 1024

const regressionTest = `'use strict'
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const { spawnSync } = require('node:child_process')
const test = require('node:test')

const runDir = path.resolve(__dirname, '..')
const repoRoot = path.resolve(runDir, '..')
const manifest = JSON.parse(fs.readFileSync(path.join(runDir, 'manifest.json'), 'utf8'))
const expected = JSON.parse(fs.readFileSync(path.join(runDir, 'report.json'), 'utf8'))

function replayArgs () {
  assert.equal(manifest.schemaVersion, 1)
  assert.ok(Number.isSafeInteger(manifest.seed) && manifest.seed >= 0)
  assert.ok(Number.isSafeInteger(manifest.iterations) && manifest.iterations >= 0)
  const args = ['--adapter', manifest.adapter, '--seed', String(manifest.seed), '--format', 'json']
  if (manifest.adapter === 'glob-middleware-drift') {
    args.push('--cases', String(manifest.iterations))
  } else if (manifest.adapter === 'cidr-ip-differential') {
    args.push('--fuzz-count', String(manifest.iterations))
    if (manifest.options.skipExternalOracles === true) args.push('--skip-external-oracles')
  } else {
    throw new Error('Unknown built-in adapter in exported manifest')
  }
  return args
}

function projection (report) {
  return {
    manifest: report.manifest,
    summary: report.summary,
    witnesses: report.witnesses.map(witness => ({
      id: witness.id,
      classificationId: witness.classificationId,
      reasonCode: witness.reasonCode,
      input: witness.input,
      decisions: witness.decisions,
    })),
  }
}

test('exported Glasshouse run replays its classifications and witness decisions', () => {
  const cli = path.join(repoRoot, '.build', 'workbench', 'cli.js')
  assert.ok(fs.existsSync(cli), 'Run npm run build in the Glasshouse checkout first')
  const result = spawnSync(process.execPath, [cli, ...replayArgs()], {
    cwd: repoRoot,
    encoding: 'utf8',
    timeout: 60_000,
    maxBuffer: 8 * 1024 * 1024,
  })
  if (result.error) throw result.error
  assert.equal(result.status, 0, result.stderr)
  assert.deepEqual(projection(JSON.parse(result.stdout)), projection(expected))
})
`

function writeOctal(header: Buffer, offset: number, width: number, value: number): void {
  const octal = value.toString(8)
  if (octal.length > width - 1) throw new Error('tar field exceeds its fixed width')
  header.write(octal.padStart(width - 1, '0') + '\0', offset, width, 'ascii')
}

function tarHeader(name: string, size: number): Buffer {
  if (!/^run\/[A-Za-z0-9._/-]+$/.test(name) || Buffer.byteLength(name) > 100) {
    throw new Error('Unsafe evidence bundle entry name')
  }
  const header = Buffer.alloc(512)
  header.write(name, 0, 100, 'ascii')
  writeOctal(header, 100, 8, 0o644)
  writeOctal(header, 108, 8, 0)
  writeOctal(header, 116, 8, 0)
  writeOctal(header, 124, 12, size)
  writeOctal(header, 136, 12, 0)
  header.fill(0x20, 148, 156)
  header.write('0', 156, 1, 'ascii')
  header.write('ustar\0', 257, 6, 'ascii')
  header.write('00', 263, 2, 'ascii')
  let checksum = 0
  for (const byte of header) checksum += byte
  const digits = checksum.toString(8).padStart(6, '0')
  header.write(`${digits}\0 `, 148, 8, 'ascii')
  return header
}

/** Fixed tar paths and deterministic timestamps. No bundle file is written by the server. */
export function buildEvidenceBundle(input: ExperimentReport): Buffer {
  const report = parseExperimentReport(input)
  const files: Array<[string, string]> = [
    ['run/manifest.json', `${JSON.stringify(report.manifest, null, 2)}\n`],
    ['run/report.json', `${JSON.stringify(report, null, 2)}\n`],
    ['run/report.md', `${renderReportMarkdown(report)}\n`],
    ['run/replay.txt', `${report.replay.command}\n`],
    ['run/witnesses.ndjson', report.witnesses.map(witness => JSON.stringify(witness)).join('\n') + (report.witnesses.length ? '\n' : '')],
    ['run/regression/README.md', 'Extract this archive at the root of a Glasshouse checkout, run `npm run build`, then run `node --test run/regression/replay.test.cjs`. The test builds argv from manifest.json and never executes replay.txt.\n'],
    ['run/regression/replay.test.cjs', regressionTest],
  ]
  const chunks: Buffer[] = []
  let total = 1024
  for (const [name, content] of files) {
    const payload = Buffer.from(content, 'utf8')
    const padding = (512 - payload.length % 512) % 512
    total += 512 + payload.length + padding
    if (total > MAX_UNCOMPRESSED_BYTES) throw new Error('Evidence bundle exceeds output limit')
    chunks.push(tarHeader(name, payload.length), payload, Buffer.alloc(padding))
  }
  chunks.push(Buffer.alloc(1024))
  const zipped = gzipSync(Buffer.concat(chunks, total), { level: 9 })
  if (zipped.length > MAX_BUNDLE_BYTES) throw new Error('Compressed evidence bundle exceeds output limit')
  return zipped
}
