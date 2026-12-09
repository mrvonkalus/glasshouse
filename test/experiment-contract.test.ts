import assert from 'node:assert/strict'
import test from 'node:test'
import {
  classificationSummaryAnswer,
  parseExperimentManifest,
  parseExperimentReport,
  type ExperimentReport,
  type RunEvent,
} from '../lib/experiment-contract'
import {
  cidrExperimentManifest,
  globExperimentManifest,
  runCidrExperiment,
  runExperiment,
  runGlobExperiment,
} from '../lib/experiment-adapters'

function savedCopy(report: ExperimentReport): ExperimentReport {
  return JSON.parse(JSON.stringify(report)) as ExperimentReport
}

test('saved report boundary validates versions, count arithmetic, IDs and manifest digest', () => {
  const report = runGlobExperiment()
  assert.deepEqual(parseExperimentReport(savedCopy(report)), report)
  assert.equal(report.summary.classifications.reduce((sum, row) => sum + row.count, 0), report.summary.evaluations)
  assert.ok(report.witnesses.some(witness => witness.compiler?.length))
  assert.ok(report.witnesses.some(witness => witness.classificationId === 'documented-dialect'))

  const manifest = savedCopy(report).manifest
  assert.deepEqual(parseExperimentManifest(manifest), report.manifest)
  assert.throws(() => parseExperimentManifest({ ...manifest, schemaVersion: 2 }), /schemaVersion/)

  const unknownVersion = savedCopy(report) as unknown as { schemaVersion: number }
  unknownVersion.schemaVersion = 2
  assert.throws(() => parseExperimentReport(unknownVersion), /schemaVersion/)

  const wrongCount = savedCopy(report)
  wrongCount.summary.classifications[0].count++
  assert.throws(() => parseExperimentReport(wrongCount), /sum to evaluations/)

  const shiftedCounts = savedCopy(report)
  const typeI = shiftedCounts.summary.classifications.find(item => item.id === 'type-i')
  const typeII = shiftedCounts.summary.classifications.find(item => item.id === 'type-ii')
  if (!typeI || !typeII) throw new Error('Expected both glob drift classes')
  typeI.count++
  typeII.count--
  assert.throws(() => parseExperimentReport(shiftedCounts), /guided divergence answer/)
  shiftedCounts.guidedQuestions[2].answer = classificationSummaryAnswer(shiftedCounts.summary)
  assert.deepEqual(parseExperimentReport(shiftedCounts), shiftedCounts)

  const zeroClass = savedCopy(report)
  const zeroTypeI = zeroClass.summary.classifications.find(item => item.id === 'type-i')
  const receivingTypeII = zeroClass.summary.classifications.find(item => item.id === 'type-ii')
  if (!zeroTypeI || !receivingTypeII) throw new Error('Expected both glob drift classes')
  receivingTypeII.count += zeroTypeI.count
  zeroTypeI.count = 0
  zeroClass.guidedQuestions[2].answer = classificationSummaryAnswer(zeroClass.summary)
  assert.throws(() => parseExperimentReport(zeroClass), /zero-count classification/)

  const unknownClass = savedCopy(report)
  unknownClass.witnesses[0].classificationId = 'not-in-the-report'
  assert.throws(() => parseExperimentReport(unknownClass), /unknown classification/)

  const alteredManifest = savedCopy(report)
  alteredManifest.manifest.seed++
  assert.throws(() => parseExperimentReport(alteredManifest), /manifest/)
})

test('glob replay is deterministic and events terminate with the same report', async () => {
  const first = runGlobExperiment()
  const replay = runGlobExperiment({ seed: first.manifest.seed, cases: first.manifest.iterations })
  assert.deepEqual(replay, first)
  assert.match(first.replay.command, /--seed 3 --cases 20000$/)
  assert.equal(first.summary.casesChecked, first.manifest.iterations * 2)

  const events: RunEvent[] = []
  for await (const event of runExperiment(globExperimentManifest())) events.push(event)
  assert.equal(events[0].type, 'run-started')
  assert.equal(events[1].type, 'progress')
  assert.equal(events.at(-1)?.type, 'run-completed')
  assert.deepEqual(events.map(event => event.sequence), events.map((_, index) => index))
  assert.equal(events.filter(event => event.type === 'witness-found').length, first.witnesses.length)
  const terminal = events.at(-1)
  if (terminal?.type !== 'run-completed') throw new Error('Expected completion')
  assert.deepEqual(terminal.report, first)

  const abort = new AbortController()
  abort.abort()
  const aborted: RunEvent[] = []
  for await (const event of runExperiment(globExperimentManifest(), abort.signal)) aborted.push(event)
  assert.deepEqual(aborted.map(event => event.type), ['run-started', 'run-failed'])
})

test('CIDR adapter uses the same report boundary with oracle and null-result evidence', async () => {
  const manifest = cidrExperimentManifest({ fuzzCount: 0, skipExternalOracles: true })
  const report = await runCidrExperiment({ fuzzCount: 0, skipExternalOracles: true })
  assert.deepEqual(report.manifest, manifest)
  assert.equal(report.summary.evaluations, report.summary.casesChecked * 5)
  assert.equal(report.summary.classifications.reduce((sum, row) => sum + row.count, 0), report.summary.evaluations)
  assert.equal(report.evidence.compiler.length, 0)
  assert.ok(report.evidence.oracle.length > 0)
  assert.ok(report.evidence.nullResults.length > 0)
  assert.ok(report.witnesses.some(witness => witness.classificationId === 'agreement'))
  assert.ok(report.witnesses.some(witness => witness.classificationId === 'candidate-novel-correctness-drift'))
  assert.equal(report.guidedQuestions[2].answer, classificationSummaryAnswer(report.summary))
  assert.deepEqual(parseExperimentReport(savedCopy(report)), report)
})
