import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'
import type { ExperimentManifest, ExperimentReport } from '../lib/experiment-contract'
import { classificationSummaryAnswer, manifestDigest, parseExperimentReport, runIdForManifest } from '../lib/experiment-contract'
import { runCidrExperiment, runGlobExperiment } from '../lib/experiment-adapters'
import { renderAdvanced, renderGuided } from '../workbench/ui/render'

type Snapshot = {
  adapter: string
  casesChecked: number
  evaluations: number
  witnessSamples: number
  classifications: Array<{ id: string; label: string; count: number }>
  witnessClassifications: Array<{ id: string; classificationId: string }>
}

type VisibleSummary = Pick<Snapshot, 'casesChecked' | 'evaluations' | 'witnessSamples' | 'classifications'>

const project = (report: ExperimentReport): Snapshot => ({
  adapter: report.manifest.adapter,
  casesChecked: report.summary.casesChecked,
  evaluations: report.summary.evaluations,
  witnessSamples: report.summary.witnessSamples,
  classifications: report.summary.classifications.map(({ id, label, count }) => ({ id, label, count })),
  witnessClassifications: report.witnesses.map(({ id, classificationId }) => ({ id, classificationId })),
})

const visible = (snapshot: Snapshot): VisibleSummary => ({
  casesChecked: snapshot.casesChecked,
  evaluations: snapshot.evaluations,
  witnessSamples: snapshot.witnessSamples,
  classifications: snapshot.classifications,
})

function count(text: string): number {
  assert.match(text.trim(), /^\d[\d,]*$/, `invalid visible count: ${text}`)
  const value = Number(text.replaceAll(',', '').trim())
  assert.ok(Number.isSafeInteger(value) && value >= 0, `invalid visible count: ${text}`)
  return value
}

function decodeHtml(text: string): string {
  return text.replace(/<[^>]+>/g, '').replace(/&(?:amp|lt|gt|quot|#39);/g, entity => {
    const replacements: Record<string, string> = {
      '&amp;': '&', '&lt;': '<', '&gt;': '>', '&quot;': '"', '&#39;': "'",
    }
    return replacements[entity]
  }).trim()
}

/** Read the same text a person sees, rather than hidden serialized report data. */
function htmlSummary(fragment: string): VisibleSummary {
  const metrics = new Map<string, number>()
  for (const match of fragment.matchAll(/<strong\b[^>]*\bdata-metric="([^"]+)"[^>]*>([\s\S]*?)<\/strong>/g)) {
    assert.ok(!metrics.has(match[1]), `duplicate metric ${match[1]}`)
    metrics.set(match[1], count(decodeHtml(match[2])))
  }
  for (const key of ['casesChecked', 'evaluations', 'witnessSamples']) {
    assert.ok(metrics.has(key), `missing visible metric ${key}`)
  }

  const classifications = [...fragment.matchAll(
    /<tr\b[^>]*\bdata-classification="([^"]+)"[^>]*>\s*<th\b[^>]*>([\s\S]*?)<\/th>\s*<td\b[^>]*>([\s\S]*?)<\/td>[\s\S]*?<\/tr>/g
  )].map(match => {
    const visibleLabel = /<span\b[^>]*\bclass="classification-label"[^>]*>([\s\S]*?)<\/span>/.exec(match[2])
    assert.ok(visibleLabel, `missing visible classification label for ${match[1]}`)
    return {
      id: decodeHtml(match[1]),
      label: decodeHtml(visibleLabel[1]),
      count: count(decodeHtml(match[3])),
    }
  })
  assert.ok(classifications.length > 0, 'missing visible classification table rows')
  assert.equal(new Set(classifications.map(item => item.id)).size, classifications.length)
  return {
    casesChecked: metrics.get('casesChecked')!,
    evaluations: metrics.get('evaluations')!,
    witnessSamples: metrics.get('witnessSamples')!,
    classifications,
  }
}

function markdownSummary(markdown: string): VisibleSummary {
  const metric = (label: string): number => {
    const line = markdown.split('\n').find(candidate => candidate.startsWith(`- **${label}:** `))
    assert.ok(line, `missing Markdown metric ${label}`)
    return count(line.slice(`- **${label}:** `.length))
  }
  const start = markdown.indexOf('| ID | Classification | Count | Description |')
  assert.ok(start >= 0, 'missing Markdown classification table')
  const rows = markdown.slice(start).split('\n').slice(2)
  const classifications: VisibleSummary['classifications'] = []
  for (const row of rows) {
    if (!row.startsWith('|')) break
    const match = /^\| ([^|]+) \| ([^|]+) \| ([\d,]+) \|.*\|$/.exec(row)
    assert.ok(match, `invalid Markdown classification row: ${row}`)
    classifications.push({ id: match[1], label: match[2], count: count(match[3]) })
  }
  assert.ok(classifications.length > 0, 'missing Markdown classifications')
  return {
    casesChecked: metric('Cases checked'),
    evaluations: metric('Evaluations'),
    witnessSamples: metric('Witness samples'),
    classifications,
  }
}

function markdownWitnessClassifications(markdown: string): Snapshot['witnessClassifications'] {
  return [...markdown.matchAll(/^- \*\*ID:\*\* ([^\n]+)\n- \*\*Classification:\*\* ([^\n]+)$/gm)]
    .map(match => ({ id: match[1], classificationId: match[2] }))
}

function advancedWitnessClassifications(html: string): Snapshot['witnessClassifications'] {
  return [...html.matchAll(
    /<article\b[^>]*\bclass="witness-card"[^>]*\bdata-witness="([^"]+)"[^>]*\bdata-classification-id="([^"]+)"[^>]*>[\s\S]*?<span\b[^>]*\bclass="class-chip"[^>]*>([\s\S]*?)<\/span>/g
  )].map(match => {
    const classificationId = decodeHtml(match[3])
    assert.equal(classificationId, decodeHtml(match[2]), `visible witness classification changed for ${match[1]}`)
    return { id: decodeHtml(match[1]), classificationId }
  })
}

function guidedDivergenceAnswer(html: string): string {
  const match = /<article\b[^>]*\bdata-question="divergence"[^>]*>[\s\S]*?<p\b[^>]*\bclass="answer"[^>]*>([\s\S]*?)<\/p>/.exec(html)
  assert.ok(match, 'missing visible Guided divergence answer')
  return decodeHtml(match[1])
}

function assertSnapshot(name: string, actual: Snapshot): void {
  const filename = path.join(process.cwd(), 'test', 'fixtures', 'workbench', `${name}.snapshot.json`)
  if (process.env.UPDATE_WORKBENCH_SNAPSHOTS === '1') {
    fs.mkdirSync(path.dirname(filename), { recursive: true })
    fs.writeFileSync(filename, `${JSON.stringify(actual, null, 2)}\n`)
  }
  assert.deepEqual(actual, JSON.parse(fs.readFileSync(filename, 'utf8')))
}

function cli(reportFile: string, format: 'json' | 'markdown' | 'html'): string {
  return execFileSync(
    process.execPath,
    [path.join(process.cwd(), '.build', 'workbench', 'cli.js'), '--report', reportFile, '--format', format],
    { cwd: process.cwd(), encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 }
  )
}

function assertOfflineAndAccessible(html: string): void {
  assert.match(html, /<html\b[^>]*\blang="en"/)
  assert.match(html, /<main\b/)
  assert.equal([...html.matchAll(/<h1\b/g)].length, 1)
  assert.match(html, /<section\b[^>]*\bid="guided-view"[^>]*\bdata-view="guided"/)
  assert.match(html, /<section\b[^>]*\bid="advanced-view"[^>]*\bdata-view="advanced"/)
  assert.match(html, /<nav\b[^>]*\bclass="mode-switch"[^>]*\baria-label="Report views"/)
  assert.match(html, /<button\b[^>]*\bdata-mode="guided"[^>]*\baria-controls="guided-view"[^>]*\baria-pressed="true"/)
  assert.match(html, /<button\b[^>]*\bdata-mode="advanced"[^>]*\baria-controls="advanced-view"[^>]*\baria-pressed="false"/)
  assert.equal([...html.matchAll(/<article\b[^>]*\bdata-question="[^"]+"/g)].length, 5)
  assert.match(html, /<th scope="col">Classification<\/th>/)
  assert.doesNotMatch(html, /<(?:script|link)\b[^>]*(?:src|href)="https?:\/\//i)
  assert.doesNotMatch(html, /@import\s+url\s*\(\s*['"]?https?:/i)
  assert.doesNotMatch(html, /\b(?:fetch|XMLHttpRequest)\s*\(/)
}

async function assertParity(name: string, build: () => ExperimentReport | Promise<ExperimentReport>): Promise<void> {
  const report = parseExperimentReport(await build())
  const expected = project(report)
  assertSnapshot(name, expected)

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'glasshouse-parity-'))
  try {
    const reportFile = path.join(dir, 'report.json')
    fs.writeFileSync(reportFile, `${JSON.stringify(report)}\n`)

    const cliReport = parseExperimentReport(JSON.parse(cli(reportFile, 'json')))
    assert.deepEqual(project(cliReport), expected, 'CLI JSON changed the saved report')
    const markdown = cli(reportFile, 'markdown')
    assert.deepEqual(markdownSummary(markdown), visible(expected), 'Markdown diverged from CLI JSON')
    assert.deepEqual(markdownWitnessClassifications(markdown), expected.witnessClassifications)

    const guided = renderGuided(report)
    const advanced = renderAdvanced(report)
    assert.deepEqual(htmlSummary(guided), visible(expected), 'Guided view diverged from CLI JSON')
    assert.deepEqual(htmlSummary(advanced), visible(expected), 'Advanced view diverged from CLI JSON')
    assert.equal(guidedDivergenceAnswer(guided), classificationSummaryAnswer(report.summary))
    assert.deepEqual(advancedWitnessClassifications(advanced), expected.witnessClassifications)

    const html = cli(reportFile, 'html')
    assertOfflineAndAccessible(html)
    assert.ok(html.includes(guided), 'standalone HTML does not include Guided view')
    assert.ok(html.includes(advanced), 'standalone HTML does not include Advanced view')
    assert.equal([...html.matchAll(/data-metric="casesChecked"/g)].length, 2)
    const embeddedJson = /<script type="application\/json" id="report-json">([\s\S]*?)<\/script>/.exec(html)
    assert.ok(embeddedJson, 'standalone HTML lacks its saved report')
    assert.deepEqual(project(parseExperimentReport(JSON.parse(embeddedJson[1]))), expected)
    const embeddedMarkdown = /<script type="application\/json" id="report-markdown">([\s\S]*?)<\/script>/.exec(html)
    assert.ok(embeddedMarkdown, 'standalone HTML lacks its Markdown export')
    assert.ok(
      JSON.parse(embeddedMarkdown[1]) === markdown.slice(0, -1),
      'embedded Markdown export differs from CLI Markdown'
    )
    if (report.witnesses.length > 0) {
      const first = report.witnesses[0]
      assert.ok(guided.includes(`data-witness="${first.id}" data-classification-id="${first.classificationId}"`))
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
}

test('glob middleware live adapter: CLI, Markdown, Guided, and Advanced snapshots agree', async () => {
  await assertParity('glob-middleware-drift', () => runGlobExperiment())
})

test('CIDR/IP live adapter: CLI, Markdown, Guided, and Advanced snapshots agree', async () => {
  await assertParity('cidr-ip-differential', () => runCidrExperiment({ fuzzCount: 0, skipExternalOracles: true }))
})

function zeroDisagreementFixture(): ExperimentReport {
  const subjects = [
    { id: 'reference', version: 'fixture-v1', role: 'oracle' },
    { id: 'candidate', version: 'fixture-v1', role: 'subject' },
  ]
  const manifest: ExperimentManifest = {
    schemaVersion: 1,
    adapter: 'fixture-zero-drift',
    seed: 1,
    iterations: 1,
    subjects,
    options: { fixture: true },
    reduction: { enabled: false, predicate: 'no-drift-to-reduce' },
  }
  const replay = {
    command: 'npm run workbench:report -- --report null-result.report.json --format json',
    description: 'Inspect this saved fixture without starting a run.',
  }
  const summary: ExperimentReport['summary'] = {
    casesChecked: 1,
    evaluations: 1,
    classificationBasis: 'One subject evaluation against its reference.',
    classifications: [
      { id: 'agreement', label: 'Agreement', count: 1, description: 'The subject and reference agree.' },
      { id: 'drift', label: 'Drift', count: 0, description: 'The subject and reference disagree.' },
    ],
    witnessSamples: 0,
  }
  return {
    schemaVersion: 1,
    runId: runIdForManifest(manifest),
    manifest,
    manifestDigest: manifestDigest(manifest),
    domain: {
      id: 'fixture-zero-drift',
      title: 'No disagreement fixture',
      description: 'One aligned comparison with no drift or witness.',
    },
    provenance: {
      runtime: 'fixture',
      platform: 'fixture',
      dependencies: subjects,
      notes: ['Deterministic presentation fixture.'],
    },
    summary,
    guidedQuestions: [
      { id: 'subjects', question: 'Which subjects are being compared?', answer: 'A reference and a candidate.' },
      { id: 'invariant', question: 'What invariant should they satisfy?', answer: 'The candidate should agree with the reference.' },
      { id: 'divergence', question: 'Where did their decisions diverge?', answer: classificationSummaryAnswer(summary) },
      { id: 'reducer', question: 'How was a witness reduced?', answer: 'No reducer ran because no drift was observed.' },
      { id: 'replay', question: 'How can this result be inspected?', answer: replay.command },
    ],
    witnesses: [],
    evidence: {
      compiler: [],
      oracle: [{ id: 'oracle-status', label: 'Reference comparison', value: 'aligned' }],
      nullResults: [{ id: 'no-drift', label: 'Verified no drift', value: 0, detail: 'One checked comparison.' }],
      provenance: [],
      limits: ['This fixture establishes only one aligned comparison.'],
      claims: [{ id: 'scoped-null', statement: 'No disagreement was observed.', scope: 'The single checked fixture case.' }],
    },
    replay,
  }
}

test('zero-disagreement saved report keeps empty witness and null-result views in parity', async () => {
  const report = zeroDisagreementFixture()
  await assertParity('zero-disagreement', () => report)
  assert.match(renderGuided(report), /No witness was recorded for this run/)
  const advanced = renderAdvanced(report)
  assert.match(advanced, /No witness samples were recorded/)
  assert.match(advanced, /Verified no drift/)
})

test('untrusted saved reports escape markup and reject incompatible or inconsistent data', async () => {
  const report = await runCidrExperiment({ fuzzCount: 0, skipExternalOracles: true })
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'glasshouse-report-boundary-'))
  const reportFile = path.join(dir, 'report.json')
  const save = (value: unknown): void => fs.writeFileSync(reportFile, `${JSON.stringify(value)}\n`)
  const expectCliReject = (message: RegExp): void => {
    const result = spawnSync(process.execPath, [
      path.join(process.cwd(), '.build', 'workbench', 'cli.js'),
      '--report', reportFile, '--format', 'json',
    ], { cwd: process.cwd(), encoding: 'utf8' })
    assert.notEqual(result.status, 0, 'CLI accepted an invalid saved report')
    assert.match(result.stderr, message)
  }
  try {
    const hostile = structuredClone(report)
    hostile.domain.title = '</script><script>alert("title")</script>'
    hostile.witnesses[0].input.ip = '</script><script>alert("input")</script>'
    save(hostile)
    const html = cli(reportFile, 'html')
    assert.ok(!html.includes('</script><script>alert('), 'report text escaped its data container')
    assert.match(html, /&lt;\/script&gt;&lt;script&gt;alert\(&quot;title&quot;\)/)
    assert.equal([...html.matchAll(/<script\b/g)].length, 5, 'report text created an executable script tag')

    const badVersion = { ...report, schemaVersion: 2 }
    assert.throws(() => parseExperimentReport(badVersion), /schemaVersion must be 1/)
    save(badVersion)
    expectCliReject(/schemaVersion must be 1/)

    const badCount = structuredClone(report)
    badCount.summary.classifications[0].count++
    assert.throws(() => parseExperimentReport(badCount), /classification counts must sum to evaluations/)
    save(badCount)
    expectCliReject(/classification counts must sum to evaluations/)

    const staleAnswer = structuredClone(report)
    staleAnswer.guidedQuestions[2].answer = 'A stale count from another run.'
    assert.throws(() => parseExperimentReport(staleAnswer), /guided divergence answer does not match summary classifications/)
    save(staleAnswer)
    expectCliReject(/guided divergence answer does not match summary classifications/)

    const impossibleSample = structuredClone(report)
    const agreementCount = impossibleSample.summary.classifications[0].count
    impossibleSample.summary.classifications[0].count = 0
    impossibleSample.summary.classifications[1].count += agreementCount
    impossibleSample.guidedQuestions[2].answer = classificationSummaryAnswer(impossibleSample.summary)
    assert.throws(() => parseExperimentReport(impossibleSample), /witness references a zero-count classification/)
    save(impossibleSample)
    expectCliReject(/witness references a zero-count classification/)
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
})
