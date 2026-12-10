import type { EvidenceItem, ExperimentReport } from '../lib/experiment-contract'

function stripControls(value: string): string {
  return value.replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ')
}

function clean(value: string): string {
  return stripControls(value).replace(/\s+/g, ' ').trim()
}

function cell(value: string | number | boolean | null): string {
  const raw = value === null ? 'null' : String(value)
  return clean(raw).replaceAll('\\', '\\\\').replaceAll('&', '&amp;')
    .replaceAll('|', '\\|').replaceAll('`', '\\`')
    .replaceAll('[', '\\[').replaceAll(']', '\\]')
    .replaceAll('*', '\\*').replaceAll('_', '\\_')
    .replaceAll('<', '&lt;').replaceAll('>', '&gt;')
}

function codeFence(value: string): string {
  const safeValue = stripControls(value)
  let longest = 2
  for (const match of safeValue.matchAll(/`+/g)) {
    longest = Math.max(longest, match[0].length)
  }
  const fence = '`'.repeat(longest + 1)
  return `${fence}\n${safeValue}\n${fence}`
}

function evidenceRows(items: EvidenceItem[]): string[] {
  if (items.length === 0) return ['No evidence items recorded.']
  return [
    '| ID | Label | Value | Detail |',
    '|---|---|---|---|',
    ...items.map(item => `| ${cell(item.id)} | ${cell(item.label)} | ${cell(item.value)} | ${cell(item.detail ?? '')} |`),
  ]
}

/** The saved report is the only source of displayed values for every presenter. */
export function renderReportMarkdown(report: ExperimentReport): string {
  const lines: string[] = [
    `# ${cell(report.domain.title)}`,
    '',
    cell(report.domain.description),
    '',
    `- **Schema version:** ${report.schemaVersion}`,
    `- **Adapter:** ${cell(report.manifest.adapter)}`,
    `- **Run ID:** ${cell(report.runId)}`,
    `- **Manifest SHA-256:** ${cell(report.manifestDigest)}`,
    `- **Classification basis:** ${cell(report.summary.classificationBasis)}`,
    `- **Cases checked:** ${report.summary.casesChecked}`,
    `- **Evaluations:** ${report.summary.evaluations}`,
    `- **Witness samples:** ${report.summary.witnessSamples}`,
    '',
    '## Classifications',
    '',
    '| ID | Classification | Count | Description |',
    '|---|---|---:|---|',
    ...report.summary.classifications.map(c =>
      `| ${cell(c.id)} | ${cell(c.label)} | ${c.count} | ${cell(c.description)} |`),
    '',
    '## Guided walkthrough',
    '',
    ...report.guidedQuestions.flatMap((q, index) => [
      `### ${index + 1}. ${cell(q.question)}`,
      '',
      cell(q.answer),
      '',
    ]),
    '## Witnesses and raw decisions',
    '',
  ]

  if (report.witnesses.length === 0) lines.push('No witness samples recorded.', '')
  for (const witness of report.witnesses) {
    lines.push(`### ${cell(witness.title)}`, '')
    lines.push(`- **ID:** ${cell(witness.id)}`)
    lines.push(`- **Classification:** ${cell(witness.classificationId)}`)
    lines.push(`- **Reason code:** ${cell(witness.reasonCode)}`)
    lines.push('', 'Input:', '', codeFence(JSON.stringify(witness.input, null, 2)), '')
    lines.push('| Subject | Decision | Status | Value | Detail |')
    lines.push('|---|---|---|---|---|')
    for (const decision of witness.decisions) {
      lines.push(`| ${cell(decision.actorId)} | ${cell(decision.label)} | ${cell(decision.status)} | ${cell(JSON.stringify(decision.value))} | ${cell(decision.detail ?? '')} |`)
    }
    lines.push('')
    for (const [label, items] of [
      ['Compiler', witness.compiler],
      ['Oracle', witness.oracle],
      ['Provenance', witness.provenance],
    ] as const) {
      if (items?.length) lines.push(`**${label}**`, '', ...evidenceRows(items), '')
    }
    if (witness.replay) lines.push('Replay:', '', codeFence(witness.replay.command), '')
  }

  lines.push('## Evidence explorer', '')
  for (const [title, items] of [
    ['Compiler', report.evidence.compiler],
    ['Oracle', report.evidence.oracle],
    ['Null results', report.evidence.nullResults],
    ['Provenance', report.evidence.provenance],
  ] as const) {
    lines.push(`### ${title}`, '', ...evidenceRows(items), '')
  }

  lines.push('## Claims and limits', '')
  for (const claim of report.evidence.claims) {
    lines.push(`- **${cell(claim.id)}:** ${cell(claim.statement)} Scope: ${cell(claim.scope)}`)
  }
  if (report.evidence.claims.length === 0) lines.push('No claims recorded.')
  lines.push('')
  for (const limit of report.evidence.limits) lines.push(`- ${cell(limit)}`)
  if (report.evidence.limits.length === 0) lines.push('- No limits recorded.')
  lines.push('', '## Provenance', '')
  lines.push(`- **Runtime:** ${cell(report.provenance.runtime)}`)
  lines.push(`- **Platform:** ${cell(report.provenance.platform)}`)
  lines.push(`- **Seed:** ${report.manifest.seed}`)
  lines.push(`- **Iterations:** ${report.manifest.iterations}`)
  for (const subject of report.provenance.dependencies) {
    lines.push(`- **${cell(subject.id)}:** ${cell(subject.version)} (${cell(subject.role)})`)
  }
  for (const note of report.provenance.notes) lines.push(`- ${cell(note)}`)
  lines.push('', '## Replay', '', cell(report.replay.description), '', codeFence(report.replay.command), '')
  return lines.join('\n')
}
