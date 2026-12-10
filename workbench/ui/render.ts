import type { ExperimentReport } from '../../lib/experiment-contract'

/** Report values are evidence, not trusted markup. All display paths use this. */
function escapeHtml (value: unknown): string {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
}

function valueText (value: unknown): string {
  if (value === undefined || value === null) return 'Not recorded'
  if (typeof value === 'string') return value
  if (typeof value === 'number' || typeof value === 'boolean') return String(value)
  return JSON.stringify(value, null, 2) ?? 'Not recorded'
}

function dataBlock (value: unknown, className = ''): string {
  return `<pre class="data-block ${className}"><code>${escapeHtml(valueText(value))}</code></pre>`
}

function numberText (value: number): string {
  return new Intl.NumberFormat('en-US').format(value)
}

function metricCards (report: ExperimentReport): string {
  const metrics = [
    ['casesChecked', 'Cases checked', report.summary.casesChecked],
    ['evaluations', 'Evaluations', report.summary.evaluations],
    ['witnessSamples', 'Witness samples', report.summary.witnessSamples]
  ] as const
  return `<dl class="metric-grid">${metrics.map(([id, label, count]) =>
    `<div class="metric"><dt>${label}</dt><dd><strong data-metric="${id}">${numberText(count)}</strong></dd></div>`
  ).join('')}</dl>`
}

function classificationTable (report: ExperimentReport): string {
  const rows = report.summary.classifications.map(item =>
    `<tr data-classification="${escapeHtml(item.id)}"><th scope="row"><span class="classification-label">${escapeHtml(item.label)}</span><small>${escapeHtml(item.id)}</small></th><td class="numeric">${numberText(item.count)}</td><td>${escapeHtml(item.description)}</td></tr>`
  ).join('')
  return `<div class="table-wrap"><table class="classification-table"><caption>Result classifications</caption><thead><tr><th scope="col">Classification</th><th scope="col" class="numeric">Count</th><th scope="col">Meaning</th></tr></thead><tbody>${rows}</tbody></table></div><p class="field-note">${escapeHtml(report.summary.classificationBasis)}</p>`
}

function reportHeader (report: ExperimentReport, mode: 'guided' | 'advanced'): string {
  return `<div class="view-heading"><div><p class="eyebrow">${mode === 'guided' ? 'Guided walkthrough' : 'Research explorer'} · ${escapeHtml(report.domain.id)}</p><h2 id="${mode}-title" tabindex="-1">${escapeHtml(report.domain.title)}</h2><p class="lede">${escapeHtml(report.domain.description)}</p></div><span class="read-only-badge" aria-label="Read only saved report">Saved report · read only</span></div>`
}

function summarySection (report: ExperimentReport, title: string): string {
  return `<section class="panel" aria-label="${escapeHtml(title)}"><div class="section-heading"><div><p class="eyebrow">Shared result</p><h3>${escapeHtml(title)}</h3></div><p class="section-aside">Run ${escapeHtml(report.runId)}</p></div>${metricCards(report)}${classificationTable(report)}</section>`
}

function claimAndLimitCallouts (report: ExperimentReport): string {
  const claims = report.evidence.claims.map(claim => `<li><strong>${escapeHtml(claim.statement)}</strong><small>Scope: ${escapeHtml(claim.scope)}</small></li>`).join('')
  const limits = report.evidence.limits.map(limit => `<li>${escapeHtml(limit)}</li>`).join('')
  return `<ul class="claim-list">${claims}</ul><h4>Limits</h4><ul class="limit-list">${limits}</ul>`
}

function firstWitness (report: ExperimentReport): string {
  const witness = report.witnesses[0]
  if (!witness) return '<p class="empty-state">No witness was recorded for this run.</p>'
  const decisions = witness.decisions.map(decision => `<li><strong>${escapeHtml(decision.label)}</strong><span class="decision-status">${escapeHtml(decision.status)}</span><span>${escapeHtml(valueText(decision.value))}</span></li>`).join('')
  return `<div class="guided-witness" data-witness="${escapeHtml(witness.id)}" data-classification-id="${escapeHtml(witness.classificationId)}"><div><p class="eyebrow">Recorded example</p><h4>${escapeHtml(witness.title)}</h4><p class="field-note">${escapeHtml(witness.reasonCode)} · ${escapeHtml(witness.classificationId)}</p>${dataBlock(witness.input)}</div><div><p class="eyebrow">Subject decisions</p><ul class="decision-list">${decisions}</ul></div></div>`
}

function actorsSection (report: ExperimentReport): string {
  const manifest = report.manifest as unknown as Record<string, unknown>
  const raw = manifest.actors ?? manifest.subjects
  if (!Array.isArray(raw) || raw.length === 0) return '<p class="empty-state">No subjects were recorded in the manifest.</p>'
  return `<ul class="actor-list">${raw.map(actor => {
    const item: Record<string, unknown> = actor && typeof actor === 'object' ? actor as Record<string, unknown> : { id: actor }
    const title = item.label ?? item.name ?? item.id ?? 'Subject'
    const meta = [item.role, item.version].filter(Boolean).map(value => escapeHtml(value)).join(' · ')
    return `<li><strong>${escapeHtml(title)}</strong>${meta ? `<small>${meta}</small>` : ''}</li>`
  }).join('')}</ul>`
}

function guidedDepthEvidence (report: ExperimentReport, index: number): string {
  const practitioner = [
    report.manifest.subjects,
    report.manifest.options,
    report.witnesses[0]?.decisions,
    report.witnesses[0]?.provenance ?? report.evidence.provenance,
    report.provenance.dependencies
  ][index]
  const maintainer = [
    report.manifest,
    report.evidence,
    report.witnesses[0],
    report.manifest.reduction,
    report.provenance
  ][index]
  return `<div class="depth-evidence" data-depth-min="practitioner" hidden><p class="eyebrow">Recorded context</p>${dataBlock(practitioner)}</div><div class="depth-evidence" data-depth-min="maintainer" hidden><p class="eyebrow">Source fields</p>${dataBlock(maintainer)}</div>`
}

export function renderGuided (report: ExperimentReport): string {
  const questions = report.guidedQuestions.slice(0, 5)
  const steps = questions.map((item, index) => `<article class="question-step" id="question-${index + 1}" data-step="${index + 1}" data-question="${escapeHtml(item.id)}" aria-labelledby="question-title-${index + 1}"><p class="step-counter">Question ${index + 1} of ${questions.length}</p><h4 id="question-title-${index + 1}">${escapeHtml(item.question)}</h4><p class="answer">${escapeHtml(item.answer)}</p>${index === 0 ? actorsSection(report) : ''}${index === 2 ? firstWitness(report) : ''}${index === 4 ? `<div class="replay-box"><p class="eyebrow">Exact replay</p>${dataBlock(report.replay.command, 'command')}<button type="button" class="small-button" data-copy="replay-command">Copy replay command</button></div>` : ''}${guidedDepthEvidence(report, index)}</article>`).join('')
  const stepButtons = questions.map((_, index) => `<button type="button" class="step-button" data-go-step="${index + 1}" aria-controls="question-${index + 1}" aria-label="Go to question ${index + 1}" ${index === 0 ? 'aria-current="step"' : ''}>${index + 1}</button>`).join('')
  return `<section id="guided-view" class="view" data-view="guided" aria-labelledby="guided-title">${reportHeader(report, 'guided')}${summarySection(report, 'What the run found')}<section class="panel walkthrough" aria-labelledby="walkthrough-title"><div class="section-heading"><div><p class="eyebrow">Vibe Coder mode</p><h3 id="walkthrough-title">The five-question walkthrough</h3></div><p class="section-aside">One saved run, explained step by step</p></div><label class="depth-control">Explain this <select data-explain-depth aria-label="Explanation depth"><option value="beginner">Beginner</option><option value="practitioner">Practitioner</option><option value="maintainer">Maintainer</option></select></label><nav class="step-nav" aria-label="Walkthrough questions">${stepButtons}</nav><div class="question-stack">${steps}</div><div class="step-actions"><button type="button" class="small-button" data-step-direction="previous">Previous</button><button type="button" class="primary-button" data-step-direction="next">Next question</button></div></section><section class="panel conclusion"><p class="eyebrow">Evidence boundary</p><h3>What this result establishes</h3>${claimAndLimitCallouts(report)}</section></section>`
}

function evidencePanel (id: string, title: string, value: unknown, open = false): string {
  let content = dataBlock(value)
  if (Array.isArray(value) && value.length === 0) {
    content = '<p class="empty-state">No entries were recorded for this run.</p>'
  } else if (Array.isArray(value) && value.every(item => item && typeof item === 'object' && 'label' in item && 'value' in item)) {
    content = `<dl class="evidence-items">${value.map(item => {
      const entry = item as { label: unknown; value: unknown; detail?: unknown }
      return `<div><dt>${escapeHtml(entry.label)}</dt><dd>${escapeHtml(valueText(entry.value))}${entry.detail ? `<small>${escapeHtml(entry.detail)}</small>` : ''}</dd></div>`
    }).join('')}</dl>`
  }
  return `<details class="evidence-panel" id="${id}" ${open ? 'open' : ''}><summary><span>${escapeHtml(title)}</span><span class="disclosure-hint">View recorded evidence</span></summary>${content}</details>`
}

function witnessCard (witness: ExperimentReport['witnesses'][number], index: number): string {
  const rows = witness.decisions.map(decision => `<tr><th scope="row">${escapeHtml(decision.label)}<small>${escapeHtml(decision.actorId)}</small></th><td>${escapeHtml(decision.status)}</td><td>${dataBlock(decision.value, 'cell-data')}</td><td>${escapeHtml(decision.detail ?? '')}</td></tr>`).join('')
  return `<article class="witness-card" data-witness="${escapeHtml(witness.id)}" data-classification-id="${escapeHtml(witness.classificationId)}" aria-labelledby="witness-${index}-title"><div class="witness-top"><div><p class="eyebrow">Witness ${index + 1} · ${escapeHtml(witness.reasonCode)}</p><h4 id="witness-${index}-title">${escapeHtml(witness.title)}</h4></div><span class="class-chip">${escapeHtml(witness.classificationId)}</span></div><div class="witness-grid"><div><h5>Input</h5>${dataBlock(witness.input)}</div><div><h5>Replay</h5>${dataBlock(witness.replay)}</div></div><div class="table-wrap"><table class="decision-table"><caption>Raw subject decisions for ${escapeHtml(witness.title)}</caption><thead><tr><th scope="col">Subject</th><th scope="col">Status</th><th scope="col">Value</th><th scope="col">Detail</th></tr></thead><tbody>${rows}</tbody></table></div><div class="witness-details">${evidencePanel(`witness-${index}-compiler`, 'Compiled artifacts', witness.compiler)}${evidencePanel(`witness-${index}-oracle`, 'Oracle comparison', witness.oracle)}${evidencePanel(`witness-${index}-provenance`, 'Witness provenance and reducer trace', witness.provenance)}${evidencePanel(`witness-${index}-raw`, 'Complete normalized witness', witness)}</div></article>`
}

function provenanceSection (report: ExperimentReport): string {
  return `<section class="panel" aria-labelledby="provenance-title"><div class="section-heading"><div><p class="eyebrow">Reproducibility</p><h3 id="provenance-title">Provenance and replay</h3></div></div><dl class="facts"><div><dt>Report schema</dt><dd>${escapeHtml(report.schemaVersion)}</dd></div><div><dt>Run ID</dt><dd>${escapeHtml(report.runId)}</dd></div><div><dt>Manifest digest</dt><dd class="breakable">${escapeHtml(report.manifestDigest)}</dd></div><div><dt>Runtime</dt><dd>${escapeHtml(report.provenance.runtime)}</dd></div><div><dt>Platform</dt><dd>${escapeHtml(report.provenance.platform)}</dd></div></dl><h4>Replay command</h4>${dataBlock(report.replay.command, 'command')}<p>${escapeHtml(report.replay.description)}</p><button type="button" class="small-button" data-copy="replay-command">Copy replay command</button>${evidencePanel('provenance-dependencies', 'Dependency versions', report.provenance.dependencies)}${evidencePanel('provenance-notes', 'Provenance notes', report.provenance.notes)}</section>`
}

export function renderAdvanced (report: ExperimentReport): string {
  const options = report.summary.classifications.map(item => `<option value="${escapeHtml(item.id)}">${escapeHtml(item.label)}</option>`).join('')
  const witnesses = report.witnesses.map(witnessCard).join('') || '<p class="empty-state">No witness samples were recorded. Review the null results and limits below.</p>'
  return `<section id="advanced-view" class="view" data-view="advanced" aria-labelledby="advanced-title">${reportHeader(report, 'advanced')}${summarySection(report, 'Classifications and counts')}<section class="panel" aria-labelledby="witnesses-title"><div class="section-heading"><div><p class="eyebrow">Witness explorer</p><h3 id="witnesses-title">Raw decisions and minimized examples</h3></div><p class="section-aside">${numberText(report.witnesses.length)} shown in this saved report</p></div><div class="filter-bar"><label>Classification<select id="classification-filter" data-filter-classification><option value="">All classifications</option>${options}</select></label><label>Search witnesses<input type="search" data-filter-query placeholder="Title, reason code, or input"></label></div><div class="witness-list">${witnesses}</div><p class="empty-state" data-no-filter-results hidden>No witnesses match these filters.</p></section><section class="panel" aria-labelledby="evidence-title"><div class="section-heading"><div><p class="eyebrow">Evidence layers</p><h3 id="evidence-title">Compiler, oracle, and null results</h3></div></div><div class="evidence-list">${evidencePanel('report-compiler', 'Compiled artifacts', report.evidence.compiler, true)}${evidencePanel('report-oracle', 'Oracle results', report.evidence.oracle)}${evidencePanel('report-null', 'Null results and invariant state', report.evidence.nullResults)}${evidencePanel('report-provenance', 'Method and reducer provenance', report.evidence.provenance)}${evidencePanel('report-claims', 'Claims', report.evidence.claims)}${evidencePanel('report-limits', 'Limits', report.evidence.limits)}</div></section>${provenanceSection(report)}<section class="panel" aria-labelledby="exports-title"><div class="section-heading"><div><p class="eyebrow">Normalized exports</p><h3 id="exports-title">Inspect the source report</h3></div></div><p>All views use this versioned report. Download a copy to inspect or replay it offline.</p><div class="export-actions"><button type="button" class="small-button" data-download="report-json">Download JSON</button><button type="button" class="small-button" data-download="report-markdown" hidden>Download Markdown</button></div>${evidencePanel('normalized-report', 'Complete normalized JSON', report)}</section></section>`
}

const styles = `
:root{color-scheme:light;--ink:#192a37;--muted:#536573;--line:#cfdae0;--wash:#f2f7f7;--paper:#fff;--navy:#123e49;--teal:#087f73;--aqua:#d5f3eb;--gold:#d78f31;--shadow:0 8px 28px rgba(16,52,67,.07);font-family:system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
*{box-sizing:border-box}body{margin:0;background:linear-gradient(155deg,#e5f1ee 0,#f6f7f5 270px,#f8faf9 100%);color:var(--ink);line-height:1.5}button,input,select{font:inherit}button{cursor:pointer}button:focus-visible,input:focus-visible,select:focus-visible,summary:focus-visible,a:focus-visible{outline:3px solid var(--gold);outline-offset:3px}button[hidden],section[hidden],article[hidden],p[hidden]{display:none!important}.skip-link{position:absolute;left:-999px;top:8px;background:white;padding:8px;z-index:10}.skip-link:focus{left:8px}.app-shell{max-width:1260px;margin:auto;padding:32px 32px 90px}.masthead{display:flex;align-items:center;justify-content:space-between;gap:24px;padding:6px 0 28px}.brand{display:flex;align-items:center;gap:14px}.brand-mark{width:42px;height:42px;display:grid;place-items:center;background:var(--navy);color:#fff;border-radius:12px;font-size:24px;font-weight:700;box-shadow:inset -7px -7px 0 rgba(4,143,126,.35)}.brand-name{font-weight:800;letter-spacing:.04em}.brand-sub{color:var(--muted);font-size:.87rem}.mode-switch{display:flex;gap:4px;padding:4px;border:1px solid var(--line);border-radius:12px;background:#fff}.mode-switch button{border:0;border-radius:8px;padding:9px 18px;background:transparent;color:var(--muted);font-weight:700}.mode-switch button[aria-pressed="true"]{background:var(--navy);color:#fff}.view-heading{display:flex;justify-content:space-between;gap:30px;align-items:flex-start;margin:18px 0 26px}.eyebrow{text-transform:uppercase;letter-spacing:.13em;font-size:.72rem;font-weight:800;color:var(--teal);margin:0 0 8px}.view-heading h2{font-size:clamp(2rem,4.2vw,3.5rem);line-height:1.08;letter-spacing:-.045em;margin:0}.lede{max-width:750px;color:var(--muted);font-size:1.08rem;margin:14px 0 0}.read-only-badge{white-space:nowrap;border:1px solid #a6cac1;border-radius:999px;padding:7px 13px;background:var(--aqua);color:#195246;font-size:.82rem;font-weight:750}.panel{background:var(--paper);border:1px solid var(--line);border-radius:18px;padding:26px 30px;margin:0 0 20px;box-shadow:var(--shadow)}.section-heading{display:flex;justify-content:space-between;align-items:flex-end;gap:20px;margin:0 0 20px}.section-heading h3{font-size:1.5rem;letter-spacing:-.025em;margin:0}.section-aside,.field-note{font-size:.86rem;color:var(--muted);margin:0}.field-note{margin-top:12px}.metric-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px;margin:0 0 25px}.metric{background:var(--wash);border:1px solid #e0e9e9;border-radius:12px;padding:17px 20px}.metric dt{font-size:.83rem;color:var(--muted);font-weight:650}.metric dd{margin:0}.metric strong{display:block;font-size:1.9rem;letter-spacing:-.04em;color:var(--navy);line-height:1.2}.table-wrap{overflow-x:auto}.classification-table,.decision-table{width:100%;border-collapse:collapse;text-align:left}.classification-table caption,.decision-table caption{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0,0,0,0)}th,td{padding:12px 10px;vertical-align:top;border-bottom:1px solid #e4eaec}.classification-table thead th,.decision-table thead th{background:#f7f9f9;font-size:.76rem;text-transform:uppercase;letter-spacing:.075em;color:var(--muted)}.classification-table tbody th,.decision-table tbody th{font-weight:700}.classification-table small,.decision-table small{display:block;color:var(--muted);font-weight:500;font-size:.73rem}.numeric{text-align:right;font-variant-numeric:tabular-nums;font-weight:800}.classification-label{display:block}.step-nav{display:flex;gap:9px;margin:0 0 18px}.step-button{width:37px;height:37px;border-radius:50%;border:1px solid var(--line);background:#fff;color:var(--navy);font-weight:800}.step-button[aria-current="step"]{background:var(--teal);color:#fff;border-color:var(--teal)}.question-stack{background:#f7faf9;border:1px solid #dce9e5;border-radius:14px;padding:26px}.question-step h4{font-size:clamp(1.25rem,2vw,1.8rem);line-height:1.22;margin:0 0 14px;letter-spacing:-.02em}.step-counter{color:var(--teal);font-weight:800;font-size:.82rem;margin:0 0 12px}.answer{font-size:1.05rem;max-width:78ch;white-space:pre-wrap;margin:0 0 20px}.step-actions{display:flex;justify-content:space-between;margin-top:20px}.small-button,.primary-button{border:1px solid var(--navy);border-radius:8px;background:white;color:var(--navy);padding:8px 14px;font-weight:750}.small-button:hover{background:var(--wash)}.primary-button{background:var(--navy);color:#fff}.primary-button:hover{background:#1c5862}.actor-list,.decision-list{padding:0;list-style:none;display:flex;flex-wrap:wrap;gap:10px}.actor-list li{border:1px solid #c9deda;border-radius:10px;background:#fff;padding:10px 14px}.actor-list small{display:block;color:var(--muted)}.guided-witness{display:grid;grid-template-columns:1fr 1fr;gap:18px}.guided-witness h4{font-size:1.05rem}.guided-witness .data-block{margin:8px 0}.decision-list{display:block}.decision-list li{display:flex;align-items:center;flex-wrap:wrap;gap:8px;border-bottom:1px solid var(--line);padding:8px 0}.decision-status,.class-chip{border-radius:999px;background:var(--aqua);color:#145c50;padding:3px 9px;font-size:.76rem;font-weight:800}.data-block{white-space:pre-wrap;overflow-wrap:anywhere;background:#edf4f3;border:1px solid #dce7e5;border-radius:9px;padding:12px 14px;max-height:360px;overflow:auto;margin:8px 0 16px;font-size:.82rem;line-height:1.48}.data-block code{font:inherit;font-family:ui-monospace,SFMono-Regular,Consolas,monospace}.command{background:#193d45;color:#e7fbf4;border-color:#193d45}.replay-box{margin-top:16px}.conclusion h4,.panel>h4{margin-bottom:8px}.filter-bar{display:flex;gap:12px;flex-wrap:wrap;margin:0 0 18px}.filter-bar label{display:grid;gap:6px;min-width:220px;font-size:.82rem;font-weight:750;color:var(--muted)}.filter-bar input,.filter-bar select{min-height:39px;padding:7px 10px;border:1px solid #b9cbd0;border-radius:8px;color:var(--ink);background:#fff}.witness-card{border:1px solid var(--line);border-radius:14px;padding:22px;margin:14px 0;background:#fff}.witness-top{display:flex;justify-content:space-between;gap:10px;align-items:flex-start}.witness-top h4{margin:0 0 14px;font-size:1.15rem}.witness-grid{display:grid;grid-template-columns:1fr 1fr;gap:16px}.witness-grid h5{margin:0;font-size:.83rem;text-transform:uppercase;letter-spacing:.07em;color:var(--muted)}.decision-table .data-block{margin:0;padding:6px;max-height:160px}.witness-details{margin-top:18px}.evidence-panel{border-top:1px solid var(--line);padding:0 2px}.evidence-panel:last-child{border-bottom:1px solid var(--line)}.evidence-panel summary{display:flex;justify-content:space-between;gap:15px;cursor:pointer;padding:13px 3px;font-weight:750}.evidence-panel summary::marker{color:var(--teal)}.disclosure-hint{color:var(--muted);font-weight:500;font-size:.78rem}.evidence-panel>.data-block{margin:0 0 15px}.facts{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}.facts div{border-bottom:1px solid var(--line);padding-bottom:10px}.facts dt{font-size:.75rem;color:var(--muted);font-weight:700;text-transform:uppercase}.facts dd{margin:3px 0 0;font-weight:650}.breakable{overflow-wrap:anywhere}.export-actions{display:flex;gap:8px;margin:15px 0}.empty-state{color:var(--muted);font-style:italic}.footer{color:var(--muted);font-size:.8rem;margin-top:25px;text-align:center}@media(max-width:760px){.app-shell{padding:17px 14px 70px}.masthead,.view-heading,.section-heading{align-items:flex-start;flex-direction:column}.masthead{gap:16px}.panel{padding:20px 16px}.metric-grid{grid-template-columns:1fr 1fr}.guided-witness,.witness-grid,.facts{grid-template-columns:1fr}.read-only-badge{white-space:normal}.classification-table{min-width:590px}.decision-table{min-width:650px}}@media(max-width:480px){.metric-grid{grid-template-columns:1fr}.mode-switch{width:100%}.mode-switch button{flex:1}.section-aside{margin-top:-10px}}@media(prefers-reduced-motion:no-preference){button{transition:background .16s ease,transform .16s ease}button:active{transform:scale(.98)}}@media print{body{background:white}.app-shell{padding:0}.mode-switch,.step-nav,.step-actions,.filter-bar,.export-actions,.small-button{display:none!important}.panel{box-shadow:none;break-inside:avoid}.question-step,.evidence-panel{display:block!important}.view[hidden]{display:none!important}}
.brand-name{font-size:1rem;line-height:1.2;margin:0}.depth-control{display:flex;align-items:center;gap:10px;font-weight:750;font-size:.82rem;color:var(--muted);margin:0 0 18px}.depth-control select{padding:7px 10px;border:1px solid #b9cbd0;border-radius:8px;color:var(--ink);background:#fff}.depth-evidence{margin-top:16px;border-top:1px solid var(--line);padding-top:16px}.claim-list,.limit-list{padding-left:22px}.claim-list li,.limit-list li{margin:0 0 10px}.claim-list small{display:block;color:var(--muted);font-size:.82rem;margin-top:2px}.evidence-items{margin:0 0 15px}.evidence-items div{display:grid;grid-template-columns:minmax(150px,1fr) 2fr;gap:12px;border-top:1px solid var(--line);padding:10px 2px}.evidence-items dt{font-size:.84rem;font-weight:750}.evidence-items dd{margin:0;overflow-wrap:anywhere;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:.82rem}.evidence-items small{display:block;color:var(--muted);font-family:system-ui,sans-serif;margin-top:2px}.evidence-panel>.empty-state{margin:0 0 15px}@media(max-width:600px){.evidence-items div{grid-template-columns:1fr;gap:2px}}
`

const behavior = `
(() => {
  const views = {guided: document.getElementById('guided-view'), advanced: document.getElementById('advanced-view')};
  const modeButtons = [...document.querySelectorAll('[data-mode]')];
  function showMode(mode, focusHeading = true) {
    for (const [name, section] of Object.entries(views)) section.hidden = name !== mode;
    for (const button of modeButtons) button.setAttribute('aria-pressed', String(button.dataset.mode === mode));
    const heading = document.getElementById(mode + '-title');
    if (heading && focusHeading) heading.focus({preventScroll: true});
  }
  modeButtons.forEach(button => button.addEventListener('click', () => showMode(button.dataset.mode)));
  showMode('guided', false);
  const steps = [...document.querySelectorAll('.question-step')];
  const stepButtons = [...document.querySelectorAll('[data-go-step]')];
  let currentStep = 0;
  function showStep(index) {
    currentStep = Math.min(Math.max(index, 0), steps.length - 1);
    steps.forEach((step, i) => { step.hidden = i !== currentStep; });
    stepButtons.forEach((button, i) => { if (i === currentStep) button.setAttribute('aria-current', 'step'); else button.removeAttribute('aria-current'); });
    const previous = document.querySelector('[data-step-direction="previous"]');
    const next = document.querySelector('[data-step-direction="next"]');
    if (previous) previous.disabled = currentStep === 0;
    if (next) next.disabled = currentStep === steps.length - 1;
  }
  if (steps.length) {
    showStep(0);
    stepButtons.forEach((button, i) => button.addEventListener('click', () => showStep(i)));
    document.querySelectorAll('[data-step-direction]').forEach(button => button.addEventListener('click', () => showStep(currentStep + (button.dataset.stepDirection === 'next' ? 1 : -1))));
  }
  const depthControl = document.querySelector('[data-explain-depth]');
  function showDepth() {
    const selected = depthControl ? depthControl.value : 'beginner';
    document.querySelectorAll('[data-depth-min]').forEach(section => {
      section.hidden = selected === 'beginner' || (selected === 'practitioner' && section.dataset.depthMin === 'maintainer');
    });
  }
  if (depthControl) { depthControl.addEventListener('change', showDepth); showDepth(); }
  const classFilter = document.querySelector('[data-filter-classification]');
  const queryFilter = document.querySelector('[data-filter-query]');
  function filterWitnesses() {
    const selected = classFilter ? classFilter.value : '';
    const query = queryFilter ? queryFilter.value.trim().toLocaleLowerCase() : '';
    let visible = 0;
    document.querySelectorAll('#advanced-view [data-witness]').forEach(card => {
      const match = (!selected || card.dataset.classificationId === selected) && (!query || card.textContent.toLocaleLowerCase().includes(query));
      card.hidden = !match;
      if (match) visible++;
    });
    const empty = document.querySelector('[data-no-filter-results]');
    if (empty) empty.hidden = visible !== 0;
  }
  if (classFilter) classFilter.addEventListener('change', filterWitnesses);
  if (queryFilter) queryFilter.addEventListener('input', filterWitnesses);
  const replay = document.getElementById('replay-command');
  document.querySelectorAll('[data-copy="replay-command"]').forEach(button => button.addEventListener('click', async () => {
    if (!replay || !navigator.clipboard) return;
    await navigator.clipboard.writeText(JSON.parse(replay.textContent || '""'));
    button.textContent = 'Copied';
    setTimeout(() => { button.textContent = 'Copy replay command'; }, 1800);
  }));
  document.querySelectorAll('[data-download]').forEach(button => button.addEventListener('click', () => {
    const id = button.dataset.download;
    const source = document.getElementById(id);
    if (!source) return;
    const contents = id === 'report-markdown' ? JSON.parse(source.textContent) : source.textContent;
    const filename = id === 'report-markdown' ? 'report.md' : 'report.json';
    const blob = new Blob([contents + '\\n'], {type: id === 'report-markdown' ? 'text/markdown' : 'application/json'});
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url; link.download = filename; link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }));
})();
`

function scriptJson (value: unknown): string {
  return JSON.stringify(value).replace(/</g, '\\u003c').replace(/&/g, '\\u0026')
}

/** A portable, self-contained HTML artifact. No fetches, fonts, or CDN assets. */
export function renderStandalone (report: ExperimentReport, markdown?: string): string {
  const md = markdown === undefined ? '' : `<script type="application/json" id="report-markdown">${scriptJson(markdown)}</script>`
  const mdEnable = markdown === undefined ? '' : '<script>document.querySelector(\'[data-download="report-markdown"]\').hidden = false</script>'
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light"><title>${escapeHtml(report.domain.title)} · Glasshouse Workbench</title><style>${styles}</style></head><body><a class="skip-link" href="#main">Skip to report</a><div class="app-shell"><header class="masthead"><div class="brand"><span class="brand-mark" aria-hidden="true">◇</span><div><h1 class="brand-name">Glasshouse Workbench</h1><div class="brand-sub">Local differential testing workbench</div></div></div><nav class="mode-switch" aria-label="Report views"><button type="button" data-mode="guided" aria-controls="guided-view" aria-pressed="true">Guided</button><button type="button" data-mode="advanced" aria-controls="advanced-view" aria-pressed="false">Advanced</button></nav></header><main id="main">${renderGuided(report)}${renderAdvanced(report)}</main><footer class="footer">Report schema v${escapeHtml(report.schemaVersion)} · Saved evidence · Read only</footer></div><script type="application/json" id="report-json">${scriptJson(report)}</script>${md}<script type="application/json" id="replay-command">${scriptJson(report.replay.command)}</script><script>${behavior}</script>${mdEnable}</body></html>`
}
