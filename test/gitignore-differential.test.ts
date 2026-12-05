'use strict'

export {}

const assert: typeof import('node:assert/strict') = require('node:assert/strict')
const test: typeof import('node:test') = require('node:test')

type GitignoreReport =
  | {
      name: string
      status: 'unavailable'
      reason: string
      ignoreVersion: string
    }
  | {
      name: string
      status: 'available'
      provenance: {
        gitVersion: string
        ignoreVersion: string
        nodeVersion: string
        platform: string
        ignorecaseAligned: false
      }
      seed: number
      totalChecks: number
      filePathDisagreements: number
      existingDirCheckIgnoreDisagreements: number
      documentedDirIgnoresVsCheckIgnoreDeltas: number
      basenameShortcutFlips: number
      categories: Array<{
        id: string
        label: string
        mode: 'ignores' | 'checkIgnore'
        rulesets: number
        pathsPerRuleset: number
        checked: number
        disagreements: number
      }>
      alignmentNotes: string[]
    }

const {
  buildGitignoreReport,
  renderMarkdown,
  renderCompactJson,
} = require('../harnesses/gitignore-differential') as {
  buildGitignoreReport: (options?: {
    seed?: number
    rulesetsPerCategory?: number
  }) => GitignoreReport
  renderMarkdown: (report: GitignoreReport) => string
  renderCompactJson: (report: GitignoreReport) => string
}

const report = buildGitignoreReport()

test('ignore@7.0.17 achieves zero disagreements against real git check-ignore across aligned corpora', () => {
  if (report.status === 'unavailable') {
    assert.match(report.reason, /git/)
    return
  }

  assert.equal(report.status, 'available')
  assert.equal(report.provenance.ignorecaseAligned, false)
  assert.equal(report.totalChecks, 33282)
  assert.equal(report.filePathDisagreements, 0)
  assert.equal(report.existingDirCheckIgnoreDisagreements, 0)
  assert.equal(report.basenameShortcutFlips, 0)
  assert.equal(report.documentedDirIgnoresVsCheckIgnoreDeltas, 59)
  assert.equal(report.categories.length, 6)
  for (const category of report.categories) {
    assert.equal(category.disagreements, 0)
  }
})

test('gitignore differential report is deterministic and exports consistent Markdown and JSON', () => {
  const first = buildGitignoreReport({ seed: 1111, rulesetsPerCategory: 20 })
  const second = buildGitignoreReport({ seed: 1111, rulesetsPerCategory: 20 })
  assert.deepEqual(first, second)

  const markdown = renderMarkdown(report)
  const json = renderCompactJson(report)
  assert.deepEqual(JSON.parse(json), report)
  assert.match(markdown, /gitignore differential/)
  if (report.status === 'available') {
    assert.match(markdown, /File-path disagreements \(`ignores\(\)`\):\*?\*?\s*0/)
    assert.match(markdown, /Existing-directory disagreements \(`checkIgnore\(\)`\):\*?\*?\s*0/)
  }
})
