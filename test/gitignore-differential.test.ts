'use strict'

export {}

const assert: typeof import('node:assert/strict') = require('node:assert/strict')
const { execFileSync } = require('node:child_process') as typeof import('node:child_process')
const fs: typeof import('node:fs') = require('node:fs')
const os: typeof import('node:os') = require('node:os')
const path: typeof import('node:path') = require('node:path')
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

test('isolates the Git oracle from global core.excludesFile, XDG ignore, and init templates', () => {
  if (report.status === 'unavailable') {
    return
  }

  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'glasshouse-gitignore-hermetic-'))
  const envKeys = [
    'GIT_CONFIG_GLOBAL',
    'GIT_CONFIG_SYSTEM',
    'GIT_CONFIG_NOSYSTEM',
    'GIT_CONFIG_COUNT',
    'GIT_CONFIG_KEY_0',
    'GIT_CONFIG_VALUE_0',
    'GIT_TEMPLATE_DIR',
    'XDG_CONFIG_HOME',
    'HOME',
  ] as const
  const savedEnv = new Map<string, string | undefined>()
  for (const key of envKeys) {
    savedEnv.set(key, process.env[key])
  }

  try {
    const globalIgnore = path.join(tempRoot, 'global-ignore')
    const templateDir = path.join(tempRoot, 'template')
    const templateInfoDir = path.join(templateDir, 'info')
    const xdgDir = path.join(tempRoot, 'xdg')
    const xdgGitDir = path.join(xdgDir, 'git')
    const homeDir = path.join(tempRoot, 'home')
    const homeGitDir = path.join(homeDir, '.config', 'git')
    const gitconfig = path.join(tempRoot, 'gitconfig')
    const emptyGitconfig = path.join(tempRoot, 'empty-gitconfig')
    const unisolatedRepo = path.join(tempRoot, 'unisolated-repo')
    const unisolatedXdgRepo = path.join(tempRoot, 'unisolated-xdg-repo')

    fs.mkdirSync(templateInfoDir, { recursive: true })
    fs.mkdirSync(xdgGitDir, { recursive: true })
    fs.mkdirSync(homeGitDir, { recursive: true })
    fs.mkdirSync(unisolatedRepo, { recursive: true })
    fs.mkdirSync(unisolatedXdgRepo, { recursive: true })

    fs.writeFileSync(globalIgnore, 'a\n', 'utf8')
    fs.writeFileSync(path.join(templateInfoDir, 'exclude'), 'b\n', 'utf8')
    fs.writeFileSync(path.join(xdgGitDir, 'ignore'), 'c\n', 'utf8')
    fs.writeFileSync(path.join(homeGitDir, 'ignore'), 'ab\n', 'utf8')
    fs.writeFileSync(emptyGitconfig, '', 'utf8')
    fs.writeFileSync(
      gitconfig,
      [
        '[core]',
        `\texcludesFile = ${globalIgnore.replace(/\\/g, '/')}`,
        '\tignorecase = true',
        '[init]',
        `\ttemplateDir = ${templateDir.replace(/\\/g, '/')}`,
        '',
      ].join('\n'),
      'utf8'
    )

    // Scenario 1: Global excludesFile + GIT_CONFIG_COUNT + init.templateDir + XDG + HOME
    process.env.GIT_CONFIG_NOSYSTEM = '1'
    process.env.GIT_CONFIG_SYSTEM = emptyGitconfig
    process.env.GIT_CONFIG_GLOBAL = gitconfig
    process.env.GIT_TEMPLATE_DIR = templateDir
    process.env.GIT_CONFIG_COUNT = '1'
    process.env.GIT_CONFIG_KEY_0 = 'core.excludesFile'
    process.env.GIT_CONFIG_VALUE_0 = globalIgnore
    process.env.XDG_CONFIG_HOME = xdgDir
    process.env.HOME = homeDir

    // Non-vacuity check: unisolated git MUST leak 'a' (core.excludesFile) and 'b' (init template) under [!a]
    execFileSync('git', ['init', '-q'], { cwd: unisolatedRepo })
    fs.writeFileSync(path.join(unisolatedRepo, '.gitignore'), '[!a]\n', 'utf8')
    fs.writeFileSync(path.join(unisolatedRepo, 'a'), '', 'utf8')
    fs.writeFileSync(path.join(unisolatedRepo, 'b'), '', 'utf8')
    const leaked = new Set(
      execFileSync('git', ['check-ignore', '--no-index', '--stdin', '-z'], {
        cwd: unisolatedRepo,
        input: 'a\0b\0',
        encoding: 'utf8',
      })
        .split('\0')
        .filter(Boolean)
    )
    assert.equal(leaked.has('a'), true)
    assert.equal(leaked.has('b'), true)

    const isolated = buildGitignoreReport({ seed: 1111, rulesetsPerCategory: 15 })
    assert.equal(isolated.status, 'available')
    assert.equal(isolated.filePathDisagreements, 0)
    assert.equal(isolated.existingDirCheckIgnoreDisagreements, 0)
    for (const category of isolated.categories) {
      assert.equal(category.disagreements, 0)
    }

    // Scenario 2: XDG_CONFIG_HOME fallback when core.excludesFile is unset in global config
    process.env.GIT_CONFIG_GLOBAL = emptyGitconfig
    delete process.env.GIT_CONFIG_COUNT
    delete process.env.GIT_CONFIG_KEY_0
    delete process.env.GIT_CONFIG_VALUE_0
    delete process.env.GIT_TEMPLATE_DIR

    execFileSync('git', ['init', '-q', '--template='], { cwd: unisolatedXdgRepo })
    fs.writeFileSync(path.join(unisolatedXdgRepo, '.gitignore'), '\n', 'utf8')
    fs.writeFileSync(path.join(unisolatedXdgRepo, 'c'), '', 'utf8')
    const leakedXdg = new Set(
      execFileSync('git', ['check-ignore', '--no-index', '--stdin', '-z'], {
        cwd: unisolatedXdgRepo,
        input: 'c\0',
        encoding: 'utf8',
      })
        .split('\0')
        .filter(Boolean)
    )
    assert.equal(leakedXdg.has('c'), true)

    const isolatedXdg = buildGitignoreReport({ seed: 1111, rulesetsPerCategory: 15 })
    assert.equal(isolatedXdg.status, 'available')
    assert.equal(isolatedXdg.filePathDisagreements, 0)
    assert.equal(isolatedXdg.existingDirCheckIgnoreDisagreements, 0)
    for (const category of isolatedXdg.categories) {
      assert.equal(category.disagreements, 0)
    }
  } finally {
    for (const key of envKeys) {
      const prior = savedEnv.get(key)
      if (prior === undefined) {
        delete process.env[key]
      } else {
        process.env[key] = prior
      }
    }
    fs.rmSync(tempRoot, { recursive: true, force: true })
  }
})
