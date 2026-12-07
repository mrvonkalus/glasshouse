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

function makeUnisolatedProbeEnv (): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {}
  for (const [key, value] of Object.entries(process.env)) {
    if (value === undefined) continue
    const upper = key.toUpperCase()
    if (
      upper === 'GIT_DIR' ||
      upper === 'GIT_WORK_TREE' ||
      upper === 'GIT_INDEX_FILE' ||
      upper === 'GIT_COMMON_DIR' ||
      upper === 'GIT_CONFIG_PARAMETERS' ||
      upper === 'GIT_ALLOC_LIMIT' ||
      upper === 'GIT_TRACE' ||
      upper === 'GIT_TRACE2_EVENT'
    ) {
      continue
    }
    env[key] = value
  }
  return env
}

function parseCheckIgnoreVerboseZ (output: string): Map<string, { source: string; pattern: string }> {
  const fields = output.split('\0')
  const matches = new Map<string, { source: string; pattern: string }>()
  for (let i = 0; i + 3 < fields.length; i += 4) {
    const source = fields[i]
    const pattern = fields[i + 2]
    const candidatePath = fields[i + 3]
    if (candidatePath) {
      matches.set(candidatePath, { source, pattern })
    }
  }
  return matches
}

test('isolates the Git oracle from global core.excludesFile, XDG/HOME ignore, init templates, and hostile GIT_* env', () => {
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
    'GIT_ALLOC_LIMIT',
    'GIT_TRACE',
    'GIT_TRACE2_EVENT',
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
    const brokenGitconfig = path.join(tempRoot, 'broken-gitconfig')
    const traceLogPath = path.join(tempRoot, 'leaked-git-trace.log')
    const unisolatedRepo = path.join(tempRoot, 'unisolated-repo')
    const unisolatedXdgRepo = path.join(tempRoot, 'unisolated-xdg-repo')
    const unisolatedHomeRepo = path.join(tempRoot, 'unisolated-home-repo')

    fs.mkdirSync(templateInfoDir, { recursive: true })
    fs.mkdirSync(xdgGitDir, { recursive: true })
    fs.mkdirSync(homeGitDir, { recursive: true })
    fs.mkdirSync(unisolatedRepo, { recursive: true })
    fs.mkdirSync(unisolatedXdgRepo, { recursive: true })
    fs.mkdirSync(unisolatedHomeRepo, { recursive: true })

    // Use 'aa' (2-char TREE_FILES entry NOT matched by `[!a]`) in template/info/exclude
    // so Scenario 1 proves both core.excludesFile ('a') and init.templateDir ('aa') leak.
    fs.writeFileSync(globalIgnore, 'a\n', 'utf8')
    fs.writeFileSync(path.join(templateInfoDir, 'exclude'), 'aa\n', 'utf8')
    fs.writeFileSync(path.join(xdgGitDir, 'ignore'), 'c\n', 'utf8')
    fs.writeFileSync(path.join(homeGitDir, 'ignore'), 'ab\n', 'utf8')
    fs.writeFileSync(emptyGitconfig, '', 'utf8')
    fs.writeFileSync(brokenGitconfig, '[broken\n\tfoo = bar\n', 'utf8')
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
    delete process.env.GIT_ALLOC_LIMIT
    delete process.env.GIT_TRACE
    delete process.env.GIT_TRACE2_EVENT

    // Non-vacuity check: unisolated git MUST leak 'a' (from global-ignore) and
    // 'aa' (from .git/info/exclude copied via init.templateDir) under `[!a]`.
    const probeEnv1 = makeUnisolatedProbeEnv()
    execFileSync('git', ['init', '-q'], { cwd: unisolatedRepo, env: probeEnv1 })
    fs.writeFileSync(path.join(unisolatedRepo, '.gitignore'), '[!a]\n', 'utf8')
    fs.writeFileSync(path.join(unisolatedRepo, 'a'), '', 'utf8')
    fs.writeFileSync(path.join(unisolatedRepo, 'aa'), '', 'utf8')
    const leakedRaw = execFileSync('git', ['check-ignore', '--no-index', '--stdin', '-z'], {
      cwd: unisolatedRepo,
      env: probeEnv1,
      input: 'a\0aa\0',
      encoding: 'utf8',
    })
    assert.equal(leakedRaw, 'a\0aa\0')
    const leakedAttribution = parseCheckIgnoreVerboseZ(
      execFileSync('git', ['check-ignore', '-v', '--no-index', '--stdin', '-z'], {
        cwd: unisolatedRepo,
        env: probeEnv1,
        input: 'a\0aa\0',
        encoding: 'utf8',
      })
    )
    assert.equal(path.basename(leakedAttribution.get('a')?.source ?? ''), 'global-ignore')
    assert.equal(leakedAttribution.get('a')?.pattern, 'a')
    assert.equal(leakedAttribution.get('aa')?.source, '.git/info/exclude')
    assert.equal(leakedAttribution.get('aa')?.pattern, 'aa')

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

    const probeEnv2 = makeUnisolatedProbeEnv()
    execFileSync('git', ['init', '-q', '--template='], { cwd: unisolatedXdgRepo, env: probeEnv2 })
    fs.writeFileSync(path.join(unisolatedXdgRepo, '.gitignore'), '\n', 'utf8')
    fs.writeFileSync(path.join(unisolatedXdgRepo, 'c'), '', 'utf8')
    const leakedXdg = new Set(
      execFileSync('git', ['check-ignore', '--no-index', '--stdin', '-z'], {
        cwd: unisolatedXdgRepo,
        env: probeEnv2,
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

    // Scenario 3: Unshadowed $HOME/.config/git/ignore fallback (XDG_CONFIG_HOME deleted)
    delete process.env.XDG_CONFIG_HOME
    process.env.HOME = homeDir

    const probeEnv3 = makeUnisolatedProbeEnv()
    execFileSync('git', ['init', '-q', '--template='], { cwd: unisolatedHomeRepo, env: probeEnv3 })
    fs.writeFileSync(path.join(unisolatedHomeRepo, '.gitignore'), '\n', 'utf8')
    fs.writeFileSync(path.join(unisolatedHomeRepo, 'ab'), '', 'utf8')
    const leakedHomeAttribution = parseCheckIgnoreVerboseZ(
      execFileSync('git', ['check-ignore', '-v', '--no-index', '--stdin', '-z'], {
        cwd: unisolatedHomeRepo,
        env: probeEnv3,
        input: 'ab\0',
        encoding: 'utf8',
      })
    )
    assert.equal(leakedHomeAttribution.get('ab')?.pattern, 'ab')
    assert.equal(
      path.resolve(leakedHomeAttribution.get('ab')?.source ?? ''),
      path.resolve(homeGitDir, 'ignore')
    )

    const isolatedHome = buildGitignoreReport({ seed: 1111, rulesetsPerCategory: 15 })
    assert.equal(isolatedHome.status, 'available')
    assert.equal(isolatedHome.filePathDisagreements, 0)
    assert.equal(isolatedHome.existingDirCheckIgnoreDisagreements, 0)
    for (const category of isolatedHome.categories) {
      assert.equal(category.disagreements, 0)
    }

    // Scenario 4: Malformed gitconfig + GIT_ALLOC_LIMIT + GIT_TRACE regression for detectGit
    fs.writeFileSync(path.join(homeDir, '.gitconfig'), '[broken\n\tfoo = bar\n', 'utf8')
    process.env.GIT_CONFIG_GLOBAL = brokenGitconfig
    process.env.GIT_ALLOC_LIMIT = 'invalid'
    process.env.GIT_TRACE = traceLogPath

    const probeEnv4 = makeUnisolatedProbeEnv()
    assert.throws(() => {
      execFileSync('git', ['--version'], {
        env: probeEnv4,
        stdio: ['ignore', 'pipe', 'pipe'],
      })
    })
    assert.throws(() => {
      execFileSync('git', ['--version'], {
        env: { ...probeEnv4, HOME: tempRoot, GIT_CONFIG_GLOBAL: emptyGitconfig, GIT_ALLOC_LIMIT: 'invalid' },
        stdio: ['ignore', 'pipe', 'pipe'],
      })
    })
    const unisolatedTraceLogPath = path.join(tempRoot, 'unisolated-git-trace.log')
    execFileSync('git', ['--version'], {
      env: { ...probeEnv4, HOME: tempRoot, GIT_CONFIG_GLOBAL: emptyGitconfig, GIT_TRACE: unisolatedTraceLogPath },
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    assert.equal(fs.existsSync(unisolatedTraceLogPath), true)

    const isolatedHostile = buildGitignoreReport({ seed: 1111, rulesetsPerCategory: 5 })
    assert.equal(isolatedHostile.status, 'available')
    assert.equal(isolatedHostile.filePathDisagreements, 0)
    assert.equal(isolatedHostile.existingDirCheckIgnoreDisagreements, 0)
    for (const category of isolatedHostile.categories) {
      assert.equal(category.disagreements, 0)
    }
    assert.equal(fs.existsSync(traceLogPath), false)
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
