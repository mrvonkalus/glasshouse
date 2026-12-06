'use strict'

export {}

// Deterministic `.gitignore` differential harness comparing `ignore@7.0.17`
// (`{ ignorecase: false }`) against real `git check-ignore --no-index --stdin -z`
// (`core.ignorecase = false`) inside an isolated temporary git repository.
//
// Preserved as an explicit verified null result across generated file-path and
// existing-directory corpora, alongside explicit documentation of alignment
// choices (case sensitivity, leading-`:` git pathspec magic, and `ignores()` vs
// `checkIgnore()` on trailing-slash directories). See
// docs/CROSS-RUNTIME-GLOB-CONTRACT.md.

const { execFileSync } = require('node:child_process') as typeof import('node:child_process')
const fs = require('node:fs') as typeof import('node:fs')
const os = require('node:os') as typeof import('node:os')
const path = require('node:path') as typeof import('node:path')
type IgnoreInstance = {
  add: (patterns: string | ReadonlyArray<string>) => IgnoreInstance
  ignores: (candidatePath: string) => boolean
  checkIgnore: (candidatePath: string) => { ignored: boolean; unignored: boolean }
}
const ignore = require('ignore') as (options?: {
  ignorecase?: boolean
  ignoreCase?: boolean
  allowRelativePaths?: boolean
}) => IgnoreInstance
const { makeRand } = require('../lib/rand') as {
  makeRand: (seed?: number) => {
    rnd: () => number
    int: (n: number) => number
    pick: <T>(arr: readonly T[]) => T
  }
}

type DiffWitness = {
  rules: string[]
  candidatePath: string
  gitIgnored: boolean
  ignoreResult: boolean
  mode: 'ignores' | 'checkIgnore'
}

type CategorySummary = {
  id: string
  label: string
  mode: 'ignores' | 'checkIgnore'
  rulesets: number
  pathsPerRuleset: number
  checked: number
  disagreements: number
  samples: DiffWitness[]
}

type GitignoreDifferentialReport =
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
      categories: CategorySummary[]
      alignmentNotes: string[]
    }

const TREE_FILES = [
  'a', 'b', 'c', 'ab', 'aa', 'aaa', 'aba', 'aab', 'abb', 'abab', 'aabbc', 'ababc', 'ababab',
  'a.b', 'a0b', 'a-b', 'a]b', 'a[b', 'a:b', 'a!b', 'a^b', 'a\\b', 'a*b', 'a?b', 'a b', 'a  b',
  'x:]', 'x:]a', 'a]', ']', '[', '-', 'x:', '!', '^', '*', '?', '\\', '#', ' ', '\t', '1', 'A', 'Z', '_',
  'a ', 'a  ', 'a\\', 'a\\ ', '#a', '!a', '.a', '..a', 'a..',
  'd/a', 'd/b', 'd/ab', 'd/aa', 'd/abab', 'd/.a',
  'd/sub/a', 'd/sub/b', 'd/sub/ab',
  'daa/bb_f', 'daa/bb/cc', 'dab/ab', 'dab/ba', 'daba/bab', 'daab/ccd', 'abbx/c', 'abxb/c',
  'x/y/z',
] as const

const TREE_DIRS = [
  'd/', 'd/sub/', 'daa/', 'daa/bb/', 'dab/', 'daba/', 'daab/', 'abbx/', 'abxb/', 'x/', 'x/y/',
] as const

const BRACKET_PARTS = [
  'a', 'b', 'c', 'z', 'A', 'Z', '0', '9', '.', '/', '-', ']', '[', '!', '^', ':',
  '\\', '\\]', '\\-', '\\[', '\\\\', '\\!', '\\^',
  '[:alpha:]', '[:digit:]', '[:punct:]', '[:space:]', '[:bad:]',
  '[:', ':]', '[:a', 'a:]',
] as const

const PIN_WILDCARD_ATOMS = [
  'a', 'b', 'ab', 'ba', '?', '[ab]', '[!a]', '[.-0]', 'd/', 'daa/', 'dab/', 'daba/',
] as const

const ESCAPE_PARTS = [
  'a', 'b', ' ', '  ', '\t', '\\', '\\\\', '\\ ', '\\*', '\\?', '\\[', '\\]',
  '\\/', '\\#', '\\!', '\\a', '*', '**', '***', '?', '/', '#', '!', '[a]',
] as const

const DIR_GLOBSTAR_RULES: ReadonlyArray<readonly string[]> = [
  ['d/'], ['d/*'], ['d/**'], ['d/**/'], ['d/**/**'], ['d/**/**/'],
  ['d/*/'], ['d/*/**'], ['d/**/*'], ['d/***/'], ['d/***'],
  ['*/'], ['*/*'], ['*/**'], ['*/**/'], ['**'], ['**/'], ['/**'], ['/**/'], ['/**/*'],
  ['**/d'], ['**/d/'], ['**/d/*'], ['**/d/**'], ['**/d/**/'],
  ['d/sub/'], ['d/sub/*'], ['d/sub/**'], ['d/sub/**/'],
  ['d/*', '!d/sub/'], ['d/**', '!d/sub/'], ['d/**/', '!d/sub/'],
  ['*', '!d/'], ['*', '!d'], ['**', '!d/'], ['**/*', '!d/'],
  ['d', '!d/'], ['d/', '!d'], ['d/**', '!d/**'], ['d/*', '!d/*'],
  ['d/sub', '!d/sub/'], ['d/*', '!d/sub', 'd/sub/*'],
  ['d\\*/'], ['d\\*'], ['d\\\\*'], ['d\\\\*/'],
  ['[d]/*'], ['[d]/**'], ['[d]/**/'], ['d/[s]ub/**'], ['d/[s]ub/**/'],
  ['d/*/*'], ['d/*/**'], ['d/**/**'],
]

function createIsolatedGitEnv (
  emptyHomeDir: string,
  emptyConfigFile: string
): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {}
  for (const [key, value] of Object.entries(process.env)) {
    if (value === undefined) continue
    const upper = key.toUpperCase()
    if (
      upper.startsWith('GIT_') ||
      upper === 'HOME' ||
      upper === 'USERPROFILE' ||
      upper === 'XDG_CONFIG_HOME'
    ) {
      continue
    }
    env[key] = value
  }
  env.HOME = emptyHomeDir
  env.USERPROFILE = emptyHomeDir
  env.XDG_CONFIG_HOME = emptyHomeDir
  env.GIT_CONFIG_NOSYSTEM = '1'
  env.GIT_CONFIG_SYSTEM = emptyConfigFile
  env.GIT_CONFIG_GLOBAL = emptyConfigFile
  return env
}

function detectGit (gitEnv: NodeJS.ProcessEnv): { available: boolean; version: string | null } {
  try {
    const out = execFileSync('git', ['--version'], {
      env: gitEnv,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim()
    return { available: true, version: out }
  } catch {
    return { available: false, version: null }
  }
}

function gitCheckIgnoreBatch (
  repoDir: string,
  gitEnv: NodeJS.ProcessEnv,
  rules: ReadonlyArray<string>,
  paths: ReadonlyArray<string>
): Set<string> {
  fs.writeFileSync(path.join(repoDir, '.gitignore'), `${rules.join('\n')}\n`, 'utf8')
  const input = `${paths.join('\0')}\0`
  let stdout = ''
  try {
    stdout = execFileSync(
      'git',
      ['-c', 'core.excludesFile=', '-c', 'core.ignorecase=false', 'check-ignore', '--no-index', '--stdin', '-z'],
      {
        cwd: repoDir,
        env: gitEnv,
        input,
        encoding: 'utf8',
        maxBuffer: 20 * 1024 * 1024,
      }
    )
  } catch (error) {
    const err = error as { status?: number; stdout?: string }
    if (err.status === 1) {
      stdout = err.stdout ?? ''
    } else {
      throw error
    }
  }
  return new Set(stdout.split('\0').filter(Boolean))
}

function evaluateCategory (
  repoDir: string,
  gitEnv: NodeJS.ProcessEnv,
  id: string,
  label: string,
  rulesets: ReadonlyArray<ReadonlyArray<string>>,
  paths: ReadonlyArray<string>,
  mode: 'ignores' | 'checkIgnore'
): CategorySummary {
  let checked = 0
  let disagreements = 0
  const samples: DiffWitness[] = []

  for (const rules of rulesets) {
    const gitIgnored = gitCheckIgnoreBatch(repoDir, gitEnv, rules, paths)
    const matcher = ignore({ ignorecase: false }).add([...rules])

    for (const candidatePath of paths) {
      checked++
      const g = gitIgnored.has(candidatePath)
      const i =
        mode === 'checkIgnore'
          ? matcher.checkIgnore(candidatePath).ignored
          : matcher.ignores(candidatePath)

      if (g !== i) {
        disagreements++
        if (samples.length < 10) {
          samples.push({
            rules: [...rules],
            candidatePath,
            gitIgnored: g,
            ignoreResult: i,
            mode,
          })
        }
      }
    }
  }

  return {
    id,
    label,
    mode,
    rulesets: rulesets.length,
    pathsPerRuleset: paths.length,
    checked,
    disagreements,
    samples,
  }
}

function buildGitignoreReport (options: {
  seed?: number
  rulesetsPerCategory?: number
} = {}): GitignoreDifferentialReport {
  const ignorePkg = require('ignore/package.json') as { version: string }
  const seed = options.seed ?? 1111
  const perCategory = options.rulesetsPerCategory ?? 100
  const { rnd, int, pick } = makeRand(seed)

  const sandboxDir = fs.mkdtempSync(path.join(os.tmpdir(), 'glasshouse-gitignore-'))
  const repoDir = path.join(sandboxDir, 'repo')
  const emptyHomeDir = path.join(sandboxDir, 'home')
  const emptyConfigFile = path.join(sandboxDir, 'empty-gitconfig')
  try {
    fs.mkdirSync(repoDir, { recursive: true })
    fs.mkdirSync(emptyHomeDir, { recursive: true })
    fs.writeFileSync(emptyConfigFile, '', 'utf8')
    const gitEnv = createIsolatedGitEnv(emptyHomeDir, emptyConfigFile)
    const gitInfo = detectGit(gitEnv)

    if (!gitInfo.available || gitInfo.version === null) {
      return {
        name: 'gitignore differential (ignore vs git check-ignore)',
        status: 'unavailable',
        reason: 'git executable is unavailable',
        ignoreVersion: ignorePkg.version,
      }
    }

    execFileSync('git', ['init', '-q', '--template='], { cwd: repoDir, env: gitEnv })
    const infoExclude = path.join(repoDir, '.git', 'info', 'exclude')
    if (fs.existsSync(infoExclude)) {
      fs.writeFileSync(infoExclude, '', 'utf8')
    }
    execFileSync('git', ['config', 'core.ignorecase', 'false'], { cwd: repoDir, env: gitEnv })
    execFileSync('git', ['config', 'core.excludesFile', ''], { cwd: repoDir, env: gitEnv })

    for (const file of TREE_FILES) {
      const full = path.join(repoDir, file)
      fs.mkdirSync(path.dirname(full), { recursive: true })
      fs.writeFileSync(full, '')
    }

    // 1. Bracket expressions (include targeted edge cases + seeded draws)
    const bracketRulesets: string[][] = [
      ['[!a]'], ['[^a]'], ['[c-a]'], ['[Z-a]'], ['[A-\\]]'], ['[]a]'], ['[!]]'],
      ['a[.-0]b'], ['a[a/b]c'], ['x[a-[:alpha:]]'], ['x[[:alpha:a]'], ['[[:alpha:]]'],
      ['[![:digit:]]'], ['[[:bad:]]'], ['[a'],
    ]
    const seenBracket = new Set(bracketRulesets.map(r => r[0]))
    while (bracketRulesets.length < perCategory) {
      const lead = pick(['', '!', '^'] as const)
      const count = 1 + int(4)
      let body = ''
      for (let j = 0; j < count; j++) body += pick(BRACKET_PARTS)
      const pre = pick(['', 'a', 'd/', 'x'] as const)
      const suf = pick(['', 'b', ']'] as const)
      const rule = `${pre}[${lead}${body}]${suf}`
      if (seenBracket.has(rule)) continue
      seenBracket.add(rule)
      bracketRulesets.push([rule])
    }

    // 2. Multi-wildcard (`pinWildcards`) patterns
    const pinRulesets: string[][] = [
      ['*a*b*c'], ['*a*b/c*d'], ['*a*b/*c*d'], ['*a*b?/*c*'], ['*[.-0]*a*'],
    ]
    const seenPin = new Set(pinRulesets.map(r => r[0]))
    while (pinRulesets.length < perCategory) {
      const segs = 2 + int(3)
      let rule = rnd() < 0.5 ? '*' : pick(['a*', 'b*', 'd/*', ''] as const)
      for (let j = 0; j < segs; j++) {
        rule += pick(PIN_WILDCARD_ATOMS)
        if (j < segs - 1 || rnd() < 0.6) rule += '*'
      }
      if (seenPin.has(rule)) continue
      seenPin.add(rule)
      pinRulesets.push([rule])
    }

    // 3. Backslash escapes, whitespace, comments, negation prefixes, star runs
    const escRulesets: string[][] = [
      ['a\\ '], ['a\\  '], ['a\\\\ '], ['a\\\\\\ '], ['\\#a'], ['\\!a'],
      ['a\\*b'], ['a\\\\*'], ['a\\\\\\*'], ['a\\[b]'], ['a/***/b'], ['**/**'],
    ]
    const seenEsc = new Set(escRulesets.map(r => r[0]))
    while (escRulesets.length < perCategory) {
      const count = 1 + int(4)
      let rule = ''
      for (let j = 0; j < count; j++) rule += pick(ESCAPE_PARTS)
      if (seenEsc.has(rule)) continue
      seenEsc.add(rule)
      escRulesets.push([rule])
    }

    // 4. Multi-rule negation & parent-directory re-inclusion
    const multiRulesets: string[][] = [
      ['d/', '!d/a'],
      ['d/*', '!d/a'],
      ['d/**', '!d/a'],
      ['d/**', '!d/sub/', '!d/sub/a'],
      ['*', '!d/', '!d/a'],
      ['*', '!*/', '!d/sub/a'],
      ['d', '!d/'],
      ['a', '!a/'],
    ]
    const multiAtoms = [
      'a', 'b', 'd', 'd/', 'd/a', 'd/*', 'd/**', '**/a', '/a', 'a/', '*.b',
      '[!a]', 'd/sub/a', '*', 'd/sub/', 'd/sub/*',
    ] as const
    while (multiRulesets.length < perCategory) {
      const n = 2 + int(3)
      const rules: string[] = []
      for (let j = 0; j < n; j++) {
        const neg = rnd() < 0.4 ? '!' : ''
        rules.push(`${neg}${pick(multiAtoms)}`)
      }
      multiRulesets.push(rules)
    }

    const categories: CategorySummary[] = [
      evaluateCategory(
        repoDir,
        gitEnv,
        'brackets-files',
        'Bracket expressions on files (ignores)',
        bracketRulesets,
        TREE_FILES,
        'ignores'
      ),
      evaluateCategory(
        repoDir,
        gitEnv,
        'pin-wildcards-files',
        'Multi-wildcard pinWildcards patterns on files (ignores)',
        pinRulesets,
        TREE_FILES,
        'ignores'
      ),
      evaluateCategory(
        repoDir,
        gitEnv,
        'escapes-whitespace-files',
        'Escapes, trailing whitespace, and star runs on files (ignores)',
        escRulesets,
        TREE_FILES,
        'ignores'
      ),
      evaluateCategory(
        repoDir,
        gitEnv,
        'multi-rule-negation-files',
        'Multi-rule negation and parent-dir re-inclusion on files (ignores)',
        multiRulesets,
        TREE_FILES,
        'ignores'
      ),
      evaluateCategory(
        repoDir,
        gitEnv,
        'globstars-files',
        'Globstar and trailing-slash rules on files (ignores)',
        DIR_GLOBSTAR_RULES,
        TREE_FILES,
        'ignores'
      ),
      evaluateCategory(
        repoDir,
        gitEnv,
        'globstars-dirs-checkIgnore',
        'Globstar and trailing-slash rules on existing dirs (checkIgnore)',
        DIR_GLOBSTAR_RULES,
        TREE_DIRS,
        'checkIgnore'
      ),
    ]

    // Measure documented ignores() vs checkIgnore() delta on trailing-slash dirs
    let dirIgnoresVsCheckIgnoreDeltas = 0
    for (const rules of DIR_GLOBSTAR_RULES) {
      const matcher = ignore({ ignorecase: false }).add([...rules])
      for (const dirPath of TREE_DIRS) {
        if (matcher.ignores(dirPath) !== matcher.checkIgnore(dirPath).ignored) {
          dirIgnoresVsCheckIgnoreDeltas++
        }
      }
    }

    // Basename-shortcut internal invariance: adding unreachable basename or
    // inner-slash rules must never flip any decision.
    let basenameShortcutFlips = 0
    for (const rules of multiRulesets) {
      const base = ignore({ ignorecase: false }).add(rules)
      const forceShortcut = ignore({ ignorecase: false }).add([
        ...rules, 'zzz1', 'zzz2', 'zzz3', 'zzz4', 'zzz5',
      ])
      const forceNoShortcut = ignore({ ignorecase: false }).add([
        ...rules, 'z/1', 'z/2', 'z/3', 'z/4', 'z/5',
      ])
      for (const candidatePath of TREE_FILES.slice(0, 20)) {
        const r0 = base.ignores(candidatePath)
        if (
          r0 !== forceShortcut.ignores(candidatePath) ||
          r0 !== forceNoShortcut.ignores(candidatePath)
        ) {
          basenameShortcutFlips++
        }
      }
    }

    const totalChecks = categories.reduce((sum, cat) => sum + cat.checked, 0)
    const filePathDisagreements = categories
      .filter(cat => cat.mode === 'ignores')
      .reduce((sum, cat) => sum + cat.disagreements, 0)
    const existingDirCheckIgnoreDisagreements = categories
      .filter(cat => cat.mode === 'checkIgnore')
      .reduce((sum, cat) => sum + cat.disagreements, 0)

    return {
      name: 'gitignore differential (ignore vs git check-ignore)',
      status: 'available',
      provenance: {
        gitVersion: gitInfo.version,
        ignoreVersion: ignorePkg.version,
        nodeVersion: process.version,
        platform: process.platform,
        ignorecaseAligned: false,
      },
      seed,
      totalChecks,
      filePathDisagreements,
      existingDirCheckIgnoreDisagreements,
      documentedDirIgnoresVsCheckIgnoreDeltas: dirIgnoresVsCheckIgnoreDeltas,
      basenameShortcutFlips,
      categories,
      alignmentNotes: [
        'Aligned ignore({ ignorecase: false }) with git core.ignorecase = false on Linux.',
        'Isolated git from host GIT_* env vars, system/global/XDG configs, init templates, and .git/info/exclude so oracle decisions depend solely on the generated .gitignore rules.',
        'Excluded leading-":" filenames because git check-ignore treats leading ":" as pathspec magic and rejects --literal-pathspecs.',
        'Compared existing trailing-slash directories via ignore.checkIgnore() rather than ignore.ignores() (documented #21/#77/#169 behavior).',
      ],
    }
  } finally {
    fs.rmSync(sandboxDir, { recursive: true, force: true })
  }
}

function renderMarkdown (report: GitignoreDifferentialReport): string {
  if (report.status === 'unavailable') {
    return `# ${report.name}\n\n- **Status:** unavailable (${report.reason})`
  }
  const lines = [
    `# ${report.name}`,
    '',
    `- **Oracle:** \`${report.provenance.gitVersion}\` (\`core.ignorecase = false\`)`,
    `- **Subject:** \`ignore@${report.provenance.ignoreVersion}\` (\`{ ignorecase: false }\`)`,
    `- **Total checks:** ${report.totalChecks.toLocaleString('en-US')} (seed ${report.seed})`,
    `- **File-path disagreements (\`ignores()\`):** ${report.filePathDisagreements}`,
    `- **Existing-directory disagreements (\`checkIgnore()\`):** ${report.existingDirCheckIgnoreDisagreements}`,
    `- **Basename-shortcut invariance flips:** ${report.basenameShortcutFlips}`,
    `- **Documented \`ignores()\` vs \`checkIgnore()\` trailing-slash directory deltas:** ${report.documentedDirIgnoresVsCheckIgnoreDeltas}`,
    '',
    '| Category | Mode | Rulesets | Checks | Disagreements |',
    '|---|---|---:|---:|---:|',
    ...report.categories.map(
      cat =>
        `| ${cat.label} | \`${cat.mode}\` | ${cat.rulesets} | ${cat.checked.toLocaleString('en-US')} | ${cat.disagreements} |`
    ),
  ]
  return lines.join('\n')
}

function renderCompactJson (report: GitignoreDifferentialReport): string {
  return JSON.stringify(report, null, 2)
}

module.exports = {
  buildGitignoreReport,
  renderMarkdown,
  renderCompactJson,
}

if (require.main === module) {
  const report = buildGitignoreReport()
  const jsonFlag = process.argv.includes('--json')
  console.log(jsonFlag ? renderCompactJson(report) : renderMarkdown(report))
}
