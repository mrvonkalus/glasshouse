'use strict'

import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import test from 'node:test'

interface ParsedDiffHunk {
  oldStart: number
  oldCount: number
  newStart: number
  newCount: number
  addedLines: number
  removedLines: number
  contextLines: number
}

interface ParsedDiffFile {
  aPath: string
  bPath: string
  hunks: ParsedDiffHunk[]
  addedLines: number
  removedLines: number
}

function resolveRepoRoot(): string {
  const fromBuild = path.resolve(__dirname, '../..')
  if (fs.existsSync(path.join(fromBuild, 'patches'))) {
    return fromBuild
  }
  const fromSource = path.resolve(__dirname, '..')
  if (fs.existsSync(path.join(fromSource, 'patches'))) {
    return fromSource
  }
  throw new Error(`Unable to locate repository root from ${__dirname}`)
}

export function parseUnifiedDiff(patchText: string, label: string): ParsedDiffFile[] {
  assert.ok(patchText.trim().length > 0, `${label}: patch file must be non-empty`)
  const rawLines = patchText.split(/\r?\n/)
  if (rawLines.length > 0 && rawLines[rawLines.length - 1] === '') {
    rawLines.pop()
  }

  const files: ParsedDiffFile[] = []
  let i = 0

  while (i < rawLines.length) {
    const header = rawLines[i]
    const diffMatch = header.match(/^diff --git a\/(.+) b\/(.+)$/)
    assert.ok(
      diffMatch !== null,
      `${label}:${i + 1}: expected "diff --git a/... b/...", got ${JSON.stringify(header)}`
    )
    const aPath = diffMatch[1]
    const bPath = diffMatch[2]
    assert.ok(!aPath.startsWith('/') && !aPath.includes('..'), `${label}: unsafe aPath ${aPath}`)
    assert.ok(!bPath.startsWith('/') && !bPath.includes('..'), `${label}: unsafe bPath ${bPath}`)
    i += 1

    // Optional extended header lines (index, old/new mode, etc.) until "--- a/..."
    while (
      i < rawLines.length &&
      !rawLines[i].startsWith('--- ') &&
      !rawLines[i].startsWith('+++ ') &&
      !rawLines[i].startsWith('@@ ')
    ) {
      assert.ok(
        !rawLines[i].startsWith('diff --git '),
        `${label}: missing "--- a/" header for ${aPath}`
      )
      i += 1
    }

    assert.ok(i + 1 < rawLines.length, `${label}: expected "--- a/${aPath}" header (truncated)`)
    assert.equal(
      rawLines[i],
      `--- a/${aPath}`,
      `${label}:${i + 1}: expected "--- a/${aPath}", got ${JSON.stringify(rawLines[i])}`
    )
    i += 1
    assert.equal(
      rawLines[i],
      `+++ b/${bPath}`,
      `${label}:${i + 1}: expected "+++ b/${bPath}", got ${JSON.stringify(rawLines[i])}`
    )
    i += 1

    const fileEntry: ParsedDiffFile = {
      aPath,
      bPath,
      hunks: [],
      addedLines: 0,
      removedLines: 0,
    }

    while (i < rawLines.length && !rawLines[i].startsWith('diff --git ')) {
      const hunkLine = rawLines[i]
      const hunkMatch = hunkLine.match(
        /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/
      )
      assert.ok(
        hunkMatch !== null,
        `${label}:${i + 1}: expected "@@ -l,s +l,s @@", got ${JSON.stringify(hunkLine)}`
      )
      const oldStart = Number(hunkMatch[1])
      const oldCount = hunkMatch[2] !== undefined ? Number(hunkMatch[2]) : 1
      const newStart = Number(hunkMatch[3])
      const newCount = hunkMatch[4] !== undefined ? Number(hunkMatch[4]) : 1
      i += 1

      let seenOld = 0
      let seenNew = 0
      let addedLines = 0
      let removedLines = 0
      let contextLines = 0

      while (i < rawLines.length && (seenOld < oldCount || seenNew < newCount)) {
        const line = rawLines[i]
        if (line === '\\ No newline at end of file') {
          i += 1
          continue
        }
        const prefix = line[0]
        if (prefix === ' ') {
          seenOld += 1
          seenNew += 1
          contextLines += 1
        } else if (prefix === '+') {
          seenNew += 1
          addedLines += 1
        } else if (prefix === '-') {
          seenOld += 1
          removedLines += 1
        } else {
          assert.fail(
            `${label}:${i + 1}: invalid unified diff line prefix ${JSON.stringify(line)}`
          )
        }
        i += 1
      }

      if (i < rawLines.length && rawLines[i] === '\\ No newline at end of file') {
        i += 1
      }

      assert.equal(
        seenOld,
        oldCount,
        `${label}: hunk @@ -${oldStart},${oldCount} +${newStart},${newCount} @@ old line count mismatch`
      )
      assert.equal(
        seenNew,
        newCount,
        `${label}: hunk @@ -${oldStart},${oldCount} +${newStart},${newCount} @@ new line count mismatch`
      )

      fileEntry.hunks.push({
        oldStart,
        oldCount,
        newStart,
        newCount,
        addedLines,
        removedLines,
        contextLines,
      })
      fileEntry.addedLines += addedLines
      fileEntry.removedLines += removedLines
    }

    assert.ok(fileEntry.hunks.length > 0, `${label}: file ${bPath} must have at least one hunk`)
    files.push(fileEntry)
  }

  assert.ok(files.length > 0, `${label}: must modify at least one file`)
  return files
}

test('upstream patches: every .patch in patches/ is a valid unified diff with test additions and docs coverage', () => {
  const repoRoot = resolveRepoRoot()
  const patchesDir = path.join(repoRoot, 'patches')
  const draftsPath = path.join(repoRoot, 'docs', 'UPSTREAM-CIDR-DRAFTS.md')
  const findingsPath = path.join(repoRoot, 'FINDINGS-LOG.md')
  const readmePath = path.join(repoRoot, 'README.md')

  const draftsDoc = fs.readFileSync(draftsPath, 'utf8')
  const findingsDoc = fs.readFileSync(findingsPath, 'utf8')
  const readmeDoc = fs.readFileSync(readmePath, 'utf8')

  const patchFiles = fs
    .readdirSync(patchesDir)
    .filter((name) => name.endsWith('.patch'))
    .sort()

  const expectedCidrPatches = [
    'ip-cidr-ipv6-dotted-quad.patch',
    'ip6addr-strict-parsing.patch',
    'netmask-strict-parsing.patch',
    'range-check-inrange-validation.patch',
  ]
  for (const name of expectedCidrPatches) {
    assert.ok(patchFiles.includes(name), `Missing expected CIDR patch: patches/${name}`)
  }
  assert.ok(
    patchFiles.includes('semver-subset-soundness-test.patch'),
    'Missing patches/semver-subset-soundness-test.patch'
  )

  for (const fileName of patchFiles) {
    const fullPath = path.join(patchesDir, fileName)
    const content = fs.readFileSync(fullPath, 'utf8')
    const parsedFiles = parseUnifiedDiff(content, fileName)

    const totalAdded = parsedFiles.reduce((acc, f) => acc + f.addedLines, 0)
    assert.ok(totalAdded > 0, `${fileName}: patch must add at least one line`)

    const testFiles = parsedFiles.filter(
      (f) => /(?:^|\/)tests?\//.test(f.bPath) && f.addedLines > 0
    )
    assert.ok(
      testFiles.length > 0,
      `${fileName}: patch must include test additions under test/ or tests/`
    )

    assert.ok(
      draftsDoc.includes(fileName),
      `${fileName}: must be documented in docs/UPSTREAM-CIDR-DRAFTS.md`
    )

    if (expectedCidrPatches.includes(fileName)) {
      const sourceFiles = parsedFiles.filter((f) => !/(?:^|\/)tests?\//.test(f.bPath))
      assert.ok(
        sourceFiles.length > 0,
        `${fileName}: CIDR patch must include a source fix alongside test additions`
      )
      assert.ok(
        findingsDoc.includes(fileName),
        `${fileName}: CIDR patch must be recorded in FINDINGS-LOG.md`
      )
    } else {
      assert.ok(
        readmeDoc.includes(fileName),
        `${fileName}: non-CIDR patch must be documented in README.md`
      )
    }
  }
})

test('upstream drafts & findings log: local-only status, upstream HEAD SHAs, and honest triage downgrades documented', () => {
  const repoRoot = resolveRepoRoot()
  const draftsDoc = fs.readFileSync(path.join(repoRoot, 'docs', 'UPSTREAM-CIDR-DRAFTS.md'), 'utf8')
  const findingsDoc = fs.readFileSync(path.join(repoRoot, 'FINDINGS-LOG.md'), 'utf8')

  assert.match(draftsDoc, /NOT SUBMITTED/)
  assert.match(draftsDoc, /Nothing has been filed,(?:\s|>\s*)+posted, commented, or pushed/i)

  const upstreamShas = [
    '21ed15e7052069ddd9fdfa845d330e5917dd52f4', // rs/node-netmask
    '8fd9a23bc2461f721dd2d9b93065f95407ea9f2f', // keverw/range_check
    '703dbceff6221a490ed7737485938515a6f5e70e', // ortexx/ip-cidr
    'b76beda6a445b31bb7e97d8a5d65024ef72300df', // TritonDataCenter/node-ip6addr
  ]
  for (const sha of upstreamShas) {
    assert.ok(draftsDoc.includes(sha), `UPSTREAM-CIDR-DRAFTS.md missing exact HEAD SHA ${sha}`)
    assert.ok(findingsDoc.includes(sha), `FINDINGS-LOG.md missing exact HEAD SHA ${sha}`)
  }

  // Verify honest downgrades/exclusions are explicitly recorded in both docs
  for (const marker of ['README.md:72', '2001:00db8::1', '::FFFF:5.5.5.8/29', '_arrayToHex']) {
    assert.ok(draftsDoc.includes(marker), `UPSTREAM-CIDR-DRAFTS.md missing triage marker ${marker}`)
    assert.ok(findingsDoc.includes(marker), `FINDINGS-LOG.md missing triage marker ${marker}`)
  }
})

test('parseUnifiedDiff rejects malformed or truncated unified diffs', () => {
  assert.throws(() => parseUnifiedDiff('', 'empty.patch'), /non-empty/)
  assert.throws(
    () => parseUnifiedDiff('diff --git a/foo.js b/foo.js\n+++ b/foo.js\n', 'missing-minus.patch'),
    /expected "--- a\/foo\.js"/
  )
  assert.throws(
    () =>
      parseUnifiedDiff(
        'diff --git a/foo.js b/foo.js\n--- a/foo.js\n+++ b/foo.js\n@@ -1,2 +1,3 @@\n line1\n+added\n',
        'short-hunk.patch'
      ),
    /mismatch/
  )
  assert.throws(
    () =>
      parseUnifiedDiff(
        'diff --git a/../escape.js b/../escape.js\n--- a/../escape.js\n+++ b/../escape.js\n@@ -1 +1 @@\n-a\n+b\n',
        'traversal.patch'
      ),
    /unsafe/
  )
})
