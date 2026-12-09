'use strict'

// Python 3.12 `fnmatch.translate` regex adapter, pure-TS Python `re` AST parser,
// suffix-invariant `(?>.*?)` atomic group lowering, and batched live `python3`
// oracle with clean graceful degradation when `python3` is unavailable.

import { execFileSync, spawnSync } from 'node:child_process'

import {
  type AlphabetOptions,
  type CharInterval,
  type CharSet,
  FULL_BMP_CHARSET,
  SURROGATE_CHARSET,
  complementCharSet,
  foldAsciiCase,
  intersectCharSets,
  isAsciiCaseFoldSafe,
  isCharSetEmpty,
  normalizeIntervals,
  resolveAlphabet,
  singleChar,
  subtractCharSets,
} from './char-intervals'
import {
  AST_EMPTY,
  AST_END_ANCHOR,
  AST_EPSILON,
  AST_START_ANCHOR,
  DEFAULT_MAX_AST_NODES,
  DEFAULT_MAX_QUANTIFIER_EXPANSION,
  type OutOfFragmentReason,
  type ParseRegexOptions,
  type ParseResult,
  type RegexAstNode,
  collectAstCharSets,
  mkAltNode,
  mkCharSetNode,
  mkPosLookaheadNode,
  mkSeqNode,
  mkStarNode,
} from './regex-ast'

export interface PythonOracleOptions {
  readonly pythonBin?: string
  readonly timeoutMs?: number
  readonly maxBufferBytes?: number
  readonly env?: NodeJS.ProcessEnv
}

export interface PythonRuntimeDetection {
  readonly available: boolean
  readonly version: string | null
  readonly reason: string | null
}

export type PythonBatchTranslationResult =
  | {
      readonly status: 'available'
      readonly version: string
      readonly translations: Record<string, string>
    }
  | {
      readonly status: 'unavailable'
      readonly version: string | null
      readonly reason: string
      readonly translations: null
    }

export type PythonFnmatchEvalQuery = {
  readonly pattern: string
  readonly path: string
}

export type PythonFnmatchEvalRow = {
  readonly fnmatchcase: boolean
  readonly pathlibMatch: boolean
}

export type PythonBatchEvalResult =
  | {
      readonly status: 'available'
      readonly version: string
      readonly results: PythonFnmatchEvalRow[]
    }
  | {
      readonly status: 'unavailable'
      readonly version: string | null
      readonly reason: string
      readonly results: null
    }

export type ParsePythonRegexOptions = ParseRegexOptions & {
  /**
   * Matches Python `re.compile(pat).match(s)` semantics (start-anchored at
   * offset 0, unanchored at end unless `\Z`, `\z` (Python 3.14+), or `$` is present). Defaults to `true`.
   */
  readonly implicitMatchAnchor?: boolean
}

const DEFAULT_PYTHON_TIMEOUT_MS = 15_000
const DEFAULT_MAX_BUFFER_BYTES = 50 * 1024 * 1024

const NEWLINE_ONLY_CHARSET: CharSet = [[0x0a, 0x0a]]
const PY_DIGIT_CHARSET: CharSet = [[0x30, 0x39]]
const PY_NON_DIGIT_CHARSET: CharSet = complementCharSet(PY_DIGIT_CHARSET, FULL_BMP_CHARSET)
const PY_WORD_CHARSET: CharSet = normalizeIntervals([
  [0x30, 0x39],
  [0x41, 0x5a],
  [0x5f, 0x5f],
  [0x61, 0x7a],
])
const PY_NON_WORD_CHARSET: CharSet = complementCharSet(PY_WORD_CHARSET, FULL_BMP_CHARSET)
const PY_SPACE_CHARSET: CharSet = normalizeIntervals([
  [0x09, 0x0d],
  [0x1c, 0x20],
])
const PY_NON_SPACE_CHARSET: CharSet = complementCharSet(PY_SPACE_CHARSET, FULL_BMP_CHARSET)

const RE_ESCAPE_SPECIAL_CHARS = new Set([
  '\t', '\n', '\x0b', '\x0c', '\r', ' ',
  '#', '$', '&', '(', ')', '*', '+', '-', '.', '?', '[', '\\', ']', '^', '{', '|', '}', '~',
])

function pyReEscapeChar (ch: string): string {
  return RE_ESCAPE_SPECIAL_CHARS.has(ch) ? `\\${ch}` : ch
}

function pyReEscapeString (text: string): string {
  let out = ''
  for (let i = 0; i < text.length; i++) {
    out += pyReEscapeChar(text[i])
  }
  return out
}

/**
 * Pure TypeScript reference port of Python 3.12 stdlib `fnmatch.translate(pat)`.
 * Used only as an explicit offline model when `python3` is absent or when
 * cross-checking the translator directly against live Python 3.12.
 */
export function python312FnmatchTranslate (pat: string): string {
  const STAR = Symbol('STAR')
  const res: Array<string | typeof STAR> = []
  let i = 0
  const n = pat.length

  while (i < n) {
    const c = pat[i]
    i++
    if (c === '*') {
      if (res.length === 0 || res[res.length - 1] !== STAR) {
        res.push(STAR)
      }
    } else if (c === '?') {
      res.push('.')
    } else if (c === '[') {
      let j = i
      if (j < n && pat[j] === '!') j++
      if (j < n && pat[j] === ']') j++
      while (j < n && pat[j] !== ']') j++
      if (j >= n) {
        res.push('\\[')
      } else {
        let stuff = pat.slice(i, j)
        if (!stuff.includes('-')) {
          stuff = stuff.replace(/\\/g, '\\\\')
        } else {
          const chunks: string[] = []
          let k = pat[i] === '!' ? i + 2 : i + 1
          while (true) {
            k = pat.indexOf('-', k)
            if (k < 0 || k >= j) break
            chunks.push(pat.slice(i, k))
            i = k + 1
            k = k + 3
          }
          const chunk = pat.slice(i, j)
          if (chunk.length > 0) {
            chunks.push(chunk)
          } else {
            chunks[chunks.length - 1] += '-'
          }
          // Remove empty ranges -- invalid in RE.
          for (let idx = chunks.length - 1; idx > 0; idx--) {
            const prev = chunks[idx - 1]
            const cur = chunks[idx]
            if (prev[prev.length - 1] > cur[0]) {
              chunks[idx - 1] = prev.slice(0, -1) + cur.slice(1)
              chunks.splice(idx, 1)
            }
          }
          stuff = chunks
            .map((s) => s.replace(/\\/g, '\\\\').replace(/-/g, '\\-'))
            .join('-')
        }
        stuff = stuff.replace(/([&~|])/g, '\\$1')
        i = j + 1
        if (stuff.length === 0) {
          res.push('(?!)')
        } else if (stuff === '!') {
          res.push('.')
        } else {
          if (stuff[0] === '!') {
            stuff = '^' + stuff.slice(1)
          } else if (stuff[0] === '^' || stuff[0] === '[') {
            stuff = '\\' + stuff
          }
          res.push(`[${stuff}]`)
        }
      }
    } else {
      res.push(pyReEscapeChar(c))
    }
  }

  const inp = res
  const outParts: string[] = []
  let idx = 0
  const m = inp.length

  while (idx < m && inp[idx] !== STAR) {
    outParts.push(inp[idx] as string)
    idx++
  }

  while (idx < m) {
    idx++ // consume STAR
    if (idx === m) {
      outParts.push('.*')
      break
    }
    let fixed = ''
    while (idx < m && inp[idx] !== STAR) {
      fixed += inp[idx] as string
      idx++
    }
    if (idx === m) {
      outParts.push('.*')
      outParts.push(fixed)
    } else {
      outParts.push(`(?>.*?${fixed})`)
    }
  }

  return `(?s:${outParts.join('')})\\Z`
}

function formatExecError (err: unknown): string {
  if (err && typeof err === 'object') {
    const e = err as { message?: string; stderr?: string | Buffer }
    const stderrStr =
      typeof e.stderr === 'string'
        ? e.stderr.trim()
        : Buffer.isBuffer(e.stderr)
          ? e.stderr.toString('utf8').trim()
          : ''
    if (stderrStr.length > 0) {
      return stderrStr.split(/\r?\n/)[0]
    }
    if (typeof e.message === 'string' && e.message.trim().length > 0) {
      return e.message.trim().split(/\r?\n/)[0]
    }
  }
  return String(err)
}

export function detectPython (options: PythonOracleOptions = {}): PythonRuntimeDetection {
  const pythonBin = options.pythonBin ?? 'python3'
  const env = options.env ?? process.env
  const timeout = options.timeoutMs !== undefined ? Math.min(5_000, options.timeoutMs) : 5_000
  try {
    const res = spawnSync(pythonBin, ['--version'], {
      encoding: 'utf8',
      timeout,
      stdio: ['ignore', 'pipe', 'pipe'],
      env,
    })
    if (res.error) {
      return {
        available: false,
        version: null,
        reason: formatExecError(res.error),
      }
    }
    if (res.status !== 0) {
      const msg =
        (res.stderr && res.stderr.trim().length > 0 ? res.stderr.trim().split(/\r?\n/)[0] : '') ||
        (res.stdout && res.stdout.trim().length > 0 ? res.stdout.trim().split(/\r?\n/)[0] : '') ||
        `python3 --version exited with status ${String(res.status)}`
      return { available: false, version: null, reason: msg }
    }
    const version = (res.stdout ?? '').trim() || (res.stderr ?? '').trim()
    if (version.length > 0) {
      return { available: true, version, reason: null }
    }
    return { available: false, version: null, reason: 'python3 --version produced empty output' }
  } catch (err) {
    return { available: false, version: null, reason: formatExecError(err) }
  }
}

const PY_TRANSLATE_SCRIPT = [
  'import fnmatch, json, sys',
  'pats = json.load(sys.stdin)',
  'out = {pat: fnmatch.translate(pat) for pat in pats}',
  'json.dump(out, sys.stdout)',
].join('\n')

const PY_EVAL_SCRIPT = [
  'import fnmatch, json, sys',
  'from pathlib import PurePosixPath',
  'queries = json.load(sys.stdin)',
  'out = []',
  'for q in queries:',
  '    pat = q["pattern"]',
  '    p = q["path"]',
  '    out.append({"fnmatchcase": fnmatch.fnmatchcase(p, pat), "pathlibMatch": PurePosixPath(p).match(pat)})',
  'json.dump(out, sys.stdout)',
].join('\n')

export function translatePythonFnmatchBatch (
  patterns: readonly string[],
  options: PythonOracleOptions = {}
): PythonBatchTranslationResult {
  const detection = detectPython(options)
  if (!detection.available || detection.version === null) {
    return {
      status: 'unavailable',
      version: null,
      reason: detection.reason ?? 'python3 not available',
      translations: null,
    }
  }
  const unique = Array.from(new Set(patterns))
  if (unique.length === 0) {
    return { status: 'available', version: detection.version, translations: {} }
  }
  const pythonBin = options.pythonBin ?? 'python3'
  const timeout = options.timeoutMs ?? DEFAULT_PYTHON_TIMEOUT_MS
  const maxBuffer = options.maxBufferBytes ?? DEFAULT_MAX_BUFFER_BYTES
  const env = options.env ?? process.env
  try {
    const raw = execFileSync(pythonBin, ['-c', PY_TRANSLATE_SCRIPT], {
      input: JSON.stringify(unique),
      encoding: 'utf8',
      timeout,
      maxBuffer,
      stdio: ['pipe', 'pipe', 'pipe'],
      env,
    })
    const parsed = JSON.parse(raw) as Record<string, string>
    return {
      status: 'available',
      version: detection.version,
      translations: parsed,
    }
  } catch (err) {
    return {
      status: 'unavailable',
      version: detection.version,
      reason: formatExecError(err),
      translations: null,
    }
  }
}

export function evaluatePythonFnmatchBatch (
  queries: readonly PythonFnmatchEvalQuery[],
  options: PythonOracleOptions = {}
): PythonBatchEvalResult {
  const detection = detectPython(options)
  if (!detection.available || detection.version === null) {
    return {
      status: 'unavailable',
      version: null,
      reason: detection.reason ?? 'python3 not available',
      results: null,
    }
  }
  if (queries.length === 0) {
    return { status: 'available', version: detection.version, results: [] }
  }
  const pythonBin = options.pythonBin ?? 'python3'
  const timeout = options.timeoutMs ?? DEFAULT_PYTHON_TIMEOUT_MS
  const maxBuffer = options.maxBufferBytes ?? DEFAULT_MAX_BUFFER_BYTES
  const env = options.env ?? process.env
  try {
    const raw = execFileSync(pythonBin, ['-c', PY_EVAL_SCRIPT], {
      input: JSON.stringify(queries),
      encoding: 'utf8',
      timeout,
      maxBuffer,
      stdio: ['pipe', 'pipe', 'pipe'],
      env,
    })
    const parsed: unknown = JSON.parse(raw)
    if (!Array.isArray(parsed) || parsed.length !== queries.length) {
      return {
        status: 'unavailable',
        version: detection.version,
        reason: `Python eval oracle returned unexpected result length (expected ${queries.length})`,
        results: null,
      }
    }
    return {
      status: 'available',
      version: detection.version,
      results: parsed as PythonFnmatchEvalRow[],
    }
  } catch (err) {
    return {
      status: 'unavailable',
      version: detection.version,
      reason: formatExecError(err),
      results: null,
    }
  }
}

// ---------------------------------------------------------------------------
// Python `re` AST parser supporting Python 3.12 `fnmatch.translate` syntax
// ---------------------------------------------------------------------------

class PyFragmentError extends Error {
  readonly reason: OutOfFragmentReason
  constructor (reason: OutOfFragmentReason, detail: string) {
    super(detail)
    this.reason = reason
  }
}

type PyInternalNode =
  | { readonly kind: 'ast'; readonly node: RegexAstNode }
  | { readonly kind: 'seq'; readonly items: readonly PyInternalNode[] }
  | { readonly kind: 'alt'; readonly branches: readonly PyInternalNode[] }
  | { readonly kind: 'star'; readonly body: PyInternalNode }
  | { readonly kind: 'atomic'; readonly inner: PyInternalNode }

function wrapAst (node: RegexAstNode): PyInternalNode {
  return { kind: 'ast', node }
}

function isDigit (ch: string | undefined): boolean {
  if (!ch) return false
  const c = ch.charCodeAt(0)
  return c >= 0x30 && c <= 0x39
}

function isHexDigit (ch: string | undefined): boolean {
  if (!ch) return false
  const c = ch.charCodeAt(0)
  return (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x46) || (c >= 0x61 && c <= 0x66)
}

function isOctalDigit (ch: string | undefined): boolean {
  if (!ch) return false
  const c = ch.charCodeAt(0)
  return c >= 0x30 && c <= 0x37
}

type PyClassAtom =
  | { readonly kind: 'single'; readonly code: number }
  | { readonly kind: 'class'; readonly charset: CharSet }

class PythonRegexParser {
  private readonly src: string
  private readonly alphabet: CharSet
  private readonly maxQuantifierExpansion: number
  private readonly maxAstNodes: number
  private pos = 0
  private astNodesAllocated = 0
  private readonly seenGroupNames = new Set<string>()

  constructor (
    src: string,
    alphabet: CharSet,
    maxQuantifierExpansion: number,
    maxAstNodes: number
  ) {
    this.src = src
    this.alphabet = alphabet
    this.maxQuantifierExpansion = maxQuantifierExpansion
    this.maxAstNodes = maxAstNodes
  }

  private bumpBudget (context: string): void {
    this.astNodesAllocated++
    if (this.astNodesAllocated > this.maxAstNodes * 2) {
      throw new PyFragmentError(
        'quantifier-bound-exceeded',
        `Python regex ${context} exceeds maxAstNodes=${this.maxAstNodes}`
      )
    }
  }

  parse (): PyInternalNode {
    const node = this.parseDisjunction(false)
    if (this.pos < this.src.length) {
      throw new PyFragmentError(
        'parse-error',
        `Unexpected character '${this.src[this.pos]}' at offset ${this.pos}`
      )
    }
    return node
  }

  private parseDisjunction (dotAll: boolean): PyInternalNode {
    const branches: PyInternalNode[] = [this.parseAlternative(dotAll)]
    while (this.pos < this.src.length && this.src[this.pos] === '|') {
      this.pos++
      branches.push(this.parseAlternative(dotAll))
    }
    if (branches.length === 1) return branches[0]
    this.bumpBudget('alternation')
    return { kind: 'alt', branches }
  }

  private parseAlternative (dotAll: boolean): PyInternalNode {
    const items: PyInternalNode[] = []
    while (this.pos < this.src.length) {
      const ch = this.src[this.pos]
      if (ch === '|' || ch === ')') {
        break
      }
      items.push(this.parseTerm(dotAll))
    }
    if (items.length === 0) return wrapAst(AST_EPSILON)
    if (items.length === 1) return items[0]
    this.bumpBudget('sequence')
    return { kind: 'seq', items }
  }

  private parseTerm (dotAll: boolean): PyInternalNode {
    const ch = this.src[this.pos]

    if (ch === '^') {
      this.pos++
      return wrapAst(AST_START_ANCHOR)
    }
    if (ch === '$') {
      this.pos++
      // In Python `re` without MULTILINE, `$` matches at end-of-string or before trailing '\n'.
      const nl = intersectCharSets(NEWLINE_ONLY_CHARSET, this.alphabet)
      if (isCharSetEmpty(nl)) {
        return wrapAst(AST_END_ANCHOR)
      }
      return wrapAst(
        mkPosLookaheadNode(
          mkSeqNode([mkAltNode([AST_EPSILON, mkCharSetNode(nl)]), AST_END_ANCHOR])
        )
      )
    }

    if (ch === '*' || ch === '+' || ch === '?') {
      throw new PyFragmentError('parse-error', `Nothing to repeat before '${ch}' at offset ${this.pos}`)
    }
    if (ch === '{' && this.peekBraceQuantifier() !== null) {
      throw new PyFragmentError('parse-error', `Nothing to repeat before brace quantifier at offset ${this.pos}`)
    }

    const { atom, isAssertion } = this.parseAtom(dotAll)
    return this.parseOptionalQuantifier(atom, isAssertion)
  }

  private parseAtom (dotAll: boolean): { atom: PyInternalNode; isAssertion: boolean } {
    const ch = this.src[this.pos]

    if (ch === '.') {
      this.pos++
      const dotSet = dotAll
        ? this.alphabet
        : subtractCharSets(this.alphabet, NEWLINE_ONLY_CHARSET)
      return { atom: wrapAst(mkCharSetNode(dotSet)), isAssertion: false }
    }

    if (ch === '[') {
      return { atom: wrapAst(this.parseCharClass()), isAssertion: false }
    }

    if (ch === '(') {
      return this.parseGroup(dotAll)
    }

    if (ch === '\\') {
      return this.parseEscapeOutsideClass()
    }

    this.pos++
    const set = intersectCharSets(singleChar(ch.charCodeAt(0)), this.alphabet)
    return { atom: wrapAst(mkCharSetNode(set)), isAssertion: false }
  }

  private parseGroup (dotAll: boolean): { atom: PyInternalNode; isAssertion: boolean } {
    const openPos = this.pos
    this.pos++ // consume '('

    if (this.pos < this.src.length && this.src[this.pos] === '?') {
      this.pos++
      if (this.pos >= this.src.length) {
        throw new PyFragmentError('parse-error', `Unterminated group at offset ${openPos}`)
      }
      const next = this.src[this.pos]

      if (next === ':') {
        this.pos++
        const inner = this.parseDisjunction(dotAll)
        this.expectCloseParen(openPos)
        return { atom: inner, isAssertion: false }
      }

      if (next === '>') {
        this.pos++
        const inner = this.parseDisjunction(dotAll)
        this.expectCloseParen(openPos)
        this.bumpBudget('atomic group')
        return { atom: { kind: 'atomic', inner }, isAssertion: false }
      }

      if (next === '!') {
        this.pos++
        const innerRaw = this.parseDisjunction(dotAll)
        this.expectCloseParen(openPos)
        // Python `(?!)` is emitted by fnmatch.translate for empty bracket classes like `[z-a]`.
        if (innerRaw.kind === 'ast' && innerRaw.node.kind === 'epsilon') {
          return { atom: wrapAst(AST_EMPTY), isAssertion: true }
        }
        const lowered = lowerPyInternal(innerRaw, this.alphabet)
        return { atom: wrapAst({ kind: 'neg-lookahead', inner: lowered }), isAssertion: true }
      }

      if (next === '=') {
        this.pos++
        const innerRaw = this.parseDisjunction(dotAll)
        this.expectCloseParen(openPos)
        const lowered = lowerPyInternal(innerRaw, this.alphabet)
        return { atom: wrapAst(mkPosLookaheadNode(lowered)), isAssertion: true }
      }

      if (next === '<') {
        const afterLt = this.src[this.pos + 1]
        if (afterLt === '=' || afterLt === '!') {
          throw new PyFragmentError(
            'unsupported-lookbehind',
            `Python lookbehind '(?<${afterLt}...)' at offset ${openPos} is outside the supported fragment`
          )
        }
        throw new PyFragmentError('parse-error', `Invalid Python group '(?<...' at offset ${openPos}`)
      }

      if (next === 'P') {
        const afterP = this.src[this.pos + 1]
        if (afterP === '<') {
          const closeAngle = this.src.indexOf('>', this.pos + 2)
          if (closeAngle === -1 || closeAngle === this.pos + 2) {
            throw new PyFragmentError('parse-error', `Invalid Python named group at offset ${openPos}`)
          }
          const name = this.src.slice(this.pos + 2, closeAngle)
          if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
            throw new PyFragmentError('parse-error', `Invalid Python group name '${name}' at offset ${openPos}`)
          }
          if (this.seenGroupNames.has(name)) {
            throw new PyFragmentError('parse-error', `Duplicate Python group name '${name}' at offset ${openPos}`)
          }
          this.seenGroupNames.add(name)
          this.pos = closeAngle + 1
          const inner = this.parseDisjunction(dotAll)
          this.expectCloseParen(openPos)
          return { atom: inner, isAssertion: false }
        }
        if (afterP === '=') {
          throw new PyFragmentError(
            'unsupported-backreference',
            `Python named backreference '(?P=...)' at offset ${openPos} is outside the supported fragment`
          )
        }
      }

      if (next === '#') {
        const closeIdx = this.src.indexOf(')', this.pos + 1)
        if (closeIdx === -1) {
          throw new PyFragmentError('parse-error', `Unterminated Python comment '(?#' at offset ${openPos}`)
        }
        this.pos = closeIdx + 1
        return { atom: wrapAst(AST_EPSILON), isAssertion: false }
      }

      // Scoped inline modifier (?s:...) supported cleanly; other flags rejected.
      const modMatch = /^([aiLmsux]+)(?:-([imsx]*))?:/.exec(this.src.slice(this.pos))
      if (modMatch) {
        const enableFlags = modMatch[1]
        const disableFlags = modMatch[2] ?? ''
        if (enableFlags === 's' && disableFlags === '') {
          this.pos += modMatch[0].length
          const inner = this.parseDisjunction(true)
          this.expectCloseParen(openPos)
          return { atom: inner, isAssertion: false }
        }
        throw new PyFragmentError(
          'unsupported-inline-modifier',
          `Python inline modifier '(?${modMatch[0]}...)' at offset ${openPos} is outside the supported fragment`
        )
      }

      if (/^[aiLmsux]+$/.test(this.src.slice(this.pos, this.pos + 1))) {
        throw new PyFragmentError(
          'unsupported-inline-modifier',
          `Global Python inline flag at offset ${openPos} is outside the supported fragment`
        )
      }

      throw new PyFragmentError('parse-error', `Invalid Python group '(?${next}' at offset ${openPos}`)
    }

    const inner = this.parseDisjunction(dotAll)
    this.expectCloseParen(openPos)
    return { atom: inner, isAssertion: false }
  }

  private expectCloseParen (openPos: number): void {
    if (this.pos >= this.src.length || this.src[this.pos] !== ')') {
      throw new PyFragmentError('parse-error', `Unclosed group '(' opened at offset ${openPos}`)
    }
    this.pos++
  }

  private parseEscapeOutsideClass (): { atom: PyInternalNode; isAssertion: boolean } {
    const escPos = this.pos
    this.pos++ // consume '\'
    if (this.pos >= this.src.length) {
      throw new PyFragmentError('parse-error', `Trailing backslash at offset ${escPos}`)
    }
    const ch = this.src[this.pos]
    this.pos++

    if (ch === 'A') {
      return { atom: wrapAst(AST_START_ANCHOR), isAssertion: true }
    }
    if (ch === 'Z' || ch === 'z') {
      return { atom: wrapAst(AST_END_ANCHOR), isAssertion: true }
    }
    if (ch === 'b' || ch === 'B') {
      throw new PyFragmentError(
        'unsupported-word-boundary',
        `Python word boundary '\\${ch}' at offset ${escPos} is outside the supported fragment`
      )
    }
    if (ch >= '1' && ch <= '9') {
      throw new PyFragmentError(
        'unsupported-backreference',
        `Python numeric backreference '\\${ch}' at offset ${escPos} is outside the supported fragment`
      )
    }
    if (ch === 'd') return { atom: wrapAst(mkCharSetNode(intersectCharSets(PY_DIGIT_CHARSET, this.alphabet))), isAssertion: false }
    if (ch === 'D') return { atom: wrapAst(mkCharSetNode(intersectCharSets(PY_NON_DIGIT_CHARSET, this.alphabet))), isAssertion: false }
    if (ch === 'w') return { atom: wrapAst(mkCharSetNode(intersectCharSets(PY_WORD_CHARSET, this.alphabet))), isAssertion: false }
    if (ch === 'W') return { atom: wrapAst(mkCharSetNode(intersectCharSets(PY_NON_WORD_CHARSET, this.alphabet))), isAssertion: false }
    if (ch === 's') return { atom: wrapAst(mkCharSetNode(intersectCharSets(PY_SPACE_CHARSET, this.alphabet))), isAssertion: false }
    if (ch === 'S') return { atom: wrapAst(mkCharSetNode(intersectCharSets(PY_NON_SPACE_CHARSET, this.alphabet))), isAssertion: false }

    if (ch === '0') {
      let val = 0
      for (let count = 0; count < 2 && isOctalDigit(this.src[this.pos]); count++) {
        val = val * 8 + (this.src.charCodeAt(this.pos) - 0x30)
        this.pos++
      }
      return { atom: wrapAst(mkCharSetNode(intersectCharSets(singleChar(val), this.alphabet))), isAssertion: false }
    }

    const code = this.decodeEscapeCode(ch, false)
    return { atom: wrapAst(mkCharSetNode(intersectCharSets(singleChar(code), this.alphabet))), isAssertion: false }
  }

  private decodeEscapeCode (ch: string, inCharClass: boolean): number {
    switch (ch) {
      case 'a': return 0x07
      case 'b': return inCharClass ? 0x08 : ch.charCodeAt(0)
      case 'f': return 0x0c
      case 'n': return 0x0a
      case 'r': return 0x0d
      case 't': return 0x09
      case 'v': return 0x0b
      case 'x': {
        if (isHexDigit(this.src[this.pos]) && isHexDigit(this.src[this.pos + 1])) {
          const hex = this.src.slice(this.pos, this.pos + 2)
          this.pos += 2
          return parseInt(hex, 16)
        }
        throw new PyFragmentError('parse-error', `Invalid Python '\\x' escape at offset ${this.pos - 1}`)
      }
      case 'u': {
        if (
          isHexDigit(this.src[this.pos]) &&
          isHexDigit(this.src[this.pos + 1]) &&
          isHexDigit(this.src[this.pos + 2]) &&
          isHexDigit(this.src[this.pos + 3])
        ) {
          const hex = this.src.slice(this.pos, this.pos + 4)
          this.pos += 4
          return parseInt(hex, 16)
        }
        throw new PyFragmentError('parse-error', `Invalid Python '\\u' escape at offset ${this.pos - 1}`)
      }
      case 'U': {
        let hex = ''
        for (let i = 0; i < 8; i++) {
          if (!isHexDigit(this.src[this.pos + i])) {
            throw new PyFragmentError('parse-error', `Invalid Python '\\U' escape at offset ${this.pos - 1}`)
          }
          hex += this.src[this.pos + i]
        }
        this.pos += 8
        const cp = parseInt(hex, 16)
        if (cp > 0xffff) {
          throw new PyFragmentError(
            'unsupported-unicode-property',
            `Astral Python escape '\\U${hex}' is outside BMP alphabet`
          )
        }
        return cp
      }
      default:
        // Python re allows escaping punctuation, whitespace, newlines (from re.escape), etc.
        if (/[A-Za-z]/.test(ch)) {
          throw new PyFragmentError('parse-error', `Unsupported Python escape '\\${ch}' at offset ${this.pos - 1}`)
        }
        return ch.charCodeAt(0)
    }
  }

  private parseCharClass (): RegexAstNode {
    const openPos = this.pos
    this.pos++ // consume '['

    let negated = false
    if (this.pos < this.src.length && this.src[this.pos] === '^') {
      negated = true
      this.pos++
    }

    const intervals: CharInterval[] = []
    let first = true

    while (this.pos < this.src.length) {
      // CRITICAL Python re semantics: ']' immediately after '[' or '[^' is literal ']'.
      if (this.src[this.pos] === ']' && !first) {
        break
      }
      first = false

      const left = this.parseClassAtom()
      if (
        this.pos + 1 < this.src.length &&
        this.src[this.pos] === '-' &&
        this.src[this.pos + 1] !== ']'
      ) {
        this.pos++ // consume '-'
        const right = this.parseClassAtom()
        if (left.kind === 'single' && right.kind === 'single') {
          if (left.code > right.code) {
            throw new PyFragmentError(
              'parse-error',
              `Python character class range out of order (${left.code} > ${right.code}) at offset ${openPos}`
            )
          }
          intervals.push([left.code, right.code])
        } else {
          throw new PyFragmentError(
            'parse-error',
            `Invalid Python character class range with shorthand at offset ${openPos}`
          )
        }
      } else {
        if (left.kind === 'single') {
          intervals.push([left.code, left.code])
        } else {
          for (const iv of left.charset) intervals.push(iv)
        }
      }
    }

    if (this.pos >= this.src.length || this.src[this.pos] !== ']') {
      throw new PyFragmentError('parse-error', `Unterminated Python character class '[' at offset ${openPos}`)
    }
    this.pos++ // consume ']'

    const posSet = normalizeIntervals(intervals)
    const resolved = negated
      ? complementCharSet(posSet, FULL_BMP_CHARSET)
      : posSet
    return mkCharSetNode(intersectCharSets(resolved, this.alphabet))
  }

  private parseClassAtom (): PyClassAtom {
    const ch = this.src[this.pos]
    if (ch !== '\\') {
      this.pos++
      return { kind: 'single', code: ch.charCodeAt(0) }
    }
    const escPos = this.pos
    this.pos++
    if (this.pos >= this.src.length) {
      throw new PyFragmentError('parse-error', `Trailing backslash in Python char class at offset ${escPos}`)
    }
    const next = this.src[this.pos]
    this.pos++

    if (next === 'd') return { kind: 'class', charset: PY_DIGIT_CHARSET }
    if (next === 'D') return { kind: 'class', charset: PY_NON_DIGIT_CHARSET }
    if (next === 'w') return { kind: 'class', charset: PY_WORD_CHARSET }
    if (next === 'W') return { kind: 'class', charset: PY_NON_WORD_CHARSET }
    if (next === 's') return { kind: 'class', charset: PY_SPACE_CHARSET }
    if (next === 'S') return { kind: 'class', charset: PY_NON_SPACE_CHARSET }

    if (isOctalDigit(next)) {
      let val = next.charCodeAt(0) - 0x30
      for (let count = 0; count < 2 && isOctalDigit(this.src[this.pos]); count++) {
        val = val * 8 + (this.src.charCodeAt(this.pos) - 0x30)
        this.pos++
      }
      return { kind: 'single', code: val }
    }

    return { kind: 'single', code: this.decodeEscapeCode(next, true) }
  }

  private peekBraceQuantifier (): { min: number; max: number | null; endPos: number } | null {
    if (this.src[this.pos] !== '{') return null
    let i = this.pos + 1
    const minStart = i
    while (i < this.src.length && isDigit(this.src[i])) i++
    if (i === minStart || i >= this.src.length) return null
    const min = Number(this.src.slice(minStart, i))
    if (this.src[i] === '}') return { min, max: min, endPos: i + 1 }
    if (this.src[i] !== ',') return null
    i++
    if (i < this.src.length && this.src[i] === '}') return { min, max: null, endPos: i + 1 }
    const maxStart = i
    while (i < this.src.length && isDigit(this.src[i])) i++
    if (i === maxStart || i >= this.src.length || this.src[i] !== '}') return null
    return { min, max: Number(this.src.slice(maxStart, i)), endPos: i + 1 }
  }

  private parseOptionalQuantifier (atom: PyInternalNode, isAssertion: boolean): PyInternalNode {
    if (this.pos >= this.src.length) return atom
    let min = 1
    let max: number | null = 1
    let hasQuantifier = false
    const qStart = this.pos
    const ch = this.src[this.pos]

    if (ch === '*') {
      min = 0
      max = null
      this.pos++
      hasQuantifier = true
    } else if (ch === '+') {
      min = 1
      max = null
      this.pos++
      hasQuantifier = true
    } else if (ch === '?') {
      min = 0
      max = 1
      this.pos++
      hasQuantifier = true
    } else if (ch === '{') {
      const brace = this.peekBraceQuantifier()
      if (brace !== null) {
        if (brace.max !== null && brace.max < brace.min) {
          throw new PyFragmentError('parse-error', `Out-of-order quantifier at offset ${qStart}`)
        }
        min = brace.min
        max = brace.max
        this.pos = brace.endPos
        hasQuantifier = true
      }
    }

    if (!hasQuantifier) return atom

    // Lazy '?' or possessive '+' (Python 3.11+) quantifier modifiers:
    // Possessive quantifiers outside `(?>.*?)` alter backtracking semantics, reject cleanly.
    if (this.pos < this.src.length) {
      if (this.src[this.pos] === '?') {
        this.pos++
      } else if (this.src[this.pos] === '+') {
        throw new PyFragmentError(
          'unsupported-atomic-group',
          `Possessive quantifier '${ch}+' at offset ${this.pos} is outside the supported fragment`
        )
      }
    }

    if (min > this.maxQuantifierExpansion || (max !== null && max > this.maxQuantifierExpansion)) {
      throw new PyFragmentError(
        'quantifier-bound-exceeded',
        `Quantifier {${min},${max === null ? '' : max}} exceeds maxQuantifierExpansion=${this.maxQuantifierExpansion}`
      )
    }

    if (isAssertion) {
      throw new PyFragmentError('parse-error', `Cannot repeat assertion at offset ${qStart}`)
    }

    if (min === 0 && max === null) {
      this.bumpBudget('star')
      return { kind: 'star', body: atom }
    }
    if (min === 1 && max === null) {
      this.bumpBudget('plus')
      return { kind: 'seq', items: [atom, { kind: 'star', body: atom }] }
    }
    if (min === 0 && max === 1) {
      this.bumpBudget('opt')
      return { kind: 'alt', branches: [wrapAst(AST_EPSILON), atom] }
    }

    const parts: PyInternalNode[] = []
    for (let i = 0; i < min; i++) {
      this.bumpBudget('repeat')
      parts.push(atom)
    }
    if (max === null) {
      this.bumpBudget('repeat-star')
      parts.push({ kind: 'star', body: atom })
    } else if (max > min) {
      const opt: PyInternalNode = { kind: 'alt', branches: [wrapAst(AST_EPSILON), atom] }
      for (let i = min; i < max; i++) {
        this.bumpBudget('repeat-opt')
        parts.push(opt)
      }
    }
    return { kind: 'seq', items: parts }
  }
}

function isDotAllSigmaStar (node: RegexAstNode, alphabet: CharSet): boolean {
  if (node.kind !== 'star') return false
  if (node.body.kind !== 'charset') return false
  // Check exact equality against alphabet
  const b = node.body.charset
  if (b.length !== alphabet.length) return false
  for (let i = 0; i < b.length; i++) {
    if (b[i][0] !== alphabet[i][0] || b[i][1] !== alphabet[i][1]) return false
  }
  return true
}

function isFixedWidthCharSeq (node: RegexAstNode): boolean {
  if (node.kind === 'empty' || node.kind === 'charset') return true
  if (node.kind === 'seq') return node.items.every((it) => it.kind === 'charset' || it.kind === 'empty')
  return false
}

function flattenPySeq (items: readonly PyInternalNode[], out: PyInternalNode[]): void {
  for (const it of items) {
    if (it.kind === 'seq') {
      flattenPySeq(it.items, out)
    } else {
      out.push(it)
    }
  }
}

function startsWithDotAllSigmaStar (items: readonly PyInternalNode[], alphabet: CharSet): boolean {
  for (const it of items) {
    if (it.kind === 'ast' && it.node.kind === 'epsilon') continue
    if (it.kind === 'ast' && isDotAllSigmaStar(it.node, alphabet)) return true
    if (it.kind === 'star') {
      const lowered = lowerPyInternal(it.body, alphabet)
      if (lowered.kind === 'charset') {
        const fakeStar: RegexAstNode = { kind: 'star', body: lowered }
        if (isDotAllSigmaStar(fakeStar, alphabet)) return true
      }
      return false
    }
    if (it.kind === 'atomic') {
      // An atomic group `(?>.*?fixed)` itself starts with `.*?`
      if (it.inner.kind === 'seq') {
        const flat: PyInternalNode[] = []
        flattenPySeq(it.inner.items, flat)
        return startsWithDotAllSigmaStar(flat, alphabet)
      }
      return false
    }
    return false
  }
  return false
}

/**
 * Lowers `PyInternalNode` to `RegexAstNode`, allowing atomic groups `(?>...)`
 * ONLY when they match Python 3.12 `fnmatch.translate`'s suffix-invariant
 * `(?>.*?<fixed>)` pattern followed immediately by `.*` or another `(?>.*?...)`.
 * Any non-suffix-invariant `(?>...)` aborts cleanly with `unsupported-atomic-group`.
 */
function lowerPyInternal (node: PyInternalNode, alphabet: CharSet): RegexAstNode {
  switch (node.kind) {
    case 'ast':
      return node.node
    case 'alt':
      return mkAltNode(node.branches.map((b) => lowerPyInternal(b, alphabet)))
    case 'star':
      return mkStarNode(lowerPyInternal(node.body, alphabet))
    case 'atomic':
      throw new PyFragmentError(
        'unsupported-atomic-group',
        'Standalone or non-suffix-invariant Python atomic group (?>...) is outside the regular fragment'
      )
    case 'seq': {
      const flat: PyInternalNode[] = []
      flattenPySeq(node.items, flat)
      const loweredItems: RegexAstNode[] = []

      for (let i = 0; i < flat.length; i++) {
        const cur = flat[i]
        if (cur.kind !== 'atomic') {
          loweredItems.push(lowerPyInternal(cur, alphabet))
          continue
        }

        // Validate suffix-invariant `(?>.*?<fixed>)` followed by `.*` / `(?>.*?...)`
        const rest = flat.slice(i + 1)
        const innerLowered = cur.inner.kind === 'atomic'
          ? (() => {
              throw new PyFragmentError('unsupported-atomic-group', 'Nested atomic group (?>...) is unsupported')
            })()
          : lowerAtomicBody(cur.inner, alphabet)

        const isEmptyCase = innerLowered.kind === 'empty'
        const isStarPrefix =
          innerLowered.kind === 'seq' &&
          innerLowered.items.length >= 2 &&
          isDotAllSigmaStar(innerLowered.items[0], alphabet) &&
          innerLowered.items.slice(1).every((sub) => sub.kind === 'charset' || sub.kind === 'empty')

        if (!isEmptyCase && !isStarPrefix) {
          throw new PyFragmentError(
            'unsupported-atomic-group',
            'Python atomic group (?>...) does not have suffix-invariant (?>.*?<fixed>) shape'
          )
        }
        if (!startsWithDotAllSigmaStar(rest, alphabet)) {
          throw new PyFragmentError(
            'unsupported-atomic-group',
            'Python atomic group (?>.*?<fixed>) is not followed by .* / (?>.*?...)'
          )
        }
        loweredItems.push(innerLowered)
      }
      return mkSeqNode(loweredItems)
    }
  }
}

function lowerAtomicBody (inner: PyInternalNode, alphabet: CharSet): RegexAstNode {
  if (inner.kind === 'seq') {
    const flat: PyInternalNode[] = []
    flattenPySeq(inner.items, flat)
    return mkSeqNode(flat.map((item) => {
      if (item.kind === 'atomic') {
        throw new PyFragmentError('unsupported-atomic-group', 'Nested atomic group (?>...) is unsupported')
      }
      return lowerPyInternal(item, alphabet)
    }))
  }
  return lowerPyInternal(inner, alphabet)
}

function isProvablyStartAnchoredPy (node: RegexAstNode): boolean {
  switch (node.kind) {
    case 'start-anchor':
      return true
    case 'seq':
      return node.items.length > 0 && isProvablyStartAnchoredPy(node.items[0])
    case 'alt':
      return node.branches.length > 0 && node.branches.every(isProvablyStartAnchoredPy)
    default:
      return false
  }
}

function isProvablyEndAnchoredPy (node: RegexAstNode): boolean {
  switch (node.kind) {
    case 'end-anchor':
      return true
    case 'seq':
      return node.items.length > 0 && isProvablyEndAnchoredPy(node.items[node.items.length - 1])
    case 'alt':
      return node.branches.length > 0 && node.branches.every(isProvablyEndAnchoredPy)
    default:
      return false
  }
}

export function parsePythonRegex (
  pyRegex: string,
  options: ParsePythonRegexOptions = {}
): ParseResult {
  const allowUnicodeProperties = Boolean(options.allowUnicodeProperties)
  const alphaOpts: AlphabetOptions = {
    profile: options.alphabetProfile ?? 'printable-ascii',
    includeLineTerminators: options.includeLineTerminators ?? false,
    excludeSurrogates: allowUnicodeProperties,
  }
  let alphabet = options.alphabet !== undefined
    ? normalizeIntervals(options.alphabet)
    : resolveAlphabet(alphaOpts)
  if (allowUnicodeProperties) {
    alphabet = subtractCharSets(alphabet, SURROGATE_CHARSET)
  }
  if (isCharSetEmpty(alphabet)) {
    return { ok: false, reason: 'parse-error', detail: 'Alphabet cannot be empty' }
  }
  if (!isAsciiCaseFoldSafe(alphabet)) {
    // Only relevant if /i were enabled, which Python inline modifier rejects anyway.
    void foldAsciiCase
  }

  const maxQuantifierExpansion = options.maxQuantifierExpansion ?? DEFAULT_MAX_QUANTIFIER_EXPANSION
  const maxAstNodes = options.maxAstNodes ?? DEFAULT_MAX_AST_NODES
  const implicitMatchAnchor = options.implicitMatchAnchor ?? true
  const wrapUnanchored = options.wrapUnanchored ?? true

  try {
    const parser = new PythonRegexParser(
      pyRegex,
      alphabet,
      maxQuantifierExpansion,
      maxAstNodes
    )
    const internal = parser.parse()
    const rawAst = lowerPyInternal(internal, alphabet)

    let ast = rawAst
    if (wrapUnanchored && rawAst.kind !== 'empty') {
      const sigmaStar = mkStarNode(mkCharSetNode(alphabet))
      const pieces: RegexAstNode[] = []
      if (!implicitMatchAnchor && !isProvablyStartAnchoredPy(rawAst)) {
        pieces.push(sigmaStar)
      }
      pieces.push(rawAst)
      if (!isProvablyEndAnchoredPy(rawAst)) {
        pieces.push(sigmaStar)
      }
      ast = mkSeqNode(pieces)
    }

    const charSets = collectAstCharSets(ast, [])
    return {
      ok: true,
      ast,
      rawAst,
      flags: { ignoreCase: false, dotAll: true, unicode: false },
      alphabet,
      charSets,
    }
  } catch (err) {
    if (err instanceof PyFragmentError) {
      return { ok: false, reason: err.reason, detail: err.message }
    }
    return {
      ok: false,
      reason: 'parse-error',
      detail: err instanceof Error ? err.message : String(err),
    }
  }
}

export { isFixedWidthCharSeq, pyReEscapeString }
