'use strict'

// Recursive-descent ECMAScript RegExp parser compiling supported regular
// expressions (literals, escapes, dot, character classes, groups, greedy/lazy
// quantifiers, nested ^/$ anchors, positive/negative lookaheads, /i and /s)
// into a canonical immutable AST, with explicit structured `OutOfFragmentReason`
// reporting for every unsupported or malformed construct.

import {
  type AlphabetOptions,
  type AlphabetProfile,
  BMP_SCALAR_CHARSET,
  type CharInterval,
  type CharSet,
  EMPTY_CHARSET,
  FULL_BMP_CHARSET,
  LINE_TERMINATOR_CHARSET,
  SURROGATE_CHARSET,
  charRange,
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

export type OutOfFragmentReason =
  | 'regex-compilation-failed'
  | 'unsupported-flag'
  | 'unsupported-lookbehind'
  | 'unsupported-backreference'
  | 'unsupported-unicode-property'
  | 'unsupported-word-boundary'
  | 'unsupported-inline-modifier'
  | 'unsupported-lookahead'
  | 'unsupported-anchor-in-loop'
  | 'unsupported-atomic-group'
  | 'unsupported-option'
  | 'runtime-unavailable'
  | 'quantifier-bound-exceeded'
  | 'parse-error'
  | 'state-limit-exceeded'
  | 'formula-complexity-exceeded'

export type RegexAstNode =
  | { readonly kind: 'empty' }
  | { readonly kind: 'epsilon' }
  | { readonly kind: 'charset'; readonly charset: CharSet }
  | { readonly kind: 'start-anchor' }
  | { readonly kind: 'end-anchor' }
  | { readonly kind: 'seq'; readonly items: readonly RegexAstNode[] }
  | { readonly kind: 'alt'; readonly branches: readonly RegexAstNode[] }
  | { readonly kind: 'star'; readonly body: RegexAstNode }
  | { readonly kind: 'pos-lookahead'; readonly inner: RegexAstNode }
  | { readonly kind: 'neg-lookahead'; readonly inner: RegexAstNode }

export type ParseRegexOptions = {
  readonly alphabet?: CharSet
  readonly alphabetProfile?: AlphabetProfile
  readonly includeLineTerminators?: boolean
  readonly maxQuantifierExpansion?: number
  readonly maxAstNodes?: number
  readonly wrapUnanchored?: boolean
  readonly allowUnicodeProperties?: boolean
  readonly preserveStarNesting?: boolean
}

export type ParseResult =
  | {
      readonly ok: true
      readonly ast: RegexAstNode
      readonly rawAst: RegexAstNode
      readonly flags: { readonly ignoreCase: boolean; readonly dotAll: boolean; readonly unicode: boolean }
      readonly alphabet: CharSet
      readonly charSets: readonly CharSet[]
    }
  | {
      readonly ok: false
      readonly reason: OutOfFragmentReason
      readonly detail: string
    }

export const DEFAULT_MAX_QUANTIFIER_EXPANSION = 64
export const DEFAULT_MAX_AST_NODES = 2048

export const AST_EMPTY: RegexAstNode = Object.freeze({ kind: 'empty' })
export const AST_EPSILON: RegexAstNode = Object.freeze({ kind: 'epsilon' })
export const AST_START_ANCHOR: RegexAstNode = Object.freeze({ kind: 'start-anchor' })
export const AST_END_ANCHOR: RegexAstNode = Object.freeze({ kind: 'end-anchor' })

// Standard ECMAScript shorthand character classes over FULL_BMP_CHARSET.
const DIGIT_CHARSET: CharSet = [[0x30, 0x39]]
const NON_DIGIT_CHARSET: CharSet = complementCharSet(DIGIT_CHARSET, FULL_BMP_CHARSET)
const WORD_CHARSET: CharSet = normalizeIntervals([
  [0x30, 0x39],
  [0x41, 0x5a],
  [0x5f, 0x5f],
  [0x61, 0x7a],
])
const NON_WORD_CHARSET: CharSet = complementCharSet(WORD_CHARSET, FULL_BMP_CHARSET)
const SPACE_CHARSET: CharSet = normalizeIntervals([
  [0x09, 0x0d],
  [0x20, 0x20],
  [0xa0, 0xa0],
  [0x1680, 0x1680],
  [0x2000, 0x200a],
  [0x2028, 0x2029],
  [0x202f, 0x202f],
  [0x205f, 0x205f],
  [0x3000, 0x3000],
  [0xfeff, 0xfeff],
])
const NON_SPACE_CHARSET: CharSet = complementCharSet(SPACE_CHARSET, FULL_BMP_CHARSET)

class FragmentError extends Error {
  readonly reason: OutOfFragmentReason
  constructor (reason: OutOfFragmentReason, detail: string) {
    super(detail)
    this.reason = reason
  }
}

export function mkCharSetNode (charset: CharSet): RegexAstNode {
  if (isCharSetEmpty(charset)) {
    return AST_EMPTY
  }
  return { kind: 'charset', charset }
}

export function mkSeqNode (rawItems: ReadonlyArray<RegexAstNode>): RegexAstNode {
  const flat: RegexAstNode[] = []
  for (const item of rawItems) {
    if (item.kind === 'empty') {
      return AST_EMPTY
    }
    if (item.kind === 'epsilon') {
      continue
    }
    if (item.kind === 'seq') {
      for (const sub of item.items) {
        flat.push(sub)
      }
    } else {
      flat.push(item)
    }
  }
  if (flat.length === 0) {
    return AST_EPSILON
  }
  if (flat.length === 1) {
    return flat[0]
  }
  return { kind: 'seq', items: flat }
}

export function mkAltNode (rawBranches: ReadonlyArray<RegexAstNode>): RegexAstNode {
  const flat: RegexAstNode[] = []
  for (const branch of rawBranches) {
    if (branch.kind === 'empty') {
      continue
    }
    if (branch.kind === 'alt') {
      for (const sub of branch.branches) {
        flat.push(sub)
      }
    } else {
      flat.push(branch)
    }
  }
  if (flat.length === 0) {
    return AST_EMPTY
  }
  if (flat.length === 1) {
    return flat[0]
  }
  return { kind: 'alt', branches: flat }
}

export function mkStarNode (body: RegexAstNode, preserveStarNesting = false): RegexAstNode {
  if (body.kind === 'empty' || body.kind === 'epsilon') {
    return AST_EPSILON
  }
  if (!preserveStarNesting && body.kind === 'star') {
    return body
  }
  return { kind: 'star', body }
}

export function mkPosLookaheadNode (inner: RegexAstNode): RegexAstNode {
  if (inner.kind === 'empty') {
    return AST_EMPTY
  }
  if (inner.kind === 'epsilon') {
    return AST_EPSILON
  }
  return { kind: 'pos-lookahead', inner }
}

export function mkNegLookaheadNode (inner: RegexAstNode): RegexAstNode {
  if (inner.kind === 'empty') {
    return AST_EPSILON
  }
  if (inner.kind === 'epsilon') {
    return AST_EMPTY
  }
  return { kind: 'neg-lookahead', inner }
}

export function collectAstCharSets (
  node: RegexAstNode,
  out: CharSet[] = [],
  visited: WeakSet<RegexAstNode> = new WeakSet<RegexAstNode>()
): CharSet[] {
  if (visited.has(node)) {
    return out
  }
  visited.add(node)
  switch (node.kind) {
    case 'charset':
      out.push(node.charset)
      break
    case 'seq':
      for (const item of node.items) {
        collectAstCharSets(item, out, visited)
      }
      break
    case 'alt':
      for (const branch of node.branches) {
        collectAstCharSets(branch, out, visited)
      }
      break
    case 'star':
      collectAstCharSets(node.body, out, visited)
      break
    case 'pos-lookahead':
    case 'neg-lookahead':
      collectAstCharSets(node.inner, out, visited)
      break
    case 'empty':
    case 'epsilon':
    case 'start-anchor':
    case 'end-anchor':
      break
  }
  return out
}

function isProvablyStartAnchored (
  node: RegexAstNode,
  memo: WeakMap<RegexAstNode, boolean> = new WeakMap<RegexAstNode, boolean>()
): boolean {
  const cached = memo.get(node)
  if (cached !== undefined) {
    return cached
  }
  let res: boolean
  switch (node.kind) {
    case 'start-anchor':
      res = true
      break
    case 'seq':
      res = node.items.length > 0 && isProvablyStartAnchored(node.items[0], memo)
      break
    case 'alt':
      res = node.branches.length > 0 && node.branches.every((b) => isProvablyStartAnchored(b, memo))
      break
    default:
      res = false
      break
  }
  memo.set(node, res)
  return res
}

function isProvablyEndAnchored (
  node: RegexAstNode,
  memo: WeakMap<RegexAstNode, boolean> = new WeakMap<RegexAstNode, boolean>()
): boolean {
  const cached = memo.get(node)
  if (cached !== undefined) {
    return cached
  }
  let res: boolean
  switch (node.kind) {
    case 'end-anchor':
      res = true
      break
    case 'seq':
      res = node.items.length > 0 && isProvablyEndAnchored(node.items[node.items.length - 1], memo)
      break
    case 'alt':
      res = node.branches.length > 0 && node.branches.every((b) => isProvablyEndAnchored(b, memo))
      break
    default:
      res = false
      break
  }
  memo.set(node, res)
  return res
}

function hasUnicodePropertyEscape (source: string): boolean {
  for (let i = 0; i < source.length; i++) {
    if (source[i] === '\\') {
      const next = source[i + 1]
      if ((next === 'p' || next === 'P') && source[i + 2] === '{') {
        return true
      }
      i++ // skip escaped character
    }
  }
  return false
}

function isHexDigit (ch: string | undefined): boolean {
  if (!ch) return false
  const c = ch.charCodeAt(0)
  return (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x46) || (c >= 0x61 && c <= 0x66)
}

function isDigit (ch: string | undefined): boolean {
  if (!ch) return false
  const c = ch.charCodeAt(0)
  return c >= 0x30 && c <= 0x39
}

function isOctalDigit (ch: string | undefined): boolean {
  if (!ch) return false
  const c = ch.charCodeAt(0)
  return c >= 0x30 && c <= 0x37
}

function isAsciiLetter (ch: string | undefined): boolean {
  if (!ch) return false
  const c = ch.charCodeAt(0)
  return (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a)
}

const unicodePropBmpCache = new Map<string, CharSet>()

export function resolveUnicodePropertyCharSet (
  propertyExpr: string,
  negated: boolean,
  alphabet: CharSet = BMP_SCALAR_CHARSET
): CharSet {
  let posSet = unicodePropBmpCache.get(propertyExpr)
  if (posSet === undefined) {
    let re: RegExp
    try {
      re = new RegExp(`^\\p{${propertyExpr}}$`, 'u')
    } catch (err) {
      throw new FragmentError(
        'parse-error',
        `Invalid Unicode property escape '\\${negated ? 'P' : 'p'}{${propertyExpr}}': ${err instanceof Error ? err.message : String(err)}`
      )
    }
    const intervals: CharInterval[] = []
    for (const [segLo, segHi] of BMP_SCALAR_CHARSET) {
      let inRun = false
      let runLo = 0
      for (let c = segLo; c <= segHi; c++) {
        if (re.test(String.fromCharCode(c))) {
          if (!inRun) {
            runLo = c
            inRun = true
          }
        } else if (inRun) {
          intervals.push([runLo, c - 1])
          inRun = false
        }
      }
      if (inRun) {
        intervals.push([runLo, segHi])
      }
    }
    posSet = normalizeIntervals(intervals)
    unicodePropBmpCache.set(propertyExpr, posSet)
  }
  const resolved = negated
    ? complementCharSet(posSet, BMP_SCALAR_CHARSET)
    : posSet
  return intersectCharSets(resolved, alphabet)
}

const UNICODE_SYNTAX_CHAR_SET = new Set(['^', '$', '\\', '.', '*', '+', '?', '(', ')', '[', ']', '{', '}', '|', '/'])
const UNICODE_CLASS_ESCAPE_EXTRA = new Set(['-', ']'])

type ClassAtom =
  | { readonly kind: 'single'; readonly code: number }
  | { readonly kind: 'class'; readonly charset: CharSet }

class RegexParser {
  private readonly src: string
  private readonly ignoreCase: boolean
  private readonly dotAll: boolean
  private readonly unicodeMode: boolean
  private readonly rawFlags: string
  private readonly allowUnicodeProperties: boolean
  private readonly preserveStarNesting: boolean
  private readonly alphabet: CharSet
  private readonly maxQuantifierExpansion: number
  private readonly maxAstNodes: number
  private pos = 0
  private astNodesAllocated = 0
  private readonly nodeWeights = new WeakMap<RegexAstNode, number>()
  private readonly seenGroupNames = new Set<string>()
  private sawBareK = false

  constructor (
    src: string,
    ignoreCase: boolean,
    dotAll: boolean,
    unicodeMode: boolean,
    rawFlags: string,
    allowUnicodeProperties: boolean,
    preserveStarNesting: boolean,
    alphabet: CharSet,
    maxQuantifierExpansion: number,
    maxAstNodes: number
  ) {
    this.src = src
    this.ignoreCase = ignoreCase
    this.dotAll = dotAll
    this.unicodeMode = unicodeMode
    this.rawFlags = rawFlags
    this.allowUnicodeProperties = allowUnicodeProperties
    this.preserveStarNesting = preserveStarNesting
    this.alphabet = alphabet
    this.maxQuantifierExpansion = maxQuantifierExpansion
    this.maxAstNodes = maxAstNodes
  }

  private getWeight (node: RegexAstNode): number {
    return this.nodeWeights.get(node) ?? 1
  }

  private chargeWeight (weight: number, context: string): void {
    if (weight > this.maxAstNodes) {
      throw new FragmentError(
        'quantifier-bound-exceeded',
        `${context} expanded AST size (${weight}) exceeds maxAstNodes=${this.maxAstNodes}`
      )
    }
  }

  private trackNode (node: RegexAstNode, weight: number, context: string): RegexAstNode {
    this.chargeWeight(weight, context)
    if (
      node === AST_EMPTY ||
      node === AST_EPSILON ||
      node === AST_START_ANCHOR ||
      node === AST_END_ANCHOR
    ) {
      return node
    }
    this.astNodesAllocated++
    if (this.astNodesAllocated > this.maxAstNodes * 2) {
      throw new FragmentError(
        'quantifier-bound-exceeded',
        `Cumulative AST node allocations (${this.astNodesAllocated}) exceed limit ${this.maxAstNodes * 2}`
      )
    }
    this.nodeWeights.set(node, weight)
    return node
  }

  private makeSeq (rawItems: ReadonlyArray<RegexAstNode>): RegexAstNode {
    let flatLen = 0
    let childWeight = 0
    for (const item of rawItems) {
      if (item.kind === 'empty') {
        return AST_EMPTY
      }
      if (item.kind === 'epsilon') {
        continue
      }
      flatLen += item.kind === 'seq' ? item.items.length : 1
      childWeight += this.getWeight(item)
      if (flatLen > this.maxAstNodes || childWeight > this.maxAstNodes) {
        throw new FragmentError(
          'quantifier-bound-exceeded',
          `Sequence AST expansion (items=${flatLen}, weight=${childWeight}) exceeds maxAstNodes=${this.maxAstNodes}`
        )
      }
    }
    const node = mkSeqNode(rawItems)
    if (node.kind !== 'seq') {
      return node
    }
    return this.trackNode(node, 1 + childWeight, 'Sequence')
  }

  private makeAlt (rawBranches: ReadonlyArray<RegexAstNode>): RegexAstNode {
    let flatLen = 0
    let childWeight = 0
    for (const branch of rawBranches) {
      if (branch.kind === 'empty') {
        continue
      }
      flatLen += branch.kind === 'alt' ? branch.branches.length : 1
      childWeight += this.getWeight(branch)
      if (flatLen > this.maxAstNodes || childWeight > this.maxAstNodes) {
        throw new FragmentError(
          'quantifier-bound-exceeded',
          `Alternation AST expansion (branches=${flatLen}, weight=${childWeight}) exceeds maxAstNodes=${this.maxAstNodes}`
        )
      }
    }
    const node = mkAltNode(rawBranches)
    if (node.kind !== 'alt') {
      return node
    }
    return this.trackNode(node, 1 + childWeight, 'Alternation')
  }

  private makeStar (body: RegexAstNode): RegexAstNode {
    const node = mkStarNode(body, this.preserveStarNesting)
    if (node.kind !== 'star' || node === body) {
      return node
    }
    return this.trackNode(node, 1 + this.getWeight(body), 'Star')
  }

  private makePosLookahead (inner: RegexAstNode): RegexAstNode {
    const node = mkPosLookaheadNode(inner)
    if (node.kind !== 'pos-lookahead') {
      return node
    }
    return this.trackNode(node, 1 + this.getWeight(inner), 'Positive lookahead')
  }

  private makeNegLookahead (inner: RegexAstNode): RegexAstNode {
    const node = mkNegLookaheadNode(inner)
    if (node.kind !== 'neg-lookahead') {
      return node
    }
    return this.trackNode(node, 1 + this.getWeight(inner), 'Negative lookahead')
  }

  parse (): RegexAstNode {
    const node = this.parseDisjunction()
    if (this.pos < this.src.length) {
      throw new FragmentError(
        'parse-error',
        `Unexpected character '${this.src[this.pos]}' at offset ${this.pos}`
      )
    }
    if (this.sawBareK && this.seenGroupNames.size > 0) {
      throw new FragmentError(
        'parse-error',
        `Invalid '\\k' escape in RegExp containing named capturing group(s)`
      )
    }
    if (this.unicodeMode) {
      try {
        void new RegExp(this.src, this.rawFlags)
      } catch (err) {
        throw new FragmentError(
          'parse-error',
          err instanceof Error ? err.message : String(err)
        )
      }
    }
    return node
  }

  private parseDisjunction (): RegexAstNode {
    const branches: RegexAstNode[] = [this.parseAlternative()]
    while (this.pos < this.src.length && this.src[this.pos] === '|') {
      this.pos++
      branches.push(this.parseAlternative())
    }
    return this.makeAlt(branches)
  }

  private parseAlternative (): RegexAstNode {
    const items: RegexAstNode[] = []
    while (this.pos < this.src.length) {
      const ch = this.src[this.pos]
      if (ch === '|' || ch === ')') {
        break
      }
      items.push(this.parseTerm())
    }
    return this.makeSeq(items)
  }

  private parseTerm (): RegexAstNode {
    const ch = this.src[this.pos]

    // Anchors: ^ and $ (not quantifiable in ECMAScript)
    if (ch === '^') {
      this.pos++
      this.rejectQuantifierAfterAnchor('^')
      return AST_START_ANCHOR
    }
    if (ch === '$') {
      this.pos++
      this.rejectQuantifierAfterAnchor('$')
      return AST_END_ANCHOR
    }

    // Bare quantifier with no preceding atom
    if (ch === '*' || ch === '+' || ch === '?') {
      throw new FragmentError(
        'parse-error',
        `Nothing to repeat before '${ch}' at offset ${this.pos}`
      )
    }
    if (ch === '{' && this.peekBraceQuantifier() !== null) {
      throw new FragmentError(
        'parse-error',
        `Nothing to repeat before brace quantifier at offset ${this.pos}`
      )
    }

    const { atom, isAssertion } = this.parseAtom()
    return this.parseOptionalQuantifier(atom, isAssertion)
  }

  private rejectQuantifierAfterAnchor (anchor: string): void {
    if (this.pos >= this.src.length) return
    const next = this.src[this.pos]
    if (next === '*' || next === '+' || next === '?' || (next === '{' && this.peekBraceQuantifier() !== null)) {
      throw new FragmentError(
        'parse-error',
        `Quantifier cannot follow anchor '${anchor}' at offset ${this.pos}`
      )
    }
  }

  private parseAtom (): { atom: RegexAstNode; isAssertion: boolean } {
    const ch = this.src[this.pos]

    if (ch === '.') {
      this.pos++
      const dotSet = this.dotAll
        ? this.alphabet
        : subtractCharSets(this.alphabet, LINE_TERMINATOR_CHARSET)
      return { atom: mkCharSetNode(dotSet), isAssertion: false }
    }

    if (ch === '[') {
      return { atom: this.parseCharClass(), isAssertion: false }
    }

    if (ch === '(') {
      return this.parseGroup()
    }

    if (ch === '\\') {
      return { atom: this.parseEscapeOutsideClass(), isAssertion: false }
    }

    this.pos++
    const code = ch.charCodeAt(0)
    if (this.unicodeMode && code >= 0xd800 && code <= 0xdfff) {
      throw new FragmentError(
        'unsupported-unicode-property',
        `Literal surrogate/astral code unit U+${code.toString(16).toUpperCase()} at offset ${this.pos - 1} is outside the BMP scalar alphabet`
      )
    }
    const set = this.finalizeSingleChar(code)
    return { atom: mkCharSetNode(set), isAssertion: false }
  }

  private finalizeSingleChar (codeUnit: number): CharSet {
    let set = singleChar(codeUnit)
    if (this.ignoreCase) {
      set = foldAsciiCase(set)
    }
    return intersectCharSets(set, this.alphabet)
  }

  private parseGroup (): { atom: RegexAstNode; isAssertion: boolean } {
    // Consume '('
    const openPos = this.pos
    this.pos++

    if (this.pos < this.src.length && this.src[this.pos] === '?') {
      this.pos++
      if (this.pos >= this.src.length) {
        throw new FragmentError('parse-error', `Unterminated group at offset ${openPos}`)
      }
      const next = this.src[this.pos]

      if (next === ':') {
        this.pos++
        const inner = this.parseDisjunction()
        this.expectCloseParen(openPos)
        return { atom: inner, isAssertion: false }
      }

      if (next === '=') {
        this.pos++
        const inner = this.parseDisjunction()
        this.expectCloseParen(openPos)
        return { atom: this.makePosLookahead(inner), isAssertion: true }
      }

      if (next === '!') {
        this.pos++
        const inner = this.parseDisjunction()
        this.expectCloseParen(openPos)
        return { atom: this.makeNegLookahead(inner), isAssertion: true }
      }

      if (next === '<') {
        const afterLt = this.src[this.pos + 1]
        if (afterLt === '=' || afterLt === '!') {
          throw new FragmentError(
            'unsupported-lookbehind',
            `Lookbehind '(?<${afterLt}...)' at offset ${openPos} is outside the regular lookahead fragment`
          )
        }
        // Named capturing group (?<name>...)
        const closeAngle = this.src.indexOf('>', this.pos + 1)
        if (closeAngle === -1 || closeAngle === this.pos + 1) {
          throw new FragmentError('parse-error', `Invalid named capturing group at offset ${openPos}`)
        }
        const name = this.src.slice(this.pos + 1, closeAngle)
        if (!/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(name)) {
          throw new FragmentError('parse-error', `Invalid group name '${name}' at offset ${openPos}`)
        }
        if (this.seenGroupNames.has(name)) {
          throw new FragmentError(
            'parse-error',
            `Duplicate capture group name '${name}' at offset ${openPos}`
          )
        }
        this.seenGroupNames.add(name)
        this.pos = closeAngle + 1
        const inner = this.parseDisjunction()
        this.expectCloseParen(openPos)
        return { atom: inner, isAssertion: false }
      }

      // ES2025 inline modifier group (?ims-ims:...)
      const modMatch = /^(?:[ims]+(?:-[ims]*)?|-[ims]+):/.exec(this.src.slice(this.pos))
      if (modMatch) {
        throw new FragmentError(
          'unsupported-inline-modifier',
          `Inline modifier group '(?${modMatch[0]}...)' at offset ${openPos} is outside the supported fragment`
        )
      }

      throw new FragmentError(
        'parse-error',
        `Invalid group syntax '(?${next}' at offset ${openPos}`
      )
    }

    // Plain capturing group (...)
    const inner = this.parseDisjunction()
    this.expectCloseParen(openPos)
    return { atom: inner, isAssertion: false }
  }

  private expectCloseParen (openPos: number): void {
    if (this.pos >= this.src.length || this.src[this.pos] !== ')') {
      throw new FragmentError('parse-error', `Unclosed group '(' opened at offset ${openPos}`)
    }
    this.pos++
  }

  private parseEscapeOutsideClass (): RegexAstNode {
    const escPos = this.pos
    this.pos++ // consume '\'
    if (this.pos >= this.src.length) {
      throw new FragmentError('parse-error', `Trailing backslash at offset ${escPos}`)
    }

    const ch = this.src[this.pos]
    this.pos++

    if (ch === 'b' || ch === 'B') {
      throw new FragmentError(
        'unsupported-word-boundary',
        `Word boundary '\\${ch}' at offset ${escPos} is outside the supported fragment`
      )
    }

    if ((ch === 'p' || ch === 'P') && this.src[this.pos] === '{') {
      if (!this.allowUnicodeProperties || !this.unicodeMode) {
        throw new FragmentError(
          'unsupported-unicode-property',
          `Unicode property escape '\\${ch}{...}' at offset ${escPos} is outside the supported fragment`
        )
      }
      const propExpr = this.readBracedProperty(escPos, ch)
      const cs = resolveUnicodePropertyCharSet(propExpr, ch === 'P', this.alphabet)
      return mkCharSetNode(cs)
    }

    if (ch === 'k') {
      if (this.src[this.pos] === '<') {
        throw new FragmentError(
          'unsupported-backreference',
          `Named backreference '\\k<...>' at offset ${escPos} is outside the supported fragment`
        )
      }
      if (this.unicodeMode) {
        throw new FragmentError('parse-error', `Invalid '\\k' escape under /u at offset ${escPos}`)
      }
      this.sawBareK = true
    }

    if (ch >= '1' && ch <= '9') {
      throw new FragmentError(
        'unsupported-backreference',
        `Numeric backreference '\\${ch}' at offset ${escPos} is outside the supported fragment`
      )
    }

    if (ch === 'd') return mkCharSetNode(intersectCharSets(DIGIT_CHARSET, this.alphabet))
    if (ch === 'D') return mkCharSetNode(intersectCharSets(NON_DIGIT_CHARSET, this.alphabet))
    if (ch === 'w') return mkCharSetNode(intersectCharSets(WORD_CHARSET, this.alphabet))
    if (ch === 'W') return mkCharSetNode(intersectCharSets(NON_WORD_CHARSET, this.alphabet))
    if (ch === 's') return mkCharSetNode(intersectCharSets(SPACE_CHARSET, this.alphabet))
    if (ch === 'S') return mkCharSetNode(intersectCharSets(NON_SPACE_CHARSET, this.alphabet))

    if (ch === '0') {
      if (isDigit(this.src[this.pos])) {
        throw new FragmentError(
          'parse-error',
          `Legacy octal escape '\\0${this.src[this.pos]}' at offset ${escPos} is not supported`
        )
      }
      return mkCharSetNode(this.finalizeSingleChar(0x00))
    }

    const code = this.decodeSimpleOrHexEscape(ch, false)
    return mkCharSetNode(this.finalizeSingleChar(code))
  }

  private readBracedProperty (escPos: number, kind: 'p' | 'P'): string {
    // Consume '{'
    this.pos++
    const closeIdx = this.src.indexOf('}', this.pos)
    if (closeIdx === -1) {
      throw new FragmentError('parse-error', `Unterminated Unicode property escape '\\${kind}{' at offset ${escPos}`)
    }
    const propExpr = this.src.slice(this.pos, closeIdx)
    this.pos = closeIdx + 1
    if (propExpr.length === 0) {
      throw new FragmentError('parse-error', `Empty Unicode property escape '\\${kind}{}' at offset ${escPos}`)
    }
    return propExpr
  }

  private decodeSimpleOrHexEscape (ch: string, inCharClass: boolean): number {
    switch (ch) {
      case 'n': return 0x0a
      case 'r': return 0x0d
      case 't': return 0x09
      case 'f': return 0x0c
      case 'v': return 0x0b
      case 'b': {
        if (inCharClass) return 0x08
        if (this.unicodeMode) {
          throw new FragmentError('parse-error', `Invalid escape '\\b' in /u mode at offset ${this.pos - 1}`)
        }
        return ch.charCodeAt(0)
      }
      case 'x': {
        if (isHexDigit(this.src[this.pos]) && isHexDigit(this.src[this.pos + 1])) {
          const hex = this.src.slice(this.pos, this.pos + 2)
          this.pos += 2
          return parseInt(hex, 16)
        }
        if (this.unicodeMode) {
          throw new FragmentError('parse-error', `Invalid hex escape '\\x' in /u mode at offset ${this.pos - 1}`)
        }
        return 0x78 // Annex B identity escape 'x'
      }
      case 'u': {
        if (this.unicodeMode && this.src[this.pos] === '{') {
          const braceStart = this.pos
          this.pos++
          const closeIdx = this.src.indexOf('}', this.pos)
          if (closeIdx === -1 || closeIdx === this.pos) {
            throw new FragmentError('parse-error', `Invalid Unicode code point escape '\\u{' at offset ${braceStart - 1}`)
          }
          const hex = this.src.slice(this.pos, closeIdx)
          if (!/^[0-9A-Fa-f]+$/.test(hex)) {
            throw new FragmentError('parse-error', `Invalid hex digits in '\\u{${hex}}' at offset ${braceStart - 1}`)
          }
          const cp = parseInt(hex, 16)
          if (cp > 0x10ffff) {
            throw new FragmentError('parse-error', `Unicode code point U+${hex} out of range at offset ${braceStart - 1}`)
          }
          this.pos = closeIdx + 1
          if (cp > 0xffff) {
            throw new FragmentError(
              'unsupported-unicode-property',
              `Astral Unicode code point '\\u{${hex}}' (U+${cp.toString(16).toUpperCase()}) is outside the BMP alphabet`
            )
          }
          return cp
        }
        if (
          isHexDigit(this.src[this.pos]) &&
          isHexDigit(this.src[this.pos + 1]) &&
          isHexDigit(this.src[this.pos + 2]) &&
          isHexDigit(this.src[this.pos + 3])
        ) {
          const hex = this.src.slice(this.pos, this.pos + 4)
          this.pos += 4
          const code = parseInt(hex, 16)
          if (this.unicodeMode && code >= 0xd800 && code <= 0xdfff) {
            throw new FragmentError(
              'unsupported-unicode-property',
              `UTF-16 surrogate escape '\\u${hex}' is excluded from the BMP scalar alphabet`
            )
          }
          return code
        }
        if (this.unicodeMode) {
          throw new FragmentError('parse-error', `Invalid Unicode escape '\\u' in /u mode at offset ${this.pos - 1}`)
        }
        return 0x75 // Annex B identity escape 'u'
      }
      case 'c': {
        const next = this.src[this.pos]
        if (isAsciiLetter(next) || (!this.unicodeMode && inCharClass && (isDigit(next) || next === '_'))) {
          this.pos++
          return next.charCodeAt(0) % 32
        }
        // Annex B: lone \c matches literal '\' followed by 'c' outside class,
        // or literal 'c' inside; reject as parse-error to avoid subtle drift.
        throw new FragmentError('parse-error', `Invalid control escape '\\c' at offset ${this.pos - 1}`)
      }
      default: {
        if (this.unicodeMode) {
          const allowed = UNICODE_SYNTAX_CHAR_SET.has(ch) || (inCharClass && UNICODE_CLASS_ESCAPE_EXTRA.has(ch))
          if (!allowed) {
            throw new FragmentError(
              'parse-error',
              `Invalid escape '\\${ch}' under /u flag at offset ${this.pos - 1}`
            )
          }
        }
        return ch.charCodeAt(0)
      }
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

    while (this.pos < this.src.length && this.src[this.pos] !== ']') {
      const left = this.parseClassAtom()

      // Check for range a-b (only when '-' is followed by a character other than ']')
      if (
        this.pos + 1 < this.src.length &&
        this.src[this.pos] === '-' &&
        this.src[this.pos + 1] !== ']'
      ) {
        this.pos++ // consume '-'
        const right = this.parseClassAtom()
        if (left.kind === 'single' && right.kind === 'single') {
          if (left.code > right.code) {
            throw new FragmentError(
              'parse-error',
              `Character class range out of order (${left.code} > ${right.code}) at offset ${openPos}`
            )
          }
          intervals.push([left.code, right.code])
        } else {
          if (this.unicodeMode) {
            throw new FragmentError(
              'parse-error',
              `Invalid character class range involving character class shorthand under /u at offset ${openPos}`
            )
          }
          // ES2022 Annex B non-unicode mode: range involving shorthand class treats '-' literally
          this.pushClassAtom(left, intervals)
          intervals.push([0x2d, 0x2d])
          this.pushClassAtom(right, intervals)
        }
      } else {
        this.pushClassAtom(left, intervals)
      }
    }

    if (this.pos >= this.src.length || this.src[this.pos] !== ']') {
      throw new FragmentError('parse-error', `Unterminated character class '[' at offset ${openPos}`)
    }
    this.pos++ // consume ']'

    let posSet = normalizeIntervals(intervals)
    // CRITICAL ECMAScript semantics: /i folds positive set BEFORE [^...] negation.
    if (this.ignoreCase) {
      posSet = foldAsciiCase(posSet)
    }
    const universe = this.unicodeMode ? BMP_SCALAR_CHARSET : FULL_BMP_CHARSET
    const resolved = negated
      ? complementCharSet(posSet, universe)
      : posSet
    return mkCharSetNode(intersectCharSets(resolved, this.alphabet))
  }

  private pushClassAtom (atom: ClassAtom, out: CharInterval[]): void {
    if (atom.kind === 'single') {
      out.push([atom.code, atom.code])
    } else {
      for (const iv of atom.charset) {
        out.push(iv)
      }
    }
  }

  private parseClassAtom (): ClassAtom {
    const ch = this.src[this.pos]
    if (ch !== '\\') {
      this.pos++
      const code = ch.charCodeAt(0)
      if (this.unicodeMode && code >= 0xd800 && code <= 0xdfff) {
        throw new FragmentError(
          'unsupported-unicode-property',
          `Literal surrogate/astral code unit U+${code.toString(16).toUpperCase()} inside character class is outside the BMP scalar alphabet`
        )
      }
      return { kind: 'single', code }
    }

    const escPos = this.pos
    this.pos++ // consume '\'
    if (this.pos >= this.src.length) {
      throw new FragmentError('parse-error', `Trailing backslash in character class at offset ${escPos}`)
    }

    const next = this.src[this.pos]
    this.pos++

    if ((next === 'p' || next === 'P') && this.src[this.pos] === '{') {
      if (!this.allowUnicodeProperties || !this.unicodeMode) {
        throw new FragmentError(
          'unsupported-unicode-property',
          `Unicode property escape '\\${next}{...}' inside character class at offset ${escPos}`
        )
      }
      const propExpr = this.readBracedProperty(escPos, next)
      const cs = resolveUnicodePropertyCharSet(propExpr, next === 'P', BMP_SCALAR_CHARSET)
      return { kind: 'class', charset: cs }
    }

    if (next === 'd') return { kind: 'class', charset: DIGIT_CHARSET }
    if (next === 'D') return { kind: 'class', charset: NON_DIGIT_CHARSET }
    if (next === 'w') return { kind: 'class', charset: WORD_CHARSET }
    if (next === 'W') return { kind: 'class', charset: NON_WORD_CHARSET }
    if (next === 's') return { kind: 'class', charset: SPACE_CHARSET }
    if (next === 'S') return { kind: 'class', charset: NON_SPACE_CHARSET }

    if (this.unicodeMode && next === '0') {
      if (isDigit(this.src[this.pos])) {
        throw new FragmentError(
          'parse-error',
          `Legacy octal escape '\\0${this.src[this.pos]}' inside character class is invalid under /u at offset ${escPos}`
        )
      }
      return { kind: 'single', code: 0x00 }
    }

    // Legacy octal inside [...] in non-unicode Annex B mode
    if (!this.unicodeMode && isOctalDigit(next)) {
      let val = next.charCodeAt(0) - 0x30
      if (isOctalDigit(this.src[this.pos])) {
        const d2 = this.src.charCodeAt(this.pos) - 0x30
        val = val * 8 + d2
        this.pos++
        if (val <= 31 && isOctalDigit(this.src[this.pos])) {
          val = val * 8 + (this.src.charCodeAt(this.pos) - 0x30)
          this.pos++
        }
      }
      return { kind: 'single', code: val }
    }

    if (next === 'k') {
      if (this.unicodeMode) {
        throw new FragmentError('parse-error', `Invalid '\\k' escape inside character class under /u at offset ${escPos}`)
      }
      this.sawBareK = true
    }

    const code = this.decodeSimpleOrHexEscape(next, true)
    return { kind: 'single', code }
  }

  private peekBraceQuantifier (): { min: number; max: number | null; endPos: number } | null {
    if (this.src[this.pos] !== '{') {
      return null
    }
    let i = this.pos + 1
    const minStart = i
    while (i < this.src.length && isDigit(this.src[i])) {
      i++
    }
    if (i === minStart || i >= this.src.length) {
      return null
    }
    const min = Number(this.src.slice(minStart, i))

    if (this.src[i] === '}') {
      return { min, max: min, endPos: i + 1 }
    }
    if (this.src[i] !== ',') {
      return null
    }
    i++ // consume ','
    if (i < this.src.length && this.src[i] === '}') {
      return { min, max: null, endPos: i + 1 }
    }
    const maxStart = i
    while (i < this.src.length && isDigit(this.src[i])) {
      i++
    }
    if (i === maxStart || i >= this.src.length || this.src[i] !== '}') {
      return null
    }
    const max = Number(this.src.slice(maxStart, i))
    return { min, max, endPos: i + 1 }
  }

  private parseOptionalQuantifier (atom: RegexAstNode, isAssertion: boolean): RegexAstNode {
    if (this.pos >= this.src.length) {
      return atom
    }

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
          throw new FragmentError(
            'parse-error',
            `Numbers out of order in quantifier '{${brace.min},${brace.max}}' at offset ${qStart}`
          )
        }
        min = brace.min
        max = brace.max
        this.pos = brace.endPos
        hasQuantifier = true
      }
    }

    if (!hasQuantifier) {
      return atom
    }

    // Optional lazy modifier '?' — identical Boolean language membership
    if (this.pos < this.src.length && this.src[this.pos] === '?') {
      this.pos++
    }

    // Reject stacked quantifiers like a** or a+?+
    if (this.pos < this.src.length) {
      const after = this.src[this.pos]
      if (
        after === '*' ||
        after === '+' ||
        after === '?' ||
        (after === '{' && this.peekBraceQuantifier() !== null)
      ) {
        throw new FragmentError(
          'parse-error',
          `Nothing to repeat before stacked quantifier '${after}' at offset ${this.pos}`
        )
      }
    }

    if (
      min > this.maxQuantifierExpansion ||
      (max !== null && max > this.maxQuantifierExpansion)
    ) {
      throw new FragmentError(
        'quantifier-bound-exceeded',
        `Quantifier bound {${min},${max === null ? '' : max}} exceeds maxQuantifierExpansion=${this.maxQuantifierExpansion}`
      )
    }

    // Quantifiers on lookahead assertions in Annex B non-unicode mode:
    // min === 0 always succeeds (0-repetition matches ε); min >= 1 is idempotent.
    // Under /u mode, assertions are not quantifiable in ECMAScript.
    if (isAssertion) {
      if (this.unicodeMode) {
        throw new FragmentError(
          'parse-error',
          `Assertion cannot be quantified under /u flag at offset ${qStart}`
        )
      }
      return min === 0 ? AST_EPSILON : atom
    }

    // Desugar into Seq / Alt / Star with cumulative AST size enforcement
    if (min === 0 && max === null) {
      return this.makeStar(atom)
    }
    if (min === 1 && max === null) {
      return this.makeSeq([atom, this.makeStar(atom)])
    }
    if (min === 0 && max === 1) {
      return this.makeAlt([AST_EPSILON, atom])
    }

    const atomWeight = this.getWeight(atom)
    const optionalCount = max === null ? 0 : (max - min)
    const starCost = max === null ? (1 + atomWeight) : 0
    const estimatedWeight = 1 + min * atomWeight + optionalCount * (2 + atomWeight) + starCost
    this.chargeWeight(estimatedWeight, `Quantifier {${min},${max === null ? '' : max}}`)

    const parts: RegexAstNode[] = []
    for (let i = 0; i < min; i++) {
      parts.push(atom)
    }
    if (max === null) {
      parts.push(this.makeStar(atom))
    } else if (optionalCount > 0) {
      const opt = this.makeAlt([AST_EPSILON, atom])
      for (let i = min; i < max; i++) {
        parts.push(opt)
      }
    }
    return this.makeSeq(parts)
  }
}

export function parseRegex (
  input: RegExp | string,
  flagsOrOptions?: string | ParseRegexOptions,
  maybeOptions?: ParseRegexOptions
): ParseResult {
  let source: string
  let flags: string
  let options: ParseRegexOptions

  if (input instanceof RegExp) {
    source = input.source
    flags = input.flags
    options = typeof flagsOrOptions === 'object' && flagsOrOptions !== null
      ? flagsOrOptions
      : (maybeOptions ?? {})
  } else {
    source = input
    if (typeof flagsOrOptions === 'string') {
      flags = flagsOrOptions
      options = maybeOptions ?? {}
    } else {
      flags = ''
      options = flagsOrOptions ?? {}
    }
  }

  const allowUnicodeProperties = Boolean(options.allowUnicodeProperties)
  const preserveStarNesting = Boolean(options.preserveStarNesting)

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
    return {
      ok: false,
      reason: 'parse-error',
      detail: 'Custom alphabet cannot be empty (after excluding UTF-16 surrogates)',
    }
  }
  const maxQuantifierExpansion = options.maxQuantifierExpansion ?? DEFAULT_MAX_QUANTIFIER_EXPANSION
  const maxAstNodes = options.maxAstNodes ?? DEFAULT_MAX_AST_NODES
  const wrapUnanchored = options.wrapUnanchored ?? true

  // Validate flags explicitly before parsing body.
  const seenFlags = new Set<string>()
  let ignoreCase = false
  let dotAll = false
  let unicodeMode = false

  for (const flag of flags) {
    if (seenFlags.has(flag)) {
      return {
        ok: false,
        reason: 'parse-error',
        detail: `Duplicate RegExp flag '${flag}' in '${flags}'`,
      }
    }
    seenFlags.add(flag)

    if (flag === 'i') {
      ignoreCase = true
    } else if (flag === 's') {
      dotAll = true
    } else if (flag === 'u') {
      if (allowUnicodeProperties) {
        unicodeMode = true
      } else {
        if (hasUnicodePropertyEscape(source)) {
          return {
            ok: false,
            reason: 'unsupported-unicode-property',
            detail: `RegExp uses Unicode property escape \\p{...}/\\P{...} under /u`,
          }
        }
        return {
          ok: false,
          reason: 'unsupported-flag',
          detail: `RegExp flag '/u' is outside the supported fragment {'i', 's'}`,
        }
      }
    } else if (flag === 'v') {
      if (hasUnicodePropertyEscape(source)) {
        return {
          ok: false,
          reason: 'unsupported-unicode-property',
          detail: `RegExp uses Unicode property escape \\p{...}/\\P{...} under /${flag}`,
        }
      }
      return {
        ok: false,
        reason: 'unsupported-flag',
        detail: `RegExp flag '/${flag}' is outside the supported fragment {'i', 's'}`,
      }
    } else if (flag === 'm' || flag === 'g' || flag === 'y' || flag === 'd') {
      return {
        ok: false,
        reason: 'unsupported-flag',
        detail: `RegExp flag '/${flag}' is outside the supported fragment {'i', 's'${allowUnicodeProperties ? ", 'u'" : ''}}`,
      }
    } else {
      return {
        ok: false,
        reason: 'parse-error',
        detail: `Unknown RegExp flag '${flag}'`,
      }
    }
  }

  if (ignoreCase && !isAsciiCaseFoldSafe(alphabet)) {
    return {
      ok: false,
      reason: 'unsupported-flag',
      detail: 'Flag /i is not supported on non-ASCII alphabets (e.g. full-bmp) to guarantee sound ASCII case folding',
    }
  }

  if (ignoreCase && (unicodeMode || hasUnicodePropertyEscape(source))) {
    return {
      ok: false,
      reason: 'unsupported-flag',
      detail: 'Flag /i is not supported with /u or Unicode property escapes to guarantee sound Unicode case folding',
    }
  }

  try {
    const parser = new RegexParser(
      source,
      ignoreCase,
      dotAll,
      unicodeMode,
      flags,
      allowUnicodeProperties,
      preserveStarNesting,
      alphabet,
      maxQuantifierExpansion,
      maxAstNodes
    )
    const rawAst = parser.parse()

    let ast = rawAst
    if (wrapUnanchored && rawAst.kind !== 'empty') {
      const sigmaStar = mkStarNode(mkCharSetNode(alphabet))
      const pieces: RegexAstNode[] = []
      if (!isProvablyStartAnchored(rawAst)) {
        pieces.push(sigmaStar)
      }
      pieces.push(rawAst)
      if (!isProvablyEndAnchored(rawAst)) {
        pieces.push(sigmaStar)
      }
      ast = mkSeqNode(pieces)
    }

    const charSets = collectAstCharSets(ast, [])
    return {
      ok: true,
      ast,
      rawAst,
      flags: { ignoreCase, dotAll, unicode: unicodeMode },
      alphabet,
      charSets,
    }
  } catch (err) {
    if (err instanceof FragmentError) {
      return {
        ok: false,
        reason: err.reason,
        detail: err.message,
      }
    }
    return {
      ok: false,
      reason: 'parse-error',
      detail: err instanceof Error ? err.message : String(err),
    }
  }
}

/**
 * Helper to create a literal-matching AST (exact match over `alphabet`),
 * useful for testing and composing ASTs.
 */
export function literalToAst (text: string, alphabet: CharSet, ignoreCase = false): RegexAstNode {
  const items: RegexAstNode[] = [AST_START_ANCHOR]
  for (let i = 0; i < text.length; i++) {
    let cs = singleChar(text.charCodeAt(i))
    if (ignoreCase) {
      cs = foldAsciiCase(cs)
    }
    items.push(mkCharSetNode(intersectCharSets(cs, alphabet)))
  }
  items.push(AST_END_ANCHOR)
  return mkSeqNode(items)
}

export { charRange }
