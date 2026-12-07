'use strict'

// Extended Brzozowski Derivative Symbolic DFA compiler over hash-consed
// Boolean continuation formulas, supporting positive/negative lookaheads,
// nested ^/$ anchors, cycle-guarded Kleene star, hard state/formula budgets,
// exact DFA combinators, Moore minimization, and selectable Domain DFAs.

import {
  type CharSet,
  type MintermPartition,
  singleChar,
} from './char-intervals'
import {
  type OutOfFragmentReason,
  type ParseResult,
  type RegexAstNode,
} from './regex-ast'

export type SymbolicDfa = {
  readonly numMinterms: number
  readonly startState: number
  readonly numStates: number
  readonly accept: Uint8Array
  readonly transitions: Int32Array
}

export type DfaBudget = {
  readonly maxDfaStates?: number
  readonly maxFormulaNodes?: number
  readonly maxDerivativeSteps?: number
}

export type DfaCompileResult =
  | {
      readonly ok: true
      readonly dfa: SymbolicDfa
      readonly rawStateCount: number
      readonly formulaCount: number
    }
  | {
      readonly ok: false
      readonly reason: OutOfFragmentReason
      readonly detail: string
    }

export type DfaOpResult =
  | { readonly ok: true; readonly dfa: SymbolicDfa }
  | { readonly ok: false; readonly reason: OutOfFragmentReason; readonly detail: string }

export type DomainName =
  | 'normalized-posix-path'
  | 'nonempty-segments'
  | 'unrestricted-ascii'

export const DEFAULT_MAX_DFA_STATES = 2048
export const DEFAULT_MAX_FORMULA_NODES = 256
export const DEFAULT_MAX_DERIVATIVE_STEPS = 50_000

const SLASH_CHARSET: CharSet = singleChar(0x2f)
const DOT_CHARSET: CharSet = singleChar(0x2e)

// Compiled AST nodes indexed by integer ID
type CompiledNode =
  | { readonly kind: 'empty' }
  | { readonly kind: 'epsilon' }
  | { readonly kind: 'start-anchor' }
  | { readonly kind: 'end-anchor' }
  | { readonly kind: 'sigma-char' }
  | { readonly kind: 'sigma-star' }
  | { readonly kind: 'charset'; readonly mask: Uint8Array }
  | { readonly kind: 'seq'; readonly items: readonly number[] }
  | { readonly kind: 'alt'; readonly branches: readonly number[] }
  | { readonly kind: 'star'; readonly body: number }
  | { readonly kind: 'pos-lookahead'; readonly inner: number }
  | { readonly kind: 'neg-lookahead'; readonly inner: number }

const NODE_EMPTY = 0
const NODE_EPSILON = 1
const NODE_START_ANCHOR = 2
const NODE_END_ANCHOR = 3
const NODE_SIGMA_CHAR = 4
const NODE_SIGMA_STAR = 5

class NodeInterner {
  readonly nodes: CompiledNode[] = [
    { kind: 'empty' },
    { kind: 'epsilon' },
    { kind: 'start-anchor' },
    { kind: 'end-anchor' },
    { kind: 'sigma-char' },
    { kind: 'sigma-star' },
  ]

  private readonly internMap = new Map<string, number>()
  private readonly astCache = new Map<RegexAstNode, number>()
  private readonly partition: MintermPartition
  private readonly maxSeqLength: number

  constructor (partition: MintermPartition, maxSeqLength: number) {
    this.partition = partition
    this.maxSeqLength = maxSeqLength
  }

  private intern (key: string, node: CompiledNode): number {
    const existing = this.internMap.get(key)
    if (existing !== undefined) {
      return existing
    }
    const id = this.nodes.length
    this.nodes.push(node)
    this.internMap.set(key, id)
    return id
  }

  compile (ast: RegexAstNode): number {
    const cached = this.astCache.get(ast)
    if (cached !== undefined) {
      return cached
    }
    const id = this.compileUncached(ast)
    this.astCache.set(ast, id)
    return id
  }

  private compileUncached (ast: RegexAstNode): number {
    switch (ast.kind) {
      case 'empty':
        return NODE_EMPTY
      case 'epsilon':
        return NODE_EPSILON
      case 'start-anchor':
        return NODE_START_ANCHOR
      case 'end-anchor':
        return NODE_END_ANCHOR
      case 'charset': {
        const mask = this.partition.mapCharSetToMask(ast.charset)
        let ones = 0
        for (let i = 0; i < mask.length; i++) {
          ones += mask[i]
        }
        if (ones === 0) return NODE_EMPTY
        if (ones === mask.length) return NODE_SIGMA_CHAR
        let key = 'C:'
        for (let i = 0; i < mask.length; i++) {
          if (mask[i] === 1) {
            key += `${i},`
          }
        }
        return this.intern(key, { kind: 'charset', mask })
      }
      case 'seq': {
        const flat: number[] = []
        for (const item of ast.items) {
          const cid = this.compile(item)
          if (cid === NODE_EMPTY) return NODE_EMPTY
          if (cid === NODE_EPSILON) continue
          const cnode = this.nodes[cid]
          if (cnode.kind === 'seq') {
            if (flat.length + cnode.items.length > this.maxSeqLength) {
              throw new BudgetExceededError(
                'formula-complexity-exceeded',
                `Compiled sequence length exceeds limit ${this.maxSeqLength}`
              )
            }
            for (const sub of cnode.items) flat.push(sub)
          } else {
            if (flat.length + 1 > this.maxSeqLength) {
              throw new BudgetExceededError(
                'formula-complexity-exceeded',
                `Compiled sequence length exceeds limit ${this.maxSeqLength}`
              )
            }
            flat.push(cid)
          }
        }
        if (flat.length === 0) return NODE_EPSILON
        if (flat.length === 1) return flat[0]
        return this.intern(`S:${flat.join(',')}`, { kind: 'seq', items: flat })
      }
      case 'alt': {
        const seen = new Set<number>()
        const flat: number[] = []
        const pushBranch = (cid: number): void => {
          if (cid === NODE_EMPTY) return
          const cnode = this.nodes[cid]
          if (cnode.kind === 'alt') {
            for (const sub of cnode.branches) pushBranch(sub)
          } else if (!seen.has(cid)) {
            seen.add(cid)
            flat.push(cid)
          }
        }
        for (const branch of ast.branches) {
          pushBranch(this.compile(branch))
        }
        if (flat.length === 0) return NODE_EMPTY
        if (flat.length === 1) return flat[0]
        flat.sort((a, b) => a - b)
        return this.intern(`A:${flat.join(',')}`, { kind: 'alt', branches: flat })
      }
      case 'star': {
        const bodyId = this.compile(ast.body)
        if (bodyId === NODE_EMPTY || bodyId === NODE_EPSILON) return NODE_EPSILON
        if (bodyId === NODE_SIGMA_CHAR || bodyId === NODE_SIGMA_STAR) return NODE_SIGMA_STAR
        if (this.nodes[bodyId].kind === 'star') return bodyId
        return this.intern(`*:${bodyId}`, { kind: 'star', body: bodyId })
      }
      case 'pos-lookahead': {
        const innerId = this.compile(ast.inner)
        if (innerId === NODE_EMPTY) return NODE_EMPTY
        if (innerId === NODE_EPSILON || innerId === NODE_SIGMA_STAR) return NODE_EPSILON
        return this.intern(`P:${innerId}`, { kind: 'pos-lookahead', inner: innerId })
      }
      case 'neg-lookahead': {
        const innerId = this.compile(ast.inner)
        if (innerId === NODE_EMPTY) return NODE_EPSILON
        if (innerId === NODE_EPSILON || innerId === NODE_SIGMA_STAR) return NODE_EMPTY
        return this.intern(`N:${innerId}`, { kind: 'neg-lookahead', inner: innerId })
      }
    }
  }
}

type Formula =
  | { readonly kind: 'false'; readonly size: number }
  | { readonly kind: 'true'; readonly size: number }
  | { readonly kind: 'seq'; readonly items: readonly number[]; readonly size: number }
  | { readonly kind: 'not'; readonly child: number; readonly size: number }
  | { readonly kind: 'and'; readonly children: readonly number[]; readonly size: number }
  | { readonly kind: 'or'; readonly children: readonly number[]; readonly size: number }

const FORMULA_FALSE = 0
const FORMULA_TRUE = 1
const FORMULA_EPSILON = 2

class BudgetExceededError extends Error {
  readonly reason: OutOfFragmentReason
  constructor (reason: OutOfFragmentReason, detail: string) {
    super(detail)
    this.reason = reason
  }
}

class FormulaManager {
  readonly formulas: Formula[] = [
    { kind: 'false', size: 1 },
    { kind: 'true', size: 1 },
    { kind: 'seq', items: [], size: 1 },
  ]

  private readonly internMap = new Map<string, number>([
    ['F', FORMULA_FALSE],
    ['T', FORMULA_TRUE],
    ['Q:', FORMULA_EPSILON],
  ])

  private readonly nodes: readonly CompiledNode[]
  private readonly maxFormulaNodes: number

  constructor (nodes: readonly CompiledNode[], maxFormulaNodes: number) {
    this.nodes = nodes
    this.maxFormulaNodes = maxFormulaNodes
  }

  private intern (key: string, formula: Formula): number {
    const existing = this.internMap.get(key)
    if (existing !== undefined) {
      return existing
    }
    if (formula.size > this.maxFormulaNodes) {
      throw new BudgetExceededError(
        'formula-complexity-exceeded',
        `Derivative formula node count ${formula.size} exceeds maxFormulaNodes=${this.maxFormulaNodes}`
      )
    }
    const id = this.formulas.length
    this.formulas.push(formula)
    this.internMap.set(key, id)
    return id
  }

  mkSeq (rawItems: readonly number[]): number {
    const flat: number[] = []
    const pushItem = (id: number): boolean => {
      if (id === NODE_EMPTY) return false
      if (id === NODE_EPSILON) return true
      const node = this.nodes[id]
      if (node.kind === 'seq') {
        for (const sub of node.items) {
          if (!pushItem(sub)) return false
        }
        return true
      }
      if (id === NODE_SIGMA_STAR && flat.length > 0 && flat[flat.length - 1] === NODE_SIGMA_STAR) {
        return true
      }
      flat.push(id)
      return true
    }

    for (const item of rawItems) {
      if (!pushItem(item)) {
        return FORMULA_FALSE
      }
    }

    if (flat.length === 0) {
      return FORMULA_EPSILON
    }
    if (flat.length === 1) {
      if (flat[0] === NODE_SIGMA_STAR) return FORMULA_TRUE
      if (flat[0] === NODE_END_ANCHOR) return FORMULA_EPSILON
    }
    if (flat.length === 2 && flat[0] === NODE_END_ANCHOR && flat[1] === NODE_SIGMA_STAR) {
      return FORMULA_EPSILON
    }
    if (flat.length > this.maxFormulaNodes * 2) {
      throw new BudgetExceededError(
        'formula-complexity-exceeded',
        `Continuation sequence length ${flat.length} exceeds limit ${this.maxFormulaNodes * 2}`
      )
    }
    const key = `Q:${flat.join(',')}`
    return this.intern(key, { kind: 'seq', items: flat, size: 1 })
  }

  // Negation Normal Form (NNF): push Not through And/Or via De Morgan so
  // complementary pairs and unit resolution fire uniformly.
  mkNot (fid: number): number {
    if (fid === FORMULA_FALSE) return FORMULA_TRUE
    if (fid === FORMULA_TRUE) return FORMULA_FALSE
    const f = this.formulas[fid]
    if (f.kind === 'not') {
      return f.child
    }
    if (f.kind === 'and') {
      return this.mkOr(f.children.map((c) => this.mkNot(c)))
    }
    if (f.kind === 'or') {
      return this.mkAnd(f.children.map((c) => this.mkNot(c)))
    }
    const key = `!:${fid}`
    return this.intern(key, { kind: 'not', child: fid, size: 1 + f.size })
  }

  private complementOf (fid: number): number | null {
    const f = this.formulas[fid]
    if (f.kind === 'not') {
      return f.child
    }
    const existingNeg = this.internMap.get(`!:${fid}`)
    return existingNeg !== undefined ? existingNeg : null
  }

  mkAnd (rawChildren: readonly number[]): number {
    const flatSet = new Set<number>()
    const stack: number[] = []
    for (let i = rawChildren.length - 1; i >= 0; i--) {
      stack.push(rawChildren[i])
    }

    while (stack.length > 0) {
      const cid = stack.pop()!
      if (cid === FORMULA_FALSE) return FORMULA_FALSE
      if (cid === FORMULA_TRUE) continue
      const c = this.formulas[cid]
      if (c.kind === 'and') {
        for (let i = c.children.length - 1; i >= 0; i--) {
          stack.push(c.children[i])
        }
      } else {
        flatSet.add(cid)
      }
    }

    if (flatSet.size === 0) return FORMULA_TRUE
    if (flatSet.size === 1) {
      for (const only of flatSet) return only
    }

    // Check direct complementary pairs (x ∧ ¬x = False)
    for (const cid of flatSet) {
      const comp = this.complementOf(cid)
      if (comp !== null && flatSet.has(comp)) {
        return FORMULA_FALSE
      }
    }

    // Absorption & unit resolution on Or clauses:
    //   x ∧ (x ∨ y) = x
    //   ¬x ∧ (x ∨ y) = ¬x ∧ y
    const literals = new Set<number>()
    const negLiterals = new Set<number>()
    for (const cid of flatSet) {
      const f = this.formulas[cid]
      if (f.kind !== 'or') {
        literals.add(cid)
        const comp = this.complementOf(cid)
        if (comp !== null) {
          negLiterals.add(comp)
        }
      }
    }

    let changed = false
    const reduced: number[] = []
    for (const cid of flatSet) {
      const f = this.formulas[cid]
      if (f.kind === 'or') {
        let absorbed = false
        let trimmed = false
        const kept: number[] = []
        for (const sub of f.children) {
          if (literals.has(sub)) {
            absorbed = true
            break
          }
          if (negLiterals.has(sub)) {
            trimmed = true
          } else {
            kept.push(sub)
          }
        }
        if (absorbed) {
          changed = true
          continue
        }
        if (trimmed) {
          changed = true
          if (kept.length === 0) return FORMULA_FALSE
          reduced.push(kept.length === 1 ? kept[0] : this.mkOr(kept))
          continue
        }
      }
      reduced.push(cid)
    }

    if (changed) {
      return this.mkAnd(reduced)
    }

    reduced.sort((a, b) => a - b)
    if (reduced.length === 0) return FORMULA_TRUE
    if (reduced.length === 1) return reduced[0]

    let size = 1
    for (const cid of reduced) {
      size += this.formulas[cid].size
      if (size > this.maxFormulaNodes) {
        throw new BudgetExceededError(
          'formula-complexity-exceeded',
          `And formula node count exceeds maxFormulaNodes=${this.maxFormulaNodes}`
        )
      }
    }
    return this.intern(`&:${reduced.join(',')}`, { kind: 'and', children: reduced, size })
  }

  mkOr (rawChildren: readonly number[]): number {
    const flatSet = new Set<number>()
    const stack: number[] = []
    for (let i = rawChildren.length - 1; i >= 0; i--) {
      stack.push(rawChildren[i])
    }

    while (stack.length > 0) {
      const cid = stack.pop()!
      if (cid === FORMULA_TRUE) return FORMULA_TRUE
      if (cid === FORMULA_FALSE) continue
      const c = this.formulas[cid]
      if (c.kind === 'or') {
        for (let i = c.children.length - 1; i >= 0; i--) {
          stack.push(c.children[i])
        }
      } else {
        flatSet.add(cid)
      }
    }

    if (flatSet.size === 0) return FORMULA_FALSE
    if (flatSet.size === 1) {
      for (const only of flatSet) return only
    }

    // Check direct complementary pairs (x ∨ ¬x = True)
    for (const cid of flatSet) {
      const comp = this.complementOf(cid)
      if (comp !== null && flatSet.has(comp)) {
        return FORMULA_TRUE
      }
    }

    // Absorption & dual unit resolution on And clauses:
    //   x ∨ (x ∧ y) = x
    //   ¬x ∨ (x ∧ y) = ¬x ∨ y
    const literals = new Set<number>()
    const negLiterals = new Set<number>()
    for (const cid of flatSet) {
      const f = this.formulas[cid]
      if (f.kind !== 'and') {
        literals.add(cid)
        const comp = this.complementOf(cid)
        if (comp !== null) {
          negLiterals.add(comp)
        }
      }
    }

    let changed = false
    const reduced: number[] = []
    for (const cid of flatSet) {
      const f = this.formulas[cid]
      if (f.kind === 'and') {
        let absorbed = false
        let trimmed = false
        const kept: number[] = []
        for (const sub of f.children) {
          if (literals.has(sub)) {
            absorbed = true
            break
          }
          if (negLiterals.has(sub)) {
            trimmed = true
          } else {
            kept.push(sub)
          }
        }
        if (absorbed) {
          changed = true
          continue
        }
        if (trimmed) {
          changed = true
          if (kept.length === 0) return FORMULA_TRUE
          reduced.push(kept.length === 1 ? kept[0] : this.mkAnd(kept))
          continue
        }
      }
      reduced.push(cid)
    }

    if (changed) {
      return this.mkOr(reduced)
    }

    reduced.sort((a, b) => a - b)
    if (reduced.length === 0) return FORMULA_FALSE
    if (reduced.length === 1) return reduced[0]

    let size = 1
    for (const cid of reduced) {
      size += this.formulas[cid].size
      if (size > this.maxFormulaNodes) {
        throw new BudgetExceededError(
          'formula-complexity-exceeded',
          `Or formula node count exceeds maxFormulaNodes=${this.maxFormulaNodes}`
        )
      }
    }
    return this.intern(`|:${reduced.join(',')}`, { kind: 'or', children: reduced, size })
  }
}

class DerivativeEngine {
  private readonly nodes: readonly CompiledNode[]
  private readonly fm: FormulaManager
  private readonly maxDerivativeSteps: number
  private derivativeSteps = 0
  private readonly nullCacheTrue = new Map<number, boolean>()
  private readonly nullCacheFalse = new Map<number, boolean>()
  private readonly nullNodeCacheTrue = new Map<number, boolean>()
  private readonly nullNodeCacheFalse = new Map<number, boolean>()
  private readonly derivCache = new Map<string, number>()
  private readonly derivSeqCache = new Map<string, number>()

  constructor (
    nodes: readonly CompiledNode[],
    fm: FormulaManager,
    maxDerivativeSteps: number
  ) {
    this.nodes = nodes
    this.fm = fm
    this.maxDerivativeSteps = maxDerivativeSteps
  }

  private chargeStep (): void {
    this.derivativeSteps++
    if (this.derivativeSteps > this.maxDerivativeSteps) {
      throw new BudgetExceededError(
        'formula-complexity-exceeded',
        `Derivative evaluation exceeded maxDerivativeSteps=${this.maxDerivativeSteps}`
      )
    }
  }

  nullableEnd (fid: number, atStart: boolean): boolean {
    const cache = atStart ? this.nullCacheTrue : this.nullCacheFalse
    const cached = cache.get(fid)
    if (cached !== undefined) {
      return cached
    }
    const f = this.fm.formulas[fid]
    let res: boolean
    switch (f.kind) {
      case 'false':
        res = false
        break
      case 'true':
        res = true
        break
      case 'not':
        res = !this.nullableEnd(f.child, atStart)
        break
      case 'and':
        res = f.children.every((c) => this.nullableEnd(c, atStart))
        break
      case 'or':
        res = f.children.some((c) => this.nullableEnd(c, atStart))
        break
      case 'seq':
        res = this.nullableSeq(f.items, 0, atStart)
        break
    }
    cache.set(fid, res)
    return res
  }

  private nullableNode (nodeId: number, atStart: boolean): boolean {
    const cache = atStart ? this.nullNodeCacheTrue : this.nullNodeCacheFalse
    const cached = cache.get(nodeId)
    if (cached !== undefined) {
      return cached
    }
    const node = this.nodes[nodeId]
    let res: boolean
    switch (node.kind) {
      case 'empty':
      case 'charset':
      case 'sigma-char':
        res = false
        break
      case 'epsilon':
      case 'sigma-star':
      case 'star':
      case 'end-anchor':
        res = true
        break
      case 'start-anchor':
        res = atStart
        break
      case 'seq':
        res = this.nullableSeq(node.items, 0, atStart)
        break
      case 'alt':
        res = node.branches.some((b) => this.nullableNode(b, atStart))
        break
      case 'pos-lookahead':
        res = this.nullableNode(node.inner, atStart)
        break
      case 'neg-lookahead':
        res = !this.nullableNode(node.inner, atStart)
        break
    }
    cache.set(nodeId, res)
    return res
  }

  private nullableSeq (items: readonly number[], index: number, atStart: boolean): boolean {
    for (let i = index; i < items.length; i++) {
      if (!this.nullableNode(items[i], atStart)) {
        return false
      }
    }
    return true
  }

  derivative (fid: number, minterm: number, atStart: boolean): number {
    const key = `${fid}:${minterm}:${atStart ? 1 : 0}`
    const cached = this.derivCache.get(key)
    if (cached !== undefined) {
      return cached
    }
    const res = this.derivFormula(fid, minterm, atStart, new Set<string>())
    this.derivCache.set(key, res)
    return res
  }

  private derivFormula (
    fid: number,
    minterm: number,
    atStart: boolean,
    visitedStars: Set<string>
  ): number {
    this.chargeStep()
    const f = this.fm.formulas[fid]
    switch (f.kind) {
      case 'false':
        return FORMULA_FALSE
      case 'true':
        return FORMULA_TRUE
      case 'not':
        return this.fm.mkNot(this.derivFormula(f.child, minterm, atStart, visitedStars))
      case 'and': {
        const parts: number[] = []
        for (const c of f.children) {
          const dc = this.derivFormula(c, minterm, atStart, visitedStars)
          if (dc === FORMULA_FALSE) return FORMULA_FALSE
          parts.push(dc)
        }
        return this.fm.mkAnd(parts)
      }
      case 'or': {
        const parts: number[] = []
        for (const c of f.children) {
          const dc = this.derivFormula(c, minterm, atStart, visitedStars)
          if (dc === FORMULA_TRUE) return FORMULA_TRUE
          parts.push(dc)
        }
        return this.fm.mkOr(parts)
      }
      case 'seq':
        return this.derivSeq(f.items, minterm, atStart, visitedStars)
    }
  }

  private derivSeq (
    items: readonly number[],
    minterm: number,
    atStart: boolean,
    visitedStars: Set<string>
  ): number {
    this.chargeStep()
    if (items.length === 0) {
      return FORMULA_FALSE
    }
    let cacheKey: string | null = null
    if (visitedStars.size === 0) {
      cacheKey = `${minterm}:${atStart ? 1 : 0}:${items.join(',')}`
      const cached = this.derivSeqCache.get(cacheKey)
      if (cached !== undefined) {
        return cached
      }
    }

    const res = this.derivSeqUncached(items, minterm, atStart, visitedStars)
    if (cacheKey !== null) {
      this.derivSeqCache.set(cacheKey, res)
    }
    return res
  }

  private derivSeqUncached (
    items: readonly number[],
    minterm: number,
    atStart: boolean,
    visitedStars: Set<string>
  ): number {
    const headId = items[0]
    const rest = items.slice(1)
    const head = this.nodes[headId]

    switch (head.kind) {
      case 'empty':
      case 'end-anchor':
        return FORMULA_FALSE
      case 'epsilon':
        return this.derivSeq(rest, minterm, atStart, visitedStars)
      case 'sigma-char':
        return this.fm.mkSeq(rest)
      case 'charset':
        return head.mask[minterm] === 1 ? this.fm.mkSeq(rest) : FORMULA_FALSE
      case 'start-anchor':
        return atStart ? this.derivSeq(rest, minterm, atStart, visitedStars) : FORMULA_FALSE
      case 'seq':
        return this.derivSeq([...head.items, ...rest], minterm, atStart, visitedStars)
      case 'alt': {
        const branches: number[] = []
        for (const b of head.branches) {
          const db = this.derivSeq([b, ...rest], minterm, atStart, visitedStars)
          if (db === FORMULA_TRUE) return FORMULA_TRUE
          branches.push(db)
        }
        return this.fm.mkOr(branches)
      }
      case 'sigma-star': {
        const exit = this.derivSeq(rest, minterm, atStart, visitedStars)
        if (exit === FORMULA_TRUE) return FORMULA_TRUE
        const stay = this.fm.mkSeq(items)
        return this.fm.mkOr([exit, stay])
      }
      case 'star': {
        // Call-stack-scoped cycle guard for nullable stars (zero-width loops
        // only add constraints, never new strings).
        const starKey = items.join(',')
        if (visitedStars.has(starKey)) {
          return FORMULA_FALSE
        }
        visitedStars.add(starKey)
        try {
          const exit = this.derivSeq(rest, minterm, atStart, visitedStars)
          if (exit === FORMULA_TRUE) return FORMULA_TRUE
          const enter = this.derivSeq([head.body, headId, ...rest], minterm, atStart, visitedStars)
          return this.fm.mkOr([exit, enter])
        } finally {
          visitedStars.delete(starKey)
        }
      }
      case 'pos-lookahead': {
        const laFormula = this.fm.mkSeq([head.inner, NODE_SIGMA_STAR])
        const laDeriv = this.derivative(laFormula, minterm, atStart)
        if (laDeriv === FORMULA_FALSE) return FORMULA_FALSE
        const restDeriv = this.derivSeq(rest, minterm, atStart, visitedStars)
        return this.fm.mkAnd([laDeriv, restDeriv])
      }
      case 'neg-lookahead': {
        const restDeriv = this.derivSeq(rest, minterm, atStart, visitedStars)
        if (restDeriv === FORMULA_FALSE) return FORMULA_FALSE
        const laFormula = this.fm.mkSeq([head.inner, NODE_SIGMA_STAR])
        const laDeriv = this.derivative(laFormula, minterm, atStart)
        return this.fm.mkAnd([this.fm.mkNot(laDeriv), restDeriv])
      }
    }
  }
}

export function compileAstToDfa (
  ast: RegexAstNode,
  partition: MintermPartition,
  budget: DfaBudget = {}
): DfaCompileResult {
  const maxDfaStates = budget.maxDfaStates ?? DEFAULT_MAX_DFA_STATES
  const maxFormulaNodes = budget.maxFormulaNodes ?? DEFAULT_MAX_FORMULA_NODES
  const maxDerivativeSteps = budget.maxDerivativeSteps ?? DEFAULT_MAX_DERIVATIVE_STEPS
  const numMinterms = partition.minterms.length

  try {
    const interner = new NodeInterner(partition, Math.max(maxFormulaNodes * 2, 1024))
    const rootNodeId = interner.compile(ast)
    const fm = new FormulaManager(interner.nodes, maxFormulaNodes)
    const startFormula = fm.mkSeq([rootNodeId])
    const engine = new DerivativeEngine(interner.nodes, fm, maxDerivativeSteps)

    const stateMap = new Map<string, number>()
    const queue: Array<{ readonly stateId: number; readonly fid: number; readonly atStart: boolean }> = []
    const acceptList: number[] = []
    const transList: number[] = []

    const getOrCreate = (fid: number, atStart: boolean): number => {
      const key = `${atStart ? 1 : 0}:${fid}`
      const existing = stateMap.get(key)
      if (existing !== undefined) {
        return existing
      }
      const stateId = acceptList.length
      if (stateId >= maxDfaStates) {
        throw new BudgetExceededError(
          'state-limit-exceeded',
          `Symbolic DFA exceeded maxDfaStates=${maxDfaStates} during derivative determinization`
        )
      }
      stateMap.set(key, stateId)
      acceptList.push(engine.nullableEnd(fid, atStart) ? 1 : 0)
      for (let m = 0; m < numMinterms; m++) {
        transList.push(-1)
      }
      queue.push({ stateId, fid, atStart })
      return stateId
    }

    const startState = getOrCreate(startFormula, true)

    for (let head = 0; head < queue.length; head++) {
      const { stateId, fid, atStart } = queue[head]
      const base = stateId * numMinterms
      for (let m = 0; m < numMinterms; m++) {
        const nextFid = engine.derivative(fid, m, atStart)
        const nextState = getOrCreate(nextFid, false)
        transList[base + m] = nextState
      }
    }

    const rawDfa: SymbolicDfa = {
      numMinterms,
      startState,
      numStates: acceptList.length,
      accept: Uint8Array.from(acceptList),
      transitions: Int32Array.from(transList),
    }

    return {
      ok: true,
      dfa: dfaMinimize(rawDfa),
      rawStateCount: acceptList.length,
      formulaCount: fm.formulas.length,
    }
  } catch (err) {
    if (err instanceof BudgetExceededError) {
      return {
        ok: false,
        reason: err.reason,
        detail: err.message,
      }
    }
    throw err
  }
}

export function compileRegexToDfa (
  parsed: ParseResult,
  partition: MintermPartition,
  budget: DfaBudget = {}
): DfaCompileResult {
  if (!parsed.ok) {
    return {
      ok: false,
      reason: parsed.reason,
      detail: parsed.detail,
    }
  }
  return compileAstToDfa(parsed.ast, partition, budget)
}

export function dfaAccepts (
  dfa: SymbolicDfa,
  partition: MintermPartition,
  input: string
): boolean {
  let state = dfa.startState
  const mCount = dfa.numMinterms
  for (let i = 0; i < input.length; i++) {
    const m = partition.codeUnitToMinterm(input.charCodeAt(i))
    if (m < 0) {
      return false
    }
    state = dfa.transitions[state * mCount + m]
  }
  return dfa.accept[state] === 1
}

export function dfaEmpty (numMinterms: number): SymbolicDfa {
  return {
    numMinterms,
    startState: 0,
    numStates: 1,
    accept: new Uint8Array([0]),
    transitions: new Int32Array(numMinterms).fill(0),
  }
}

export function dfaAll (numMinterms: number): SymbolicDfa {
  return {
    numMinterms,
    startState: 0,
    numStates: 1,
    accept: new Uint8Array([1]),
    transitions: new Int32Array(numMinterms).fill(0),
  }
}

export function dfaEpsilon (numMinterms: number): SymbolicDfa {
  const transitions = new Int32Array(2 * numMinterms).fill(1)
  return {
    numMinterms,
    startState: 0,
    numStates: 2,
    accept: new Uint8Array([1, 0]),
    transitions,
  }
}

export function dfaCharMinterms (
  numMinterms: number,
  matchingMinterms: ReadonlyArray<number>
): SymbolicDfa {
  if (matchingMinterms.length === 0) {
    return dfaEmpty(numMinterms)
  }
  // 0: start (reject), 1: accept, 2: dead (reject)
  const transitions = new Int32Array(3 * numMinterms).fill(2)
  for (const m of matchingMinterms) {
    transitions[m] = 1
  }
  return {
    numMinterms,
    startState: 0,
    numStates: 3,
    accept: new Uint8Array([0, 1, 0]),
    transitions,
  }
}

function assertSingletonMinterm (
  partition: MintermPartition,
  mintermId: number,
  codeUnit: number,
  context: string
): void {
  const mt = partition.minterms[mintermId]
  if (
    !mt ||
    mt.intervals.length !== 1 ||
    mt.intervals[0][0] !== codeUnit ||
    mt.intervals[0][1] !== codeUnit
  ) {
    const hex = codeUnit.toString(16).toUpperCase().padStart(4, '0')
    throw new Error(
      `${context}: minterm partition is not congruent for U+${hex} ` +
      `(include singleChar(0x${hex}) in partitionMinterms charSets)`
    )
  }
}

export function dfaLiteral (
  partition: MintermPartition,
  text: string,
  maxDfaStates: number = DEFAULT_MAX_DFA_STATES
): DfaOpResult {
  const mCount = partition.minterms.length
  if (text.length === 0) {
    return { ok: true, dfa: dfaEpsilon(mCount) }
  }
  const mintermIds: number[] = new Array(text.length)
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i)
    const m = partition.codeUnitToMinterm(code)
    if (m < 0) {
      // Character outside alphabet -> literal is not in Σ* -> empty language
      return { ok: true, dfa: dfaEmpty(mCount) }
    }
    assertSingletonMinterm(partition, m, code, 'dfaLiteral')
    mintermIds[i] = m
  }
  const numStates = text.length + 2 // 0..len (match progress), len+1 = dead
  if (numStates > maxDfaStates) {
    return {
      ok: false,
      reason: 'state-limit-exceeded',
      detail: `Literal DFA of length ${text.length} requires ${numStates} states > maxDfaStates=${maxDfaStates}`,
    }
  }
  const dead = text.length + 1
  const accept = new Uint8Array(numStates)
  accept[text.length] = 1
  const transitions = new Int32Array(numStates * mCount).fill(dead)
  for (let i = 0; i < text.length; i++) {
    transitions[i * mCount + mintermIds[i]] = i + 1
  }
  return {
    ok: true,
    dfa: {
      numMinterms: mCount,
      startState: 0,
      numStates,
      accept,
      transitions,
    },
  }
}

export function dfaComplement (dfa: SymbolicDfa): SymbolicDfa {
  const accept = new Uint8Array(dfa.numStates)
  for (let i = 0; i < dfa.numStates; i++) {
    accept[i] = dfa.accept[i] === 1 ? 0 : 1
  }
  return {
    numMinterms: dfa.numMinterms,
    startState: dfa.startState,
    numStates: dfa.numStates,
    accept,
    transitions: dfa.transitions,
  }
}

function dfaProduct (
  dfaA: SymbolicDfa,
  dfaB: SymbolicDfa,
  combineAccept: (a: boolean, b: boolean) => boolean,
  maxDfaStates: number = DEFAULT_MAX_DFA_STATES
): DfaOpResult {
  const mCount = dfaA.numMinterms
  if (mCount !== dfaB.numMinterms) {
    throw new Error('Cannot combine DFAs built over different minterm partitions')
  }

  const numB = dfaB.numStates
  const visited = new Map<number, number>()
  const queueA: number[] = []
  const queueB: number[] = []
  const acceptList: number[] = []
  const transList: number[] = []

  const getOrCreate = (qA: number, qB: number): number => {
    const key = qA * numB + qB
    const existing = visited.get(key)
    if (existing !== undefined) {
      return existing
    }
    const id = acceptList.length
    if (id >= maxDfaStates) {
      return -1
    }
    visited.set(key, id)
    acceptList.push(combineAccept(dfaA.accept[qA] === 1, dfaB.accept[qB] === 1) ? 1 : 0)
    queueA.push(qA)
    queueB.push(qB)
    for (let m = 0; m < mCount; m++) {
      transList.push(-1)
    }
    return id
  }

  const startState = getOrCreate(dfaA.startState, dfaB.startState)
  if (startState < 0) {
    return {
      ok: false,
      reason: 'state-limit-exceeded',
      detail: `DFA product exceeded maxDfaStates=${maxDfaStates}`,
    }
  }

  for (let head = 0; head < queueA.length; head++) {
    const qA = queueA[head]
    const qB = queueB[head]
    const baseA = qA * mCount
    const baseB = qB * mCount
    const baseOut = head * mCount
    for (let m = 0; m < mCount; m++) {
      const nextId = getOrCreate(dfaA.transitions[baseA + m], dfaB.transitions[baseB + m])
      if (nextId < 0) {
        return {
          ok: false,
          reason: 'state-limit-exceeded',
          detail: `DFA product exceeded maxDfaStates=${maxDfaStates}`,
        }
      }
      transList[baseOut + m] = nextId
    }
  }

  return {
    ok: true,
    dfa: dfaMinimize({
      numMinterms: mCount,
      startState,
      numStates: acceptList.length,
      accept: Uint8Array.from(acceptList),
      transitions: Int32Array.from(transList),
    }),
  }
}

export function dfaUnion (
  dfaA: SymbolicDfa,
  dfaB: SymbolicDfa,
  maxDfaStates: number = DEFAULT_MAX_DFA_STATES
): DfaOpResult {
  return dfaProduct(dfaA, dfaB, (a, b) => a || b, maxDfaStates)
}

export function dfaIntersect (
  dfaA: SymbolicDfa,
  dfaB: SymbolicDfa,
  maxDfaStates: number = DEFAULT_MAX_DFA_STATES
): DfaOpResult {
  return dfaProduct(dfaA, dfaB, (a, b) => a && b, maxDfaStates)
}

export function dfaDifference (
  dfaA: SymbolicDfa,
  dfaB: SymbolicDfa,
  maxDfaStates: number = DEFAULT_MAX_DFA_STATES
): DfaOpResult {
  return dfaProduct(dfaA, dfaB, (a, b) => a && !b, maxDfaStates)
}

/**
 * Exact subset construction for concatenation L(A) · L(B).
 */
export function dfaConcat (
  dfaA: SymbolicDfa,
  dfaB: SymbolicDfa,
  maxDfaStates: number = DEFAULT_MAX_DFA_STATES
): DfaOpResult {
  const mCount = dfaA.numMinterms
  if (mCount !== dfaB.numMinterms) {
    throw new Error('Cannot concatenate DFAs built over different minterm partitions')
  }

  const visited = new Map<string, number>()
  const queueQA: number[] = []
  const queueBSet: number[][] = []
  const acceptList: number[] = []
  const transList: number[] = []

  const getOrCreate = (qA: number, bSet: number[]): number => {
    const key = `${qA}|${bSet.join(',')}`
    const existing = visited.get(key)
    if (existing !== undefined) {
      return existing
    }
    const id = acceptList.length
    if (id >= maxDfaStates) {
      return -1
    }
    visited.set(key, id)
    let isAcc = false
    for (const qB of bSet) {
      if (dfaB.accept[qB] === 1) {
        isAcc = true
        break
      }
    }
    acceptList.push(isAcc ? 1 : 0)
    queueQA.push(qA)
    queueBSet.push(bSet)
    for (let m = 0; m < mCount; m++) {
      transList.push(-1)
    }
    return id
  }

  const initB = dfaA.accept[dfaA.startState] === 1 ? [dfaB.startState] : []
  const startState = getOrCreate(dfaA.startState, initB)
  if (startState < 0) {
    return {
      ok: false,
      reason: 'state-limit-exceeded',
      detail: `DFA concat exceeded maxDfaStates=${maxDfaStates}`,
    }
  }

  for (let head = 0; head < queueQA.length; head++) {
    const qA = queueQA[head]
    const bSet = queueBSet[head]
    const baseA = qA * mCount
    const baseOut = head * mCount

    for (let m = 0; m < mCount; m++) {
      const nextQA = dfaA.transitions[baseA + m]
      const nextBSet = new Set<number>()
      for (const qB of bSet) {
        nextBSet.add(dfaB.transitions[qB * mCount + m])
      }
      if (dfaA.accept[nextQA] === 1) {
        nextBSet.add(dfaB.startState)
      }
      const sortedB = Array.from(nextBSet).sort((x, y) => x - y)
      const nextId = getOrCreate(nextQA, sortedB)
      if (nextId < 0) {
        return {
          ok: false,
          reason: 'state-limit-exceeded',
          detail: `DFA concat exceeded maxDfaStates=${maxDfaStates}`,
        }
      }
      transList[baseOut + m] = nextId
    }
  }

  return {
    ok: true,
    dfa: dfaMinimize({
      numMinterms: mCount,
      startState,
      numStates: acceptList.length,
      accept: Uint8Array.from(acceptList),
      transitions: Int32Array.from(transList),
    }),
  }
}

/**
 * Exact subset construction for Kleene star L(A)*.
 */
export function dfaStar (
  dfaA: SymbolicDfa,
  maxDfaStates: number = DEFAULT_MAX_DFA_STATES
): DfaOpResult {
  const mCount = dfaA.numMinterms
  const visited = new Map<string, number>()
  const queueSets: number[][] = []
  const acceptList: number[] = []
  const transList: number[] = []

  const getOrCreate = (isInitEmpty: boolean, states: number[]): number => {
    const key = `${isInitEmpty ? 'I' : 'S'}:${states.join(',')}`
    const existing = visited.get(key)
    if (existing !== undefined) {
      return existing
    }
    const id = acceptList.length
    if (id >= maxDfaStates) {
      return -1
    }
    visited.set(key, id)
    let isAcc = isInitEmpty
    if (!isAcc) {
      for (const q of states) {
        if (dfaA.accept[q] === 1) {
          isAcc = true
          break
        }
      }
    }
    acceptList.push(isAcc ? 1 : 0)
    queueSets.push(states)
    for (let m = 0; m < mCount; m++) {
      transList.push(-1)
    }
    return id
  }

  const startState = getOrCreate(true, [dfaA.startState])
  if (startState < 0) {
    return {
      ok: false,
      reason: 'state-limit-exceeded',
      detail: `DFA star exceeded maxDfaStates=${maxDfaStates}`,
    }
  }

  for (let head = 0; head < queueSets.length; head++) {
    const curSet = queueSets[head]
    const baseOut = head * mCount
    for (let m = 0; m < mCount; m++) {
      const nextSet = new Set<number>()
      let hitsAccept = false
      for (const q of curSet) {
        const nq = dfaA.transitions[q * mCount + m]
        nextSet.add(nq)
        if (dfaA.accept[nq] === 1) {
          hitsAccept = true
        }
      }
      if (hitsAccept) {
        nextSet.add(dfaA.startState)
      }
      const sorted = Array.from(nextSet).sort((x, y) => x - y)
      const nextId = getOrCreate(false, sorted)
      if (nextId < 0) {
        return {
          ok: false,
          reason: 'state-limit-exceeded',
          detail: `DFA star exceeded maxDfaStates=${maxDfaStates}`,
        }
      }
      transList[baseOut + m] = nextId
    }
  }

  return {
    ok: true,
    dfa: dfaMinimize({
      numMinterms: mCount,
      startState,
      numStates: acceptList.length,
      accept: Uint8Array.from(acceptList),
      transitions: Int32Array.from(transList),
    }),
  }
}

export function dfaPlus (
  dfaA: SymbolicDfa,
  maxDfaStates: number = DEFAULT_MAX_DFA_STATES
): DfaOpResult {
  const starRes = dfaStar(dfaA, maxDfaStates)
  if (!starRes.ok) return starRes
  return dfaConcat(dfaA, starRes.dfa, maxDfaStates)
}

/**
 * Moore partition-refinement DFA minimization with canonical reachable-order
 * state numbering (startState = 0).
 */
export function dfaMinimize (dfa: SymbolicDfa): SymbolicDfa {
  const mCount = dfa.numMinterms
  if (dfa.numStates <= 1) {
    return dfa
  }

  // 1. Reachable states in BFS order
  const oldToReach = new Int32Array(dfa.numStates).fill(-1)
  const reachToOld: number[] = []
  oldToReach[dfa.startState] = 0
  reachToOld.push(dfa.startState)

  for (let head = 0; head < reachToOld.length; head++) {
    const q = reachToOld[head]
    const base = q * mCount
    for (let m = 0; m < mCount; m++) {
      const nq = dfa.transitions[base + m]
      if (oldToReach[nq] === -1) {
        oldToReach[nq] = reachToOld.length
        reachToOld.push(nq)
      }
    }
  }

  const n = reachToOld.length
  const rAccept = new Uint8Array(n)
  const rTrans = new Int32Array(n * mCount)
  let accCount = 0
  for (let i = 0; i < n; i++) {
    const oldQ = reachToOld[i]
    rAccept[i] = dfa.accept[oldQ]
    accCount += rAccept[i]
    const oldBase = oldQ * mCount
    const newBase = i * mCount
    for (let m = 0; m < mCount; m++) {
      rTrans[newBase + m] = oldToReach[dfa.transitions[oldBase + m]]
    }
  }

  if (accCount === 0) return dfaEmpty(mCount)
  if (accCount === n) return dfaAll(mCount)

  // 2. Moore partition refinement
  let group = new Int32Array(n)
  for (let i = 0; i < n; i++) {
    group[i] = rAccept[i]
  }
  let numGroups = 2

  while (true) {
    const sigToGroup = new Map<string, number>()
    const nextGroup = new Int32Array(n)
    let nextNumGroups = 0

    for (let i = 0; i < n; i++) {
      let sig = String(group[i])
      const base = i * mCount
      for (let m = 0; m < mCount; m++) {
        sig += `,${group[rTrans[base + m]]}`
      }
      let g = sigToGroup.get(sig)
      if (g === undefined) {
        g = nextNumGroups++
        sigToGroup.set(sig, g)
      }
      nextGroup[i] = g
    }

    group = nextGroup
    if (nextNumGroups === numGroups) {
      break
    }
    numGroups = nextNumGroups
  }

  // 3. Re-index groups so startState (reachable state 0) gets group 0
  const startGroup = group[0]
  const remap = new Int32Array(numGroups)
  for (let g = 0; g < numGroups; g++) {
    remap[g] = g
  }
  remap[startGroup] = 0
  remap[0] = startGroup

  const repState = new Int32Array(numGroups).fill(-1)
  for (let i = 0; i < n; i++) {
    const ng = remap[group[i]]
    if (repState[ng] === -1) {
      repState[ng] = i
    }
  }

  const minAccept = new Uint8Array(numGroups)
  const minTrans = new Int32Array(numGroups * mCount)
  for (let g = 0; g < numGroups; g++) {
    const rep = repState[g]
    minAccept[g] = rAccept[rep]
    const repBase = rep * mCount
    const gBase = g * mCount
    for (let m = 0; m < mCount; m++) {
      minTrans[gBase + m] = remap[group[rTrans[repBase + m]]]
    }
  }

  return {
    numMinterms: mCount,
    startState: 0,
    numStates: numGroups,
    accept: minAccept,
    transitions: minTrans,
  }
}

/**
 * Returns the character sets required to ensure `partitionMinterms` is an
 * exact congruence for `buildDomainDfa(domain, partition)`.
 */
export function getDomainCharSets (domain: DomainName): readonly CharSet[] {
  switch (domain) {
    case 'normalized-posix-path':
      return [SLASH_CHARSET, DOT_CHARSET]
    case 'nonempty-segments':
      return [SLASH_CHARSET]
    case 'unrestricted-ascii':
      return []
  }
}

/**
 * Builds the exact Domain DFA `D` over `partition`:
 * - 'normalized-posix-path' (D_posix_norm): non-empty '/'-separated segments
 *   with no leading/trailing '/', no '//', and no '.' or '..' segments.
 * - 'nonempty-segments' (D_segments): non-empty '/'-separated segments
 *   (permits '.' and '..' segments).
 * - 'unrestricted-ascii' (D_ascii): all strings in Σ*.
 */
export function buildDomainDfa (
  domain: DomainName,
  partition: MintermPartition
): SymbolicDfa {
  const mCount = partition.minterms.length

  if (domain === 'unrestricted-ascii') {
    return dfaAll(mCount)
  }

  const slashMinterm = partition.codeUnitToMinterm(0x2f)
  const dotMinterm = partition.codeUnitToMinterm(0x2e)
  if (slashMinterm >= 0) {
    assertSingletonMinterm(partition, slashMinterm, 0x2f, 'buildDomainDfa')
  }

  if (domain === 'nonempty-segments') {
    // 0: start / after '/' (reject)
    // 1: in non-empty segment (accept)
    // 2: dead (reject)
    const transitions = new Int32Array(3 * mCount)
    for (let m = 0; m < mCount; m++) {
      const isSlash = m === slashMinterm
      transitions[0 * mCount + m] = isSlash ? 2 : 1
      transitions[1 * mCount + m] = isSlash ? 0 : 1
      transitions[2 * mCount + m] = 2
    }
    return {
      numMinterms: mCount,
      startState: 0,
      numStates: 3,
      accept: new Uint8Array([0, 1, 0]),
      transitions,
    }
  }

  if (dotMinterm >= 0) {
    assertSingletonMinterm(partition, dotMinterm, 0x2e, 'buildDomainDfa')
  }

  // 'normalized-posix-path' (D_posix_norm):
  // 0: start / after '/' (reject)
  // 1: segment is "." (reject)
  // 2: segment is ".." (reject)
  // 3: valid segment != "" / "." / ".." (accept)
  // 4: dead (reject)
  const transitions = new Int32Array(5 * mCount)
  for (let m = 0; m < mCount; m++) {
    const isSlash = m === slashMinterm
    const isDot = m === dotMinterm
    transitions[0 * mCount + m] = isSlash ? 4 : isDot ? 1 : 3
    transitions[1 * mCount + m] = isSlash ? 4 : isDot ? 2 : 3
    transitions[2 * mCount + m] = isSlash ? 4 : 3
    transitions[3 * mCount + m] = isSlash ? 0 : 3
    transitions[4 * mCount + m] = 4
  }
  return {
    numMinterms: mCount,
    startState: 0,
    numStates: 5,
    accept: new Uint8Array([0, 0, 0, 1, 0]),
    transitions,
  }
}
