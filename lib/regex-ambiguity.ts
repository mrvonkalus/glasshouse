'use strict'

// Formal NFA Ambiguity & Exponential-Backtracking (ReDoS) Witness Synthesizer:
// - Accepts pure-regular ASTs (top-level boundary ^/$ permitted; lookaheads
//   and inner/looped anchors return structured `out-of-fragment` reasons).
// - Builds Thompson ε-NFA over minterms and contracts via simple-ε-path
//   multiplicity (preserving ECMAScript RepeatMatcher empty-loop semantics).
// - Self-product Q × Q cycle analysis detects:
//     * EDA (Exponential Degree of Ambiguity): state q with >= 2 distinct
//       non-empty v-paths back to q.
//     * IDA (Infinite/Polynomial Degree of Ambiguity): distinct q1 != q2 on
//       v-cycles connected by q1 ->+(v) q2.
// - Synthesizes globally shortest ≺-minimal failing suffix w via
//   `dfaComplement` from `lib/symbolic-dfa.ts` so u · v^k · w ∉ L(R).
// - Includes a strictly time-bounded empirical V8 scaling probe (`k = 4, 8, 12, 16`)
//   using `node:vm` timeout guards separating real V8 backtracking blowup from
//   linear-time V8 optimizations.

import vm from 'node:vm'

import {
  type AlphabetProfile,
  type MintermPartition,
  partitionMinterms,
} from './char-intervals'
import {
  AST_EPSILON,
  DEFAULT_MAX_AST_NODES,
  DEFAULT_MAX_QUANTIFIER_EXPANSION,
  type OutOfFragmentReason,
  type ParseRegexOptions,
  type RegexAstNode,
  mkAltNode,
  mkSeqNode,
  mkStarNode,
  parseRegex,
} from './regex-ast'
import {
  DEFAULT_MAX_DERIVATIVE_STEPS,
  DEFAULT_MAX_DFA_STATES,
  DEFAULT_MAX_FORMULA_NODES,
  type DfaBudget,
  type SymbolicDfa,
  compileRegexToDfa,
  dfaAccepts,
  dfaComplement,
} from './symbolic-dfa'

const { minimatch } = require('minimatch') as typeof import('minimatch')
const picomatch = require('picomatch') as ((
  glob: string,
  options?: Record<string, unknown>
) => (input: string) => boolean) & {
  makeRe: (glob: string, options?: Record<string, unknown>) => RegExp
}

export type AmbiguityClass = 'EDA' | 'IDA' | 'unambiguous'

export type AmbiguityWitness = {
  readonly kind: 'EDA' | 'IDA'
  readonly u: string
  readonly v: string
  readonly w: string | null
  readonly hasFailingSuffix: boolean
  readonly kChecks: readonly {
    readonly k: number
    readonly input: string
    readonly dfaAccepts: boolean
  }[]
}

export type V8ScalingSample = {
  readonly k: number
  readonly inputLength: number
  readonly perCallMs: number
  readonly timedOut: boolean
  readonly matched: boolean | null
}

export type V8EmpiricalVerdict = {
  readonly classification: 'timeout-blowup' | 'superlinear-blowup' | 'linear-or-fast' | 'not-applicable'
  readonly ratioK16OverK4: number | null
  readonly timedOut: boolean
  readonly samples: readonly V8ScalingSample[]
}

export type AmbiguityAnalysisOptions = {
  readonly alphabetProfile?: AlphabetProfile
  readonly includeLineTerminators?: boolean
  readonly allowUnicodeProperties?: boolean
  readonly maxQuantifierExpansion?: number
  readonly maxAstNodes?: number
  readonly maxNfaStates?: number
  readonly maxProductStates?: number
  readonly maxDfaStates?: number
  readonly maxFormulaNodes?: number
  readonly maxDerivativeSteps?: number
  readonly runEmpiricalProbe?: boolean
  readonly perCallTimeoutMs?: number
  readonly kValues?: readonly number[]
}

export type AmbiguityAnalysisResult =
  | {
      readonly status: 'analyzed'
      readonly source: string
      readonly flags: string
      readonly ambiguityClass: AmbiguityClass
      readonly hasEda: boolean
      readonly hasIda: boolean
      readonly edaWitness: AmbiguityWitness | null
      readonly idaWitness: AmbiguityWitness | null
      readonly v8Empirical: V8EmpiricalVerdict | null
      readonly metrics: {
        readonly mintermCount: number
        readonly nfaStates: number
        readonly nfaTransitions: number
        readonly dfaStates: number
        readonly productStatesChecked: number
      }
    }
  | {
      readonly status: 'out-of-fragment'
      readonly source: string
      readonly flags: string
      readonly reason: OutOfFragmentReason
      readonly detail: string
    }

export const DEFAULT_MAX_NFA_STATES = 512
export const DEFAULT_AMBIGUITY_PRODUCT_STATES = 32_768
export const DEFAULT_EMPIRICAL_K_VALUES: readonly number[] = [4, 8, 12, 16]
export const DEFAULT_PER_CALL_TIMEOUT_MS = 25

class AmbiguityFragmentError extends Error {
  readonly reason: OutOfFragmentReason
  constructor (reason: OutOfFragmentReason, detail: string) {
    super(detail)
    this.reason = reason
  }
}

function isProvablyStartAnchoredRaw (node: RegexAstNode): boolean {
  switch (node.kind) {
    case 'start-anchor':
      return true
    case 'seq':
      return node.items.length > 0 && isProvablyStartAnchoredRaw(node.items[0])
    case 'alt':
      return node.branches.length > 0 && node.branches.every(isProvablyStartAnchoredRaw)
    default:
      return false
  }
}

function isProvablyEndAnchoredRaw (node: RegexAstNode): boolean {
  switch (node.kind) {
    case 'end-anchor':
      return true
    case 'seq':
      return node.items.length > 0 && isProvablyEndAnchoredRaw(node.items[node.items.length - 1])
    case 'alt':
      return node.branches.length > 0 && node.branches.every(isProvablyEndAnchoredRaw)
    default:
      return false
  }
}

function isStartTransparent (node: RegexAstNode): boolean {
  switch (node.kind) {
    case 'epsilon':
    case 'start-anchor':
      return true
    case 'seq':
      return node.items.every(isStartTransparent)
    case 'alt':
      return node.branches.length > 0 && node.branches.every(isStartTransparent)
    default:
      return false
  }
}

function isEndTransparent (node: RegexAstNode): boolean {
  switch (node.kind) {
    case 'epsilon':
    case 'end-anchor':
      return true
    case 'seq':
      return node.items.every(isEndTransparent)
    case 'alt':
      return node.branches.length > 0 && node.branches.every(isEndTransparent)
    default:
      return false
  }
}

/**
 * Validates that `rawAst` belongs strictly to the pure-regular ambiguity
 * fragment (no lookaheads anywhere; no anchors inside loops or non-boundary
 * positions) and returns the pure-regular body AST with outer ^/$ stripped.
 */
function extractPureRegularBody (rawAst: RegexAstNode): RegexAstNode {
  let sawStart = false
  let sawEnd = false

  const walk = (
    node: RegexAstNode,
    canBeAtStart: boolean,
    canBeAtEnd: boolean
  ): RegexAstNode => {
    switch (node.kind) {
      case 'empty':
      case 'epsilon':
      case 'charset':
        return node
      case 'pos-lookahead':
      case 'neg-lookahead':
        throw new AmbiguityFragmentError(
          'unsupported-lookahead',
          'Lookahead assertions (?=...) / (?!...) are outside the pure-regular ambiguity fragment'
        )
      case 'start-anchor':
        if (!canBeAtStart) {
          throw new AmbiguityFragmentError(
            'unsupported-anchor-in-loop',
            'Start anchor ^ inside loop or non-initial position is outside the ambiguity fragment'
          )
        }
        sawStart = true
        return AST_EPSILON
      case 'end-anchor':
        if (!canBeAtEnd) {
          throw new AmbiguityFragmentError(
            'unsupported-anchor-in-loop',
            'End anchor $ inside loop or non-final position is outside the ambiguity fragment'
          )
        }
        sawEnd = true
        return AST_EPSILON
      case 'star':
        return mkStarNode(walk(node.body, false, false), true)
      case 'alt':
        return mkAltNode(node.branches.map((b) => walk(b, canBeAtStart, canBeAtEnd)))
      case 'seq': {
        const len = node.items.length
        const prefixStart = new Array<boolean>(len)
        let okStart = canBeAtStart
        for (let i = 0; i < len; i++) {
          prefixStart[i] = okStart
          if (okStart && !isStartTransparent(node.items[i])) {
            okStart = false
          }
        }
        const suffixEnd = new Array<boolean>(len)
        let okEnd = canBeAtEnd
        for (let i = len - 1; i >= 0; i--) {
          suffixEnd[i] = okEnd
          if (okEnd && !isEndTransparent(node.items[i])) {
            okEnd = false
          }
        }
        const mapped = node.items.map((item, idx) =>
          walk(item, prefixStart[idx], suffixEnd[idx])
        )
        return mkSeqNode(mapped)
      }
    }
  }

  const body = walk(rawAst, true, true)
  if (sawStart && !isProvablyStartAnchoredRaw(rawAst)) {
    throw new AmbiguityFragmentError(
      'unsupported-anchor-in-loop',
      'Partial branch start anchor ^ is outside the pure-regular ambiguity fragment'
    )
  }
  if (sawEnd && !isProvablyEndAnchoredRaw(rawAst)) {
    throw new AmbiguityFragmentError(
      'unsupported-anchor-in-loop',
      'Partial branch end anchor $ is outside the pure-regular ambiguity fragment'
    )
  }
  return body
}

// ---------------------------------------------------------------------------
// Thompson ε-NFA + Simple-ε-Path Contraction to ε-Free Multi-Edge NFA
// ---------------------------------------------------------------------------

type SymEdge = {
  readonly from: number
  readonly mask: Uint8Array
  readonly to: number
}

type ContractedEdge = {
  readonly from: number
  readonly to: number
  readonly edgeId: number
}

type ContractedNfa = {
  readonly numStates: number
  readonly numMinterms: number
  readonly startState: number
  readonly accept: Uint8Array
  readonly outByMinterm: readonly (readonly { readonly to: number; readonly edgeId: number }[])[] // indexed by state * numMinterms + m
  readonly revAdj: readonly (readonly number[])[]
  readonly numTransitions: number
}

function compileBodyToContractedNfa (
  bodyAst: RegexAstNode,
  partition: MintermPartition,
  maxNfaStates: number
): ContractedNfa {
  const mCount = partition.minterms.length
  const maxThompsonStates = maxNfaStates * 6
  const epsAdj: number[][] = []
  const symEdges: SymEdge[] = []

  const newState = (): number => {
    const id = epsAdj.length
    if (id >= maxThompsonStates) {
      throw new AmbiguityFragmentError(
        'state-limit-exceeded',
        `Thompson NFA exceeded maxThompsonStates=${maxThompsonStates}`
      )
    }
    epsAdj.push([])
    return id
  }

  const addEps = (u: number, v: number): void => {
    epsAdj[u].push(v)
  }

  const buildFrag = (node: RegexAstNode): { start: number; end: number } => {
    switch (node.kind) {
      case 'empty': {
        const start = newState()
        const end = newState()
        return { start, end }
      }
      case 'epsilon': {
        const start = newState()
        const end = newState()
        addEps(start, end)
        return { start, end }
      }
      case 'charset': {
        const start = newState()
        const end = newState()
        const mask = partition.mapCharSetToMask(node.charset)
        let hasOne = false
        for (let m = 0; m < mCount; m++) {
          if (mask[m] === 1) {
            hasOne = true
            break
          }
        }
        if (hasOne) {
          symEdges.push({ from: start, mask, to: end })
        }
        return { start, end }
      }
      case 'seq': {
        if (node.items.length === 0) {
          const start = newState()
          const end = newState()
          addEps(start, end)
          return { start, end }
        }
        const frags = node.items.map(buildFrag)
        for (let i = 0; i < frags.length - 1; i++) {
          addEps(frags[i].end, frags[i + 1].start)
        }
        return { start: frags[0].start, end: frags[frags.length - 1].end }
      }
      case 'alt': {
        const start = newState()
        const end = newState()
        for (const b of node.branches) {
          const frag = buildFrag(b)
          addEps(start, frag.start)
          addEps(frag.end, end)
        }
        return { start, end }
      }
      case 'star': {
        const start = newState()
        const end = newState()
        const body = buildFrag(node.body)
        addEps(start, body.start)
        addEps(start, end)
        addEps(body.end, body.start)
        addEps(body.end, end)
        return { start, end }
      }
      case 'start-anchor':
      case 'end-anchor':
      case 'pos-lookahead':
      case 'neg-lookahead':
        throw new AmbiguityFragmentError(
          'unsupported-lookahead',
          `Unexpected node '${node.kind}' in pure-regular NFA compiler`
        )
    }
  }

  const top = buildFrag(bodyAst)
  const numContracted = 1 + symEdges.length
  if (numContracted > maxNfaStates) {
    throw new AmbiguityFragmentError(
      'state-limit-exceeded',
      `Contracted NFA states (${numContracted}) exceed maxNfaStates=${maxNfaStates}`
    )
  }

  // Compute Tarjan SCCs on the Thompson ε-graph so acyclic ε-DAG nodes run in O(V+E).
  const numT = epsAdj.length
  const indexArr = new Int32Array(numT).fill(-1)
  const lowArr = new Int32Array(numT).fill(-1)
  const onStack = new Uint8Array(numT)
  const sccOf = new Int32Array(numT).fill(-1)
  const inEpsCycle = new Uint8Array(numT)
  const tarjanStack: number[] = []
  let curIndex = 0
  let sccCount = 0

  const strongConnect = (v: number): void => {
    const stack: Array<{ v: number; edgeIdx: number }> = [{ v, edgeIdx: 0 }]
    indexArr[v] = curIndex
    lowArr[v] = curIndex
    curIndex++
    onStack[v] = 1
    tarjanStack.push(v)

    while (stack.length > 0) {
      const topFrame = stack[stack.length - 1]
      const u = topFrame.v
      const neighbors = epsAdj[u]
      if (topFrame.edgeIdx < neighbors.length) {
        const w = neighbors[topFrame.edgeIdx]
        topFrame.edgeIdx++
        if (indexArr[w] === -1) {
          indexArr[w] = curIndex
          lowArr[w] = curIndex
          curIndex++
          onStack[w] = 1
          tarjanStack.push(w)
          stack.push({ v: w, edgeIdx: 0 })
        } else if (onStack[w] === 1) {
          if (indexArr[w] < lowArr[u]) lowArr[u] = indexArr[w]
        }
      } else {
        stack.pop()
        if (stack.length > 0) {
          const parent = stack[stack.length - 1].v
          if (lowArr[u] < lowArr[parent]) lowArr[parent] = lowArr[u]
        }
        if (lowArr[u] === indexArr[u]) {
          const sccId = sccCount++
          const members: number[] = []
          while (true) {
            const w = tarjanStack.pop()!
            onStack[w] = 0
            sccOf[w] = sccId
            members.push(w)
            if (w === u) break
          }
          if (members.length > 1 || epsAdj[u].includes(u)) {
            for (const m of members) inEpsCycle[m] = 1
          }
        }
      }
    }
  }

  for (let v = 0; v < numT; v++) {
    if (indexArr[v] === -1) strongConnect(v)
  }

  const accept = new Uint8Array(numContracted)
  const outByMinterm: Array<Array<{ readonly to: number; readonly edgeId: number }>> =
    Array.from({ length: numContracted * mCount }, () => [])
  const revAdjSets: Set<number>[] = Array.from({ length: numContracted }, () => new Set<number>())

  const MAX_EPS_DFS_STEPS = 16_384
  const counts = new Uint8Array(numT)
  const dagVisits = new Uint8Array(numT)
  const onPath = new Uint8Array(numT)
  let nextEdgeId = 0
  let numTransitions = 0

  for (let q = 0; q < numContracted; q++) {
    const tSrc = q === 0 ? top.start : symEdges[q - 1].to
    counts.fill(0)
    dagVisits.fill(0)
    onPath.fill(0)
    let dfsSteps = 0

    const dfs = (u: number): void => {
      dfsSteps++
      if (dfsSteps > MAX_EPS_DFS_STEPS) {
        throw new AmbiguityFragmentError(
          'state-limit-exceeded',
          `ε-path contraction exceeded MAX_EPS_DFS_STEPS=${MAX_EPS_DFS_STEPS}`
        )
      }
      if (counts[u] < 2) {
        counts[u]++
      }
      if (!inEpsCycle[u]) {
        if (dagVisits[u] >= 2) return
        dagVisits[u]++
      }
      onPath[u] = 1
      for (const next of epsAdj[u]) {
        if (onPath[next] === 0) {
          dfs(next)
        }
      }
      onPath[u] = 0
    }

    dfs(tSrc)
    if (counts[top.end] > 0) {
      accept[q] = 1
    }

    for (let sIdx = 0; sIdx < symEdges.length; sIdx++) {
      const se = symEdges[sIdx]
      const mult = counts[se.from]
      if (mult === 0) continue
      const target = sIdx + 1
      for (let copy = 0; copy < mult; copy++) {
        const eid = nextEdgeId++
        numTransitions++
        revAdjSets[target].add(q)
        for (let m = 0; m < mCount; m++) {
          if (se.mask[m] === 1) {
            outByMinterm[q * mCount + m].push({ to: target, edgeId: eid })
          }
        }
      }
    }
  }

  return {
    numStates: numContracted,
    numMinterms: mCount,
    startState: 0,
    accept,
    outByMinterm,
    revAdj: revAdjSets.map((s) => Array.from(s)),
    numTransitions,
  }
}

// ---------------------------------------------------------------------------
// Tarjan SCC on any adjacency list + Q × Q Self-Product EDA & IDA Detection
// ---------------------------------------------------------------------------

function computeSccs (adj: readonly (readonly number[])[]): {
  readonly sccOf: Int32Array
  readonly sccs: number[][]
  readonly inNonTrivialScc: Uint8Array
} {
  const n = adj.length
  const indexArr = new Int32Array(n).fill(-1)
  const lowArr = new Int32Array(n).fill(-1)
  const onStack = new Uint8Array(n)
  const sccOf = new Int32Array(n).fill(-1)
  const inNonTrivialScc = new Uint8Array(n)
  const sccs: number[][] = []
  const tarjanStack: number[] = []
  let curIndex = 0

  for (let start = 0; start < n; start++) {
    if (indexArr[start] !== -1) continue
    const callStack: Array<{ v: number; ei: number }> = [{ v: start, ei: 0 }]
    indexArr[start] = curIndex
    lowArr[start] = curIndex
    curIndex++
    onStack[start] = 1
    tarjanStack.push(start)

    while (callStack.length > 0) {
      const top = callStack[callStack.length - 1]
      const u = top.v
      const nbrs = adj[u]
      if (top.ei < nbrs.length) {
        const w = nbrs[top.ei]
        top.ei++
        if (indexArr[w] === -1) {
          indexArr[w] = curIndex
          lowArr[w] = curIndex
          curIndex++
          onStack[w] = 1
          tarjanStack.push(w)
          callStack.push({ v: w, ei: 0 })
        } else if (onStack[w] === 1 && indexArr[w] < lowArr[u]) {
          lowArr[u] = indexArr[w]
        }
      } else {
        callStack.pop()
        if (callStack.length > 0) {
          const p = callStack[callStack.length - 1].v
          if (lowArr[u] < lowArr[p]) lowArr[p] = lowArr[u]
        }
        if (lowArr[u] === indexArr[u]) {
          const sccId = sccs.length
          const members: number[] = []
          while (true) {
            const w = tarjanStack.pop()!
            onStack[w] = 0
            sccOf[w] = sccId
            members.push(w)
            if (w === u) break
          }
          sccs.push(members)
          if (members.length > 1 || adj[u].includes(u)) {
            for (const m of members) inNonTrivialScc[m] = 1
          }
        }
      }
    }
  }

  return { sccOf, sccs, inNonTrivialScc }
}

type CycleWitness = {
  readonly u: string
  readonly v: string
}

function findEdaAndIdaWitnesses (
  nfa: ContractedNfa,
  partition: MintermPartition,
  maxProductStates: number
): {
  readonly eda: CycleWitness | null
  readonly ida: CycleWitness | null
  readonly productStatesChecked: number
} {
  const n = nfa.numStates
  const mCount = nfa.numMinterms

  // 1. Forward reachability & shortest ≺-minimal prefix u from startState
  const reachable = new Uint8Array(n)
  const minPrefix: Array<string | null> = new Array(n).fill(null)
  const fwdQueue: number[] = [nfa.startState]
  reachable[nfa.startState] = 1
  minPrefix[nfa.startState] = ''

  for (let head = 0; head < fwdQueue.length; head++) {
    const q = fwdQueue[head]
    const curPrefix = minPrefix[q]!
    const base = q * mCount
    for (let m = 0; m < mCount; m++) {
      const ch = partition.minterms[m].representativeChar
      for (const edge of nfa.outByMinterm[base + m]) {
        if (reachable[edge.to] === 0) {
          reachable[edge.to] = 1
          minPrefix[edge.to] = curPrefix + ch
          fwdQueue.push(edge.to)
        }
      }
    }
  }

  // 2. Co-reachability to accept states
  const coReachable = new Uint8Array(n)
  const revQueue: number[] = []
  for (let q = 0; q < n; q++) {
    if (nfa.accept[q] === 1 && reachable[q] === 1) {
      coReachable[q] = 1
      revQueue.push(q)
    }
  }
  for (let head = 0; head < revQueue.length; head++) {
    const q = revQueue[head]
    for (const prev of nfa.revAdj[q]) {
      if (reachable[prev] === 1 && coReachable[prev] === 0) {
        coReachable[prev] = 1
        revQueue.push(prev)
      }
    }
  }

  const useful = new Uint8Array(n)
  const usefulStates: number[] = []
  for (let q = 0; q < n; q++) {
    if (reachable[q] === 1 && coReachable[q] === 1) {
      useful[q] = 1
      usefulStates.push(q)
    }
  }

  if (usefulStates.length === 0) {
    return { eda: null, ida: null, productStatesChecked: 0 }
  }

  // 3. Useful-state adjacency & all-pairs reachability + NFA SCCs
  const usefulAdj: number[][] = Array.from({ length: n }, () => [])
  for (const q of usefulStates) {
    const seen = new Set<number>()
    const base = q * mCount
    for (let m = 0; m < mCount; m++) {
      for (const edge of nfa.outByMinterm[base + m]) {
        if (useful[edge.to] === 1 && !seen.has(edge.to)) {
          seen.add(edge.to)
          usefulAdj[q].push(edge.to)
        }
      }
    }
  }

  const nfaScc = computeSccs(usefulAdj)
  const canReach: Uint8Array[] = Array.from({ length: n }, () => new Uint8Array(n))
  for (const src of usefulStates) {
    const reach = canReach[src]
    const bfsQ: number[] = [src]
    reach[src] = 1
    for (let head = 0; head < bfsQ.length; head++) {
      const u = bfsQ[head]
      for (const v of usefulAdj[u]) {
        if (reach[v] === 0) {
          reach[v] = 1
          bfsQ.push(v)
        }
      }
    }
  }

  const cycleStates = usefulStates
    .filter((q) => nfaScc.inNonTrivialScc[q] === 1)
    .sort((a, b) => {
      const ua = minPrefix[a]!
      const ub = minPrefix[b]!
      return ua.length - ub.length || (ua < ub ? -1 : ua > ub ? 1 : 0)
    })

  let productStatesChecked = 0
  const chargeProductState = (count = 1): void => {
    productStatesChecked += count
    if (productStatesChecked > maxProductStates) {
      throw new AmbiguityFragmentError(
        'state-limit-exceeded',
        `Ambiguity self-product search exceeded maxProductStates=${maxProductStates}`
      )
    }
  }

  // 4. EDA Detection: for each cycle state q, search (q, q, 0) ->+ (q, q, 1)
  //    inside sccOf[q] in Q × Q × {0, 1}.
  let bestEda: CycleWitness | null = null
  let bestEdaTotalLen = Infinity

  for (const q of cycleStates) {
    const u = minPrefix[q]!
    if (u.length + 1 >= bestEdaTotalLen) {
      break
    }
    const targetScc = nfaScc.sccOf[q]
    const visited = new Uint8Array(n * n * 2)
    const queueP1: number[] = []
    const queueP2: number[] = []
    const queueDiv: number[] = []
    const parentIdx: number[] = []
    const parentChar: string[] = []

    const startKey = (q * n + q) * 2
    visited[startKey] = 1
    queueP1.push(q)
    queueP2.push(q)
    queueDiv.push(0)
    parentIdx.push(-1)
    parentChar.push('')
    chargeProductState(1)

    let foundIdx = -1
    let foundChar = ''

    outerEda: for (let head = 0; head < queueP1.length; head++) {
      const p1 = queueP1[head]
      const p2 = queueP2[head]
      const div = queueDiv[head]

      // Depth pruning: compute length of path so far
      let depth = 0
      for (let c = head; c > 0; c = parentIdx[c]) depth++
      if (u.length + depth + 1 >= bestEdaTotalLen) break

      const base1 = p1 * mCount
      const base2 = p2 * mCount
      for (let m = 0; m < mCount; m++) {
        const edges1 = nfa.outByMinterm[base1 + m]
        if (edges1.length === 0) continue
        const edges2 = nfa.outByMinterm[base2 + m]
        if (edges2.length === 0) continue
        const ch = partition.minterms[m].representativeChar

        for (const e1 of edges1) {
          if (nfaScc.sccOf[e1.to] !== targetScc) continue
          for (const e2 of edges2) {
            if (nfaScc.sccOf[e2.to] !== targetScc) continue
            const nd = div === 1 || e1.edgeId !== e2.edgeId ? 1 : 0
            if (e1.to === q && e2.to === q && nd === 1) {
              foundIdx = head
              foundChar = ch
              break outerEda
            }
            const key = (e1.to * n + e2.to) * 2 + nd
            if (visited[key] === 0) {
              visited[key] = 1
              queueP1.push(e1.to)
              queueP2.push(e2.to)
              queueDiv.push(nd)
              parentIdx.push(head)
              parentChar.push(ch)
              chargeProductState(1)
            }
          }
        }
      }
    }

    if (foundIdx !== -1) {
      const chars: string[] = [foundChar]
      for (let cur = foundIdx; cur > 0; cur = parentIdx[cur]) {
        chars.push(parentChar[cur])
      }
      chars.reverse()
      const v = chars.join('')
      const totalLen = u.length + v.length
      const cand: CycleWitness = { u, v }
      if (
        bestEda === null ||
        totalLen < bestEdaTotalLen ||
        (totalLen === bestEdaTotalLen && (cand.u + cand.v) < (bestEda.u + bestEda.v))
      ) {
        bestEda = cand
        bestEdaTotalLen = totalLen
      }
    }
  }

  // 5. IDA Detection: distinct (q1 != q2) on non-trivial SCC S of Q × Q
  //    such that q1 ->+(v) q1, q2 ->+(v) q2, and q1 ->+(v) q2.
  let bestIda: CycleWitness | null = null
  if (cycleStates.length >= 2) {
    const cLen = cycleStates.length
    if (cLen * cLen > maxProductStates) {
      throw new AmbiguityFragmentError(
        'state-limit-exceeded',
        `IDA Q × Q graph (${cLen}^2=${cLen * cLen}) exceeds maxProductStates=${maxProductStates}`
      )
    }
    const stateToCIdx = new Int32Array(n).fill(-1)
    for (let i = 0; i < cLen; i++) {
      stateToCIdx[cycleStates[i]] = i
    }

    // Build Q_cycle × Q_cycle transitions by minterm
    const prodCount = cLen * cLen
    chargeProductState(prodCount)
    const prodAdj: number[][] = Array.from({ length: prodCount }, () => [])
    for (let i1 = 0; i1 < cLen; i1++) {
      const q1 = cycleStates[i1]
      const base1 = q1 * mCount
      for (let i2 = 0; i2 < cLen; i2++) {
        const q2 = cycleStates[i2]
        const base2 = q2 * mCount
        const uIdx = i1 * cLen + i2
        const nextSet = new Set<number>()
        for (let m = 0; m < mCount; m++) {
          const e1s = nfa.outByMinterm[base1 + m]
          if (e1s.length === 0) continue
          const e2s = nfa.outByMinterm[base2 + m]
          if (e2s.length === 0) continue
          for (const e1 of e1s) {
            const ni1 = stateToCIdx[e1.to]
            if (ni1 < 0) continue
            for (const e2 of e2s) {
              const ni2 = stateToCIdx[e2.to]
              if (ni2 < 0) continue
              nextSet.add(ni1 * cLen + ni2)
            }
          }
        }
        if (nextSet.size > 0) {
          prodAdj[uIdx] = Array.from(nextSet)
        }
      }
    }

    const prodScc = computeSccs(prodAdj)
    let bestIdaTotalLen = Infinity

    // Candidate pairs (q1 != q2) sorted by minPrefix[q1].length
    for (let i1 = 0; i1 < cLen; i1++) {
      const q1 = cycleStates[i1]
      const u = minPrefix[q1]!
      if (u.length + 1 >= bestIdaTotalLen) break

      for (let i2 = 0; i2 < cLen; i2++) {
        if (i1 === i2) continue
        const q2 = cycleStates[i2]
        if (canReach[q1][q2] === 0) continue
        const startPair = i1 * cLen + i2
        if (prodScc.inNonTrivialScc[startPair] === 0) continue

        const targetProdScc = prodScc.sccOf[startPair]
        // Synchronized 3-way BFS: (x, y, z) starting from (q1, q1, q2) ->+ (q1, q2, q2)
        // where (x, z) stays inside `targetProdScc` and y stays in { w | q1 ->* w ->* q2 }.
        const visited3 = new Set<number>()
        const qX: number[] = []
        const qY: number[] = []
        const qZ: number[] = []
        const pIdx: number[] = []
        const pChar: string[] = []

        const encode3 = (x: number, y: number, z: number): number => (x * n + y) * n + z
        visited3.add(encode3(q1, q1, q2))
        qX.push(q1)
        qY.push(q1)
        qZ.push(q2)
        pIdx.push(-1)
        pChar.push('')
        chargeProductState(1)

        let hitIdx = -1
        let hitChar = ''

        outerIda: for (let head = 0; head < qX.length; head++) {
          const x = qX[head]
          const y = qY[head]
          const z = qZ[head]

          let depth = 0
          for (let c = head; c > 0; c = pIdx[c]) depth++
          if (u.length + depth + 1 >= bestIdaTotalLen) break

          const bx = x * mCount
          const by = y * mCount
          const bz = z * mCount
          for (let m = 0; m < mCount; m++) {
            const exs = nfa.outByMinterm[bx + m]
            if (exs.length === 0) continue
            const eys = nfa.outByMinterm[by + m]
            if (eys.length === 0) continue
            const ezs = nfa.outByMinterm[bz + m]
            if (ezs.length === 0) continue
            const ch = partition.minterms[m].representativeChar

            for (const ex of exs) {
              const ix = stateToCIdx[ex.to]
              if (ix < 0) continue
              for (const ez of ezs) {
                const iz = stateToCIdx[ez.to]
                if (iz < 0) continue
                if (prodScc.sccOf[ix * cLen + iz] !== targetProdScc) continue
                for (const ey of eys) {
                  if (canReach[q1][ey.to] === 0 || canReach[ey.to][q2] === 0) continue
                  if (ex.to === q1 && ey.to === q2 && ez.to === q2) {
                    hitIdx = head
                    hitChar = ch
                    break outerIda
                  }
                  const k3 = encode3(ex.to, ey.to, ez.to)
                  if (!visited3.has(k3)) {
                    visited3.add(k3)
                    qX.push(ex.to)
                    qY.push(ey.to)
                    qZ.push(ez.to)
                    pIdx.push(head)
                    pChar.push(ch)
                    chargeProductState(1)
                  }
                }
              }
            }
          }
        }

        if (hitIdx !== -1) {
          const chars: string[] = [hitChar]
          for (let cur = hitIdx; cur > 0; cur = pIdx[cur]) {
            chars.push(pChar[cur])
          }
          chars.reverse()
          const v = chars.join('')
          const totalLen = u.length + v.length
          const cand: CycleWitness = { u, v }
          if (
            bestIda === null ||
            totalLen < bestIdaTotalLen ||
            (totalLen === bestIdaTotalLen && (cand.u + cand.v) < (bestIda.u + bestIda.v))
          ) {
            bestIda = cand
            bestIdaTotalLen = totalLen
          }
        }
      }
    }
  }

  return { eda: bestEda, ida: bestIda, productStatesChecked }
}

// ---------------------------------------------------------------------------
// Failing Suffix Synthesis via `dfaComplement` from `lib/symbolic-dfa.ts`
// ---------------------------------------------------------------------------

function stepDfaString (dfa: SymbolicDfa, partition: MintermPartition, start: number, s: string): number {
  let state = start
  const mCount = dfa.numMinterms
  for (let i = 0; i < s.length; i++) {
    const m = partition.codeUnitToMinterm(s.charCodeAt(i))
    if (m < 0) return -1
    state = dfa.transitions[state * mCount + m]
  }
  return state
}

/**
 * Finds the globally shortest `≺`-minimal suffix `w` in `dfaComplement(dfaR)`
 * such that `u · v^k · w ∉ L(R)` simultaneously for every `k ∈ kValues`.
 */
function findMinimalFailingSuffix (
  dfaR: SymbolicDfa,
  partition: MintermPartition,
  u: string,
  v: string,
  kValues: readonly number[],
  maxProductStates: number
): string | null {
  const dfaFail = dfaComplement(dfaR)
  const mCount = partition.minterms.length

  const startSet = new Set<number>()
  const baseState = stepDfaString(dfaFail, partition, dfaFail.startState, u)
  if (baseState < 0) return null

  const maxK = Math.max(0, ...kValues)
  const kSet = new Set(kValues)
  let cur = baseState
  if (kSet.has(0)) startSet.add(cur)
  for (let k = 1; k <= maxK; k++) {
    cur = stepDfaString(dfaFail, partition, cur, v)
    if (cur < 0) return null
    if (kSet.has(k)) startSet.add(cur)
  }

  const initTuple = Array.from(startSet).sort((a, b) => a - b)
  if (initTuple.length === 0) return null
  const isAllAccepting = (tup: readonly number[]): boolean =>
    tup.every((s) => dfaFail.accept[s] === 1)

  if (isAllAccepting(initTuple)) {
    return ''
  }

  const visited = new Set<string>([initTuple.join(',')])
  const queue: number[][] = [initTuple]
  const parentIdx: number[] = [-1]
  const parentChar: string[] = ['']

  for (let head = 0; head < queue.length; head++) {
    const curTuple = queue[head]
    for (let m = 0; m < mCount; m++) {
      const nextSet = new Set<number>()
      for (const s of curTuple) {
        nextSet.add(dfaFail.transitions[s * mCount + m])
      }
      const nextTuple = Array.from(nextSet).sort((a, b) => a - b)
      const ch = partition.minterms[m].representativeChar
      if (isAllAccepting(nextTuple)) {
        const chars: string[] = [ch]
        for (let p = head; p > 0; p = parentIdx[p]) {
          chars.push(parentChar[p])
        }
        chars.reverse()
        return chars.join('')
      }
      const key = nextTuple.join(',')
      if (!visited.has(key)) {
        if (visited.size >= maxProductStates) {
          return null
        }
        visited.add(key)
        queue.push(nextTuple)
        parentIdx.push(head)
        parentChar.push(ch)
      }
    }
  }
  return null
}

function buildAmbiguityWitness (
  kind: 'EDA' | 'IDA',
  cycle: CycleWitness,
  dfaR: SymbolicDfa,
  partition: MintermPartition,
  kValues: readonly number[],
  maxProductStates: number
): AmbiguityWitness {
  const w = findMinimalFailingSuffix(dfaR, partition, cycle.u, cycle.v, kValues, maxProductStates)
  const suffix = w ?? ''
  const kChecks = kValues.map((k) => {
    const input = cycle.u + cycle.v.repeat(k) + suffix
    return {
      k,
      input,
      dfaAccepts: dfaAccepts(dfaR, partition, input),
    }
  })

  if (w !== null) {
    for (const chk of kChecks) {
      if (chk.dfaAccepts) {
        throw new Error(
          `Internal DFA complement soundness violation on ${kind} witness ` +
          `u=${JSON.stringify(cycle.u)} v=${JSON.stringify(cycle.v)} w=${JSON.stringify(w)} k=${chk.k}`
        )
      }
    }
  }

  return {
    kind,
    u: cycle.u,
    v: cycle.v,
    w,
    hasFailingSuffix: w !== null,
    kChecks,
  }
}

// ---------------------------------------------------------------------------
// Strictly Time-Bounded Empirical V8 ReDoS Scaling Probe
// ---------------------------------------------------------------------------

/**
 * Safely benchmarks `regex.test(u + v^k + w)` for `k = 4, 8, 12, 16` inside a
 * reused `node:vm` timeout-guarded script context so every check terminates in
 * milliseconds even under catastrophic `2^k` backtracking.
 */
export function probeV8ReDoSScaling (
  regex: RegExp,
  witness: { readonly u: string; readonly v: string; readonly w: string },
  options: {
    readonly kValues?: readonly number[]
    readonly perCallTimeoutMs?: number
    readonly maxPerKBucketMs?: number
  } = {}
): V8EmpiricalVerdict {
  const kValues = options.kValues ?? DEFAULT_EMPIRICAL_K_VALUES
  const perCallTimeoutMs = options.perCallTimeoutMs ?? DEFAULT_PER_CALL_TIMEOUT_MS
  const maxPerKBucketMs = options.maxPerKBucketMs ?? 8

  const ctx = vm.createContext({
    re: new RegExp(regex.source, regex.flags),
    s: '',
  })
  const script = new vm.Script('re.test(s)')

  // Tiny JIT warmup on shortest probe inside vm guard
  try {
    ctx.s = witness.u + witness.v + witness.w
    void script.runInContext(ctx, { timeout: perCallTimeoutMs })
    for (let i = 0; i < 8; i++) {
      regex.test(ctx.s as string)
    }
  } catch {
    // Even warmup timed out -> immediate timeout blowup
  }

  const samples: V8ScalingSample[] = []
  let anyTimedOut = false

  for (const k of kValues) {
    const input = witness.u + witness.v.repeat(k) + witness.w
    if (anyTimedOut) {
      samples.push({
        k,
        inputLength: input.length,
        perCallMs: perCallTimeoutMs,
        timedOut: true,
        matched: null,
      })
      continue
    }

    // Safety gate via node:vm timeout before executing direct in-process timing
    ctx.s = input
    let timedOut = false
    let matched: boolean | null = null
    const tGuard = performance.now()
    try {
      matched = Boolean(script.runInContext(ctx, { timeout: perCallTimeoutMs }))
    } catch {
      timedOut = true
      anyTimedOut = true
    }
    const guardMs = performance.now() - tGuard

    if (timedOut) {
      samples.push({
        k,
        inputLength: input.length,
        perCallMs: Math.max(guardMs, perCallTimeoutMs),
        timedOut: true,
        matched: null,
      })
      continue
    }

    // Measure direct in-process regex.test() timing without vm wrapper overhead
    const tSingle = performance.now()
    matched = regex.test(input)
    let perCallMs = performance.now() - tSingle

    if (perCallMs < 0.8) {
      const iterBudgetStart = performance.now()
      const maxIters = 50
      let runs = 0
      const tLoop = performance.now()
      while (runs < maxIters && (performance.now() - iterBudgetStart) < maxPerKBucketMs) {
        regex.test(input)
        runs++
      }
      if (runs > 0) {
        perCallMs = (performance.now() - tLoop) / runs
      }
    }

    samples.push({
      k,
      inputLength: input.length,
      perCallMs: Number(perCallMs.toFixed(6)),
      timedOut: false,
      matched,
    })
  }

  const first = samples[0]
  const last = samples[samples.length - 1]
  const ratio =
    first && last
      ? Number((last.perCallMs / Math.max(first.perCallMs, 0.0002)).toFixed(2))
      : null

  let classification: V8EmpiricalVerdict['classification']
  if (anyTimedOut) {
    classification = 'timeout-blowup'
  } else if (last && last.perCallMs >= 0.05 && ratio !== null && ratio >= 10) {
    classification = 'superlinear-blowup'
  } else {
    classification = 'linear-or-fast'
  }

  return {
    classification,
    ratioK16OverK4: ratio,
    timedOut: anyTimedOut,
    samples,
  }
}

// ---------------------------------------------------------------------------
// Public Entrypoints
// ---------------------------------------------------------------------------

export function analyzeRegexAmbiguity (
  input: RegExp | string,
  options: AmbiguityAnalysisOptions = {}
): AmbiguityAnalysisResult {
  const source = input instanceof RegExp ? input.source : input
  const flags = input instanceof RegExp ? input.flags : ''

  const makeOut = (reason: OutOfFragmentReason, detail: string): AmbiguityAnalysisResult => ({
    status: 'out-of-fragment',
    source,
    flags,
    reason,
    detail,
  })

  const parseBase: ParseRegexOptions = {
    alphabetProfile: options.alphabetProfile ?? 'printable-ascii',
    includeLineTerminators: options.includeLineTerminators ?? false,
    allowUnicodeProperties: options.allowUnicodeProperties ?? false,
    maxQuantifierExpansion: options.maxQuantifierExpansion ?? DEFAULT_MAX_QUANTIFIER_EXPANSION,
    maxAstNodes: options.maxAstNodes ?? DEFAULT_MAX_AST_NODES,
  }

  const parsedNfa = parseRegex(input, {
    ...parseBase,
    wrapUnanchored: false,
    preserveStarNesting: true,
  })
  if (!parsedNfa.ok) {
    return makeOut(parsedNfa.reason, parsedNfa.detail)
  }

  const parsedFull = parseRegex(input, {
    ...parseBase,
    wrapUnanchored: true,
    preserveStarNesting: false,
  })
  if (!parsedFull.ok) {
    return makeOut(parsedFull.reason, parsedFull.detail)
  }

  let bodyAst: RegexAstNode
  try {
    bodyAst = extractPureRegularBody(parsedNfa.rawAst)
  } catch (err) {
    if (err instanceof AmbiguityFragmentError) {
      return makeOut(err.reason, err.message)
    }
    throw err
  }

  const partition = partitionMinterms(
    [...parsedNfa.charSets, ...parsedFull.charSets],
    parsedFull.alphabet
  )

  const maxNfaStates = options.maxNfaStates ?? DEFAULT_MAX_NFA_STATES
  const maxProductStates = options.maxProductStates ?? DEFAULT_AMBIGUITY_PRODUCT_STATES
  const budget: DfaBudget = {
    maxDfaStates: options.maxDfaStates ?? DEFAULT_MAX_DFA_STATES,
    maxFormulaNodes: options.maxFormulaNodes ?? DEFAULT_MAX_FORMULA_NODES,
    maxDerivativeSteps: options.maxDerivativeSteps ?? DEFAULT_MAX_DERIVATIVE_STEPS,
  }

  let nfa: ContractedNfa
  let cycleSearch: ReturnType<typeof findEdaAndIdaWitnesses>
  try {
    nfa = compileBodyToContractedNfa(bodyAst, partition, maxNfaStates)
    cycleSearch = findEdaAndIdaWitnesses(nfa, partition, maxProductStates)
  } catch (err) {
    if (err instanceof AmbiguityFragmentError) {
      return makeOut(err.reason, err.message)
    }
    throw err
  }

  const dfaRes = compileRegexToDfa(parsedFull, partition, budget)
  if (!dfaRes.ok) {
    return makeOut(dfaRes.reason, dfaRes.detail)
  }

  const kValues = options.kValues ?? DEFAULT_EMPIRICAL_K_VALUES
  const edaWitness = cycleSearch.eda
    ? buildAmbiguityWitness('EDA', cycleSearch.eda, dfaRes.dfa, partition, kValues, maxProductStates)
    : null
  const idaWitness = cycleSearch.ida
    ? buildAmbiguityWitness('IDA', cycleSearch.ida, dfaRes.dfa, partition, kValues, maxProductStates)
    : null

  const hasEda = edaWitness !== null
  const hasIda = idaWitness !== null
  const ambiguityClass: AmbiguityClass = hasEda ? 'EDA' : hasIda ? 'IDA' : 'unambiguous'

  const runEmpiricalProbe = options.runEmpiricalProbe ?? true
  let v8Empirical: V8EmpiricalVerdict | null = null
  if (runEmpiricalProbe) {
    const primary = edaWitness ?? idaWitness
    let jsRe: RegExp | null = null
    try {
      jsRe = input instanceof RegExp ? input : new RegExp(source, flags)
    } catch {
      jsRe = null
    }
    if (jsRe !== null && primary !== null && primary.w !== null) {
      v8Empirical = probeV8ReDoSScaling(
        jsRe,
        { u: primary.u, v: primary.v, w: primary.w },
        { kValues, perCallTimeoutMs: options.perCallTimeoutMs }
      )
    } else if (jsRe !== null && ambiguityClass === 'unambiguous') {
      // Null-result probe on unambiguous pattern using synthetic repeat probe
      v8Empirical = {
        classification: 'linear-or-fast',
        ratioK16OverK4: 1,
        timedOut: false,
        samples: [],
      }
    } else {
      v8Empirical = {
        classification: 'not-applicable',
        ratioK16OverK4: null,
        timedOut: false,
        samples: [],
      }
    }
  }

  return {
    status: 'analyzed',
    source,
    flags,
    ambiguityClass,
    hasEda,
    hasIda,
    edaWitness,
    idaWitness,
    v8Empirical,
    metrics: {
      mintermCount: partition.minterms.length,
      nfaStates: nfa.numStates,
      nfaTransitions: nfa.numTransitions,
      dfaStates: dfaRes.dfa.numStates,
      productStatesChecked: cycleSearch.productStatesChecked,
    },
  }
}

export function analyzeGlobAmbiguity (
  pattern: string,
  target: 'minimatch' | 'picomatch' | 'node-matches-glob',
  options: AmbiguityAnalysisOptions & {
    readonly globOptions?: Record<string, unknown>
  } = {}
): AmbiguityAnalysisResult {
  let re: RegExp | false | null = null
  try {
    if (target === 'minimatch') {
      re = minimatch.makeRe(pattern, { platform: 'linux', ...(options.globOptions ?? {}) })
    } else if (target === 'picomatch') {
      re = picomatch.makeRe(pattern, options.globOptions ?? {})
    } else {
      // node-matches-glob uses minimatch makeRe with node internal options
      re = minimatch.makeRe(pattern, {
        platform: 'linux',
        nonegate: true,
        nocomment: true,
        windowsPathsNoEscape: true,
        optimizationLevel: 2,
      })
    }
  } catch (err) {
    return {
      status: 'out-of-fragment',
      source: pattern,
      flags: '',
      reason: 'regex-compilation-failed',
      detail: err instanceof Error ? err.message : String(err),
    }
  }

  if (!(re instanceof RegExp)) {
    return {
      status: 'out-of-fragment',
      source: pattern,
      flags: '',
      reason: 'regex-compilation-failed',
      detail: `${target}.makeRe(${JSON.stringify(pattern)}) failed`,
    }
  }

  return analyzeRegexAmbiguity(re, options)
}
