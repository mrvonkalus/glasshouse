'use strict'

// Exact character-interval algebra and minimal congruence minterm partitioning
// over UTF-16 code units [0x0000, 0xFFFF], with a deterministic total
// character preference order `≺` for globally minimal canonical witnesses.

export type CharInterval = readonly [lo: number, hi: number]
export type CharSet = readonly CharInterval[]

export type AlphabetProfile =
  | 'printable-ascii'
  | 'printable-ascii-newlines'
  | 'full-bmp'

export type AlphabetOptions = {
  readonly profile?: AlphabetProfile
  readonly includeLineTerminators?: boolean
  readonly excludeSurrogates?: boolean
}

export type Minterm = {
  readonly id: number
  readonly intervals: CharSet
  readonly representative: number
  readonly representativeChar: string
}

export type MintermPartition = {
  readonly alphabet: CharSet
  readonly minterms: readonly Minterm[]
  readonly mapCharSetToMinterms: (set: CharSet) => readonly number[]
  readonly mapCharSetToMask: (set: CharSet) => Uint8Array
  readonly codeUnitToMinterm: (codeUnit: number) => number
}

export const MIN_CODE_UNIT = 0x0000
export const MAX_CODE_UNIT = 0xffff

export const EMPTY_CHARSET: CharSet = Object.freeze([])
export const SURROGATE_CHARSET: CharSet = Object.freeze([
  Object.freeze([0xd800, 0xdfff] as const),
])
export const FULL_BMP_CHARSET: CharSet = Object.freeze([
  Object.freeze([0x0000, 0xffff] as const),
])
export const BMP_SCALAR_CHARSET: CharSet = Object.freeze([
  Object.freeze([0x0000, 0xd7ff] as const),
  Object.freeze([0xe000, 0xffff] as const),
])
export const PRINTABLE_ASCII_CHARSET: CharSet = Object.freeze([
  Object.freeze([0x20, 0x7e] as const),
])
export const PRINTABLE_ASCII_NEWLINES_CHARSET: CharSet = Object.freeze([
  Object.freeze([0x0a, 0x0a] as const),
  Object.freeze([0x0d, 0x0d] as const),
  Object.freeze([0x20, 0x7e] as const),
])
export const LINE_TERMINATOR_CHARSET: CharSet = Object.freeze([
  Object.freeze([0x0a, 0x0a] as const),
  Object.freeze([0x0d, 0x0d] as const),
  Object.freeze([0x2028, 0x2029] as const),
])

const ASCII_UPPER_CHARSET: CharSet = [[0x41, 0x5a]]
const ASCII_LOWER_CHARSET: CharSet = [[0x61, 0x7a]]
const ASCII_DIGIT_CHARSET: CharSet = [[0x30, 0x39]]

export function resolveAlphabet (options: AlphabetOptions | AlphabetProfile = {}): CharSet {
  const profile: AlphabetProfile = typeof options === 'string'
    ? options
    : (options.profile ?? 'printable-ascii')
  const includeLineTerminators = typeof options === 'string'
    ? false
    : Boolean(options.includeLineTerminators)
  const excludeSurrogates = typeof options === 'string'
    ? false
    : Boolean(options.excludeSurrogates)

  let base: CharSet
  switch (profile) {
    case 'printable-ascii':
      base = PRINTABLE_ASCII_CHARSET
      break
    case 'printable-ascii-newlines':
      base = PRINTABLE_ASCII_NEWLINES_CHARSET
      break
    case 'full-bmp':
      base = FULL_BMP_CHARSET
      break
  }

  let resolved = (includeLineTerminators && profile !== 'full-bmp')
    ? unionCharSets(base, LINE_TERMINATOR_CHARSET)
    : base
  if (excludeSurrogates) {
    resolved = subtractCharSets(resolved, SURROGATE_CHARSET)
  }
  return resolved
}

/**
 * Returns true iff ASCII [A-Za-z] case-folding closure is exact on every code
 * unit in `alphabet` (no BMP non-ASCII case-folding characters such as U+00B5,
 * U+00C0..U+00FF, U+017F, U+212A are present).
 */
export function isAsciiCaseFoldSafe (alphabet: CharSet): boolean {
  for (const [lo, hi] of alphabet) {
    if (hi <= 0x7f) {
      continue
    }
    // Line separators U+2028 and U+2029 have no ECMAScript /i case-fold partners.
    if (lo >= 0x2028 && hi <= 0x2029) {
      continue
    }
    return false
  }
  return true
}

export function normalizeIntervals (intervals: ReadonlyArray<CharInterval>): CharSet {
  if (intervals.length === 0) {
    return EMPTY_CHARSET
  }

  const valid: Array<[number, number]> = []
  for (const [rawLo, rawHi] of intervals) {
    const lo = Math.max(MIN_CODE_UNIT, Math.floor(rawLo))
    const hi = Math.min(MAX_CODE_UNIT, Math.floor(rawHi))
    if (lo <= hi) {
      valid.push([lo, hi])
    }
  }

  if (valid.length === 0) {
    return EMPTY_CHARSET
  }

  valid.sort((a, b) => (a[0] - b[0]) || (a[1] - b[1]))

  const merged: Array<CharInterval> = []
  let curLo = valid[0][0]
  let curHi = valid[0][1]

  for (let i = 1; i < valid.length; i++) {
    const [lo, hi] = valid[i]
    if (lo <= curHi + 1) {
      if (hi > curHi) {
        curHi = hi
      }
    } else {
      merged.push([curLo, curHi])
      curLo = lo
      curHi = hi
    }
  }
  merged.push([curLo, curHi])
  return merged
}

export function singleChar (codeUnit: number): CharSet {
  if (codeUnit < MIN_CODE_UNIT || codeUnit > MAX_CODE_UNIT) {
    return EMPTY_CHARSET
  }
  return [[codeUnit, codeUnit]]
}

export function charRange (lo: number, hi: number): CharSet {
  if (lo > hi) {
    return EMPTY_CHARSET
  }
  return normalizeIntervals([[lo, hi]])
}

export function isCharSetEmpty (set: CharSet): boolean {
  return set.length === 0
}

export function charSetContains (set: CharSet, codeUnit: number): boolean {
  let lo = 0
  let hi = set.length - 1
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1
    const [a, b] = set[mid]
    if (codeUnit < a) {
      hi = mid - 1
    } else if (codeUnit > b) {
      lo = mid + 1
    } else {
      return true
    }
  }
  return false
}

export function charSetEquals (a: CharSet, b: CharSet): boolean {
  if (a.length !== b.length) {
    return false
  }
  for (let i = 0; i < a.length; i++) {
    if (a[i][0] !== b[i][0] || a[i][1] !== b[i][1]) {
      return false
    }
  }
  return true
}

export function charSetKey (set: CharSet): string {
  if (set.length === 0) {
    return ''
  }
  const parts: string[] = new Array(set.length)
  for (let i = 0; i < set.length; i++) {
    const [lo, hi] = set[i]
    parts[i] = lo === hi ? lo.toString(16) : `${lo.toString(16)}-${hi.toString(16)}`
  }
  return parts.join(',')
}

export function unionCharSets (a: CharSet, b: CharSet): CharSet {
  if (a.length === 0) return b
  if (b.length === 0) return a
  return normalizeIntervals([...a, ...b])
}

export function unionManyCharSets (sets: ReadonlyArray<CharSet>): CharSet {
  const collected: CharInterval[] = []
  for (const s of sets) {
    for (const iv of s) {
      collected.push(iv)
    }
  }
  return normalizeIntervals(collected)
}

export function intersectCharSets (a: CharSet, b: CharSet): CharSet {
  if (a.length === 0 || b.length === 0) {
    return EMPTY_CHARSET
  }
  const out: CharInterval[] = []
  let i = 0
  let j = 0
  while (i < a.length && j < b.length) {
    const [aLo, aHi] = a[i]
    const [bLo, bHi] = b[j]
    const lo = aLo > bLo ? aLo : bLo
    const hi = aHi < bHi ? aHi : bHi
    if (lo <= hi) {
      out.push([lo, hi])
    }
    if (aHi < bHi) {
      i++
    } else {
      j++
    }
  }
  return out
}

export function subtractCharSets (a: CharSet, b: CharSet): CharSet {
  if (a.length === 0 || b.length === 0) {
    return a
  }
  const out: CharInterval[] = []
  let j = 0
  for (let i = 0; i < a.length; i++) {
    let curLo = a[i][0]
    const curHi = a[i][1]
    while (j < b.length && b[j][1] < curLo) {
      j++
    }
    let k = j
    while (k < b.length && b[k][0] <= curHi) {
      const [bLo, bHi] = b[k]
      if (bLo > curLo) {
        out.push([curLo, bLo - 1])
      }
      curLo = bHi + 1
      if (curLo > curHi) {
        break
      }
      k++
    }
    if (curLo <= curHi) {
      out.push([curLo, curHi])
    }
  }
  return out
}

export function complementCharSet (
  set: CharSet,
  universe: CharSet = FULL_BMP_CHARSET
): CharSet {
  return subtractCharSets(universe, set)
}

/**
 * Exact ASCII [A-Za-z] case-folding closure for `/i` on ASCII alphabets.
 */
export function foldAsciiCase (set: CharSet): CharSet {
  if (set.length === 0) {
    return EMPTY_CHARSET
  }
  const uppers = intersectCharSets(set, ASCII_UPPER_CHARSET)
  const lowers = intersectCharSets(set, ASCII_LOWER_CHARSET)
  if (uppers.length === 0 && lowers.length === 0) {
    return set
  }
  const extra: CharInterval[] = []
  for (const [lo, hi] of uppers) {
    extra.push([lo + 32, hi + 32])
  }
  for (const [lo, hi] of lowers) {
    extra.push([lo - 32, hi - 32])
  }
  return normalizeIntervals([...set, ...extra])
}

/**
 * Total canonical character preference order `≺`:
 * 1. 'a'..'z' (0x61..0x7A)
 * 2. '0'..'9' (0x30..0x39)
 * 3. '.', '/', '-', '_'
 * 4. 'A'..'Z' (0x41..0x5A)
 * 5. Remaining printable ASCII (0x20..0x7E in code-point order)
 * 6. Remaining BMP code units (0x0000..0x001F, 0x007F..0xFFFF in code-point order)
 */
export function charOrderRank (codeUnit: number): number {
  if (codeUnit >= 0x61 && codeUnit <= 0x7a) {
    return codeUnit - 0x61 // 0..25
  }
  if (codeUnit >= 0x30 && codeUnit <= 0x39) {
    return 26 + (codeUnit - 0x30) // 26..35
  }
  if (codeUnit === 0x2e) return 36 // '.'
  if (codeUnit === 0x2f) return 37 // '/'
  if (codeUnit === 0x2d) return 38 // '-'
  if (codeUnit === 0x5f) return 39 // '_'
  if (codeUnit >= 0x41 && codeUnit <= 0x5a) {
    return 40 + (codeUnit - 0x41) // 40..65
  }
  if (codeUnit >= 0x20 && codeUnit <= 0x7e) {
    return 66 + codeUnit // 98..192
  }
  return 1000 + codeUnit // 1000..66535
}

export function compareCodeUnits (a: number, b: number): number {
  return charOrderRank(a) - charOrderRank(b)
}

export function compareStringsByOrder (a: string, b: string): number {
  if (a.length !== b.length) {
    return a.length - b.length
  }
  for (let i = 0; i < a.length; i++) {
    const cmp = compareCodeUnits(a.charCodeAt(i), b.charCodeAt(i))
    if (cmp !== 0) {
      return cmp
    }
  }
  return 0
}

/**
 * Returns `min_≺(set)` in O(|intervals|) time without scanning all code units.
 */
export function minCodeUnitByOrder (set: CharSet): number {
  if (set.length === 0) {
    throw new Error('Cannot compute canonical representative of an empty CharSet')
  }

  // 1. 'a'..'z'
  const lower = intersectCharSets(set, ASCII_LOWER_CHARSET)
  if (lower.length > 0) {
    return lower[0][0]
  }
  // 2. '0'..'9'
  const digit = intersectCharSets(set, ASCII_DIGIT_CHARSET)
  if (digit.length > 0) {
    return digit[0][0]
  }
  // 3. '.', '/', '-', '_'
  if (charSetContains(set, 0x2e)) return 0x2e
  if (charSetContains(set, 0x2f)) return 0x2f
  if (charSetContains(set, 0x2d)) return 0x2d
  if (charSetContains(set, 0x5f)) return 0x5f
  // 4. 'A'..'Z'
  const upper = intersectCharSets(set, ASCII_UPPER_CHARSET)
  if (upper.length > 0) {
    return upper[0][0]
  }
  // 5. Remaining printable ASCII (0x20..0x7E in code-point order)
  const printable = intersectCharSets(set, PRINTABLE_ASCII_CHARSET)
  if (printable.length > 0) {
    return printable[0][0]
  }
  // 6. Remaining code units in ascending code-point order
  return set[0][0]
}

type ElemIntervalEntry = {
  readonly lo: number
  readonly hi: number
  readonly mintermId: number
}

/**
 * Computes the minimal congruence minterm partition of `alphabet` with respect
 * to `charSets`. Minterms are ordered strictly by ascending `rep(M_j)` under
 * `≺` so BFS expansion in minterm index order visits globally `≺`-minimal
 * witnesses first.
 */
export function partitionMinterms (
  charSets: ReadonlyArray<CharSet>,
  alphabet: CharSet = PRINTABLE_ASCII_CHARSET
): MintermPartition {
  const normAlpha = normalizeIntervals(alphabet)
  if (normAlpha.length === 0) {
    throw new Error('Alphabet cannot be empty')
  }

  // Deduplicate clipped CharSets to keep signatures compact.
  const dedupMap = new Map<string, CharSet>()
  for (const cs of charSets) {
    const clipped = intersectCharSets(cs, normAlpha)
    if (clipped.length === 0) {
      continue
    }
    const key = charSetKey(clipped)
    if (!dedupMap.has(key)) {
      dedupMap.set(key, clipped)
    }
  }
  const uniqueSets = Array.from(dedupMap.values())

  // Collect all interval endpoints { lo, hi + 1 }.
  const endpoints = new Set<number>()
  for (const [lo, hi] of normAlpha) {
    endpoints.add(lo)
    endpoints.add(hi + 1)
  }
  for (const cs of uniqueSets) {
    for (const [lo, hi] of cs) {
      endpoints.add(lo)
      endpoints.add(hi + 1)
    }
  }

  const sortedPoints = Array.from(endpoints).sort((a, b) => a - b)

  // Group elementary intervals inside `normAlpha` by exact membership signature.
  const classBuckets = new Map<string, CharInterval[]>()
  const wordCount = Math.ceil(uniqueSets.length / 32)
  const words = new Uint32Array(wordCount)

  for (let i = 0; i < sortedPoints.length - 1; i++) {
    const lo = sortedPoints[i]
    const hi = sortedPoints[i + 1] - 1
    if (lo > hi || !charSetContains(normAlpha, lo)) {
      continue
    }
    words.fill(0)
    for (let sIdx = 0; sIdx < uniqueSets.length; sIdx++) {
      if (charSetContains(uniqueSets[sIdx], lo)) {
        words[sIdx >>> 5] |= (1 << (sIdx & 31)) >>> 0
      }
    }
    let sig = ''
    for (let w = 0; w < wordCount; w++) {
      if (w > 0) sig += ':'
      sig += words[w].toString(16)
    }
    let bucket = classBuckets.get(sig)
    if (!bucket) {
      bucket = []
      classBuckets.set(sig, bucket)
    }
    bucket.push([lo, hi])
  }

  // Build minterm descriptors and sort strictly by ascending `rep(M_j)` under `≺`.
  const unsorted = Array.from(classBuckets.values()).map((ivs) => {
    const intervals = normalizeIntervals(ivs)
    const representative = minCodeUnitByOrder(intervals)
    return {
      intervals,
      representative,
      representativeChar: String.fromCharCode(representative),
    }
  })

  unsorted.sort((a, b) => compareCodeUnits(a.representative, b.representative))

  const minterms: Minterm[] = unsorted.map((entry, idx) => ({
    id: idx,
    intervals: entry.intervals,
    representative: entry.representative,
    representativeChar: entry.representativeChar,
  }))

  // Build sorted flat interval table for O(log k) codeUnit -> mintermId lookup.
  const lookupTable: ElemIntervalEntry[] = []
  for (const m of minterms) {
    for (const [lo, hi] of m.intervals) {
      lookupTable.push({ lo, hi, mintermId: m.id })
    }
  }
  lookupTable.sort((a, b) => a.lo - b.lo)

  const codeUnitToMinterm = (codeUnit: number): number => {
    let lo = 0
    let hi = lookupTable.length - 1
    while (lo <= hi) {
      const mid = (lo + hi) >>> 1
      const entry = lookupTable[mid]
      if (codeUnit < entry.lo) {
        hi = mid - 1
      } else if (codeUnit > entry.hi) {
        lo = mid + 1
      } else {
        return entry.mintermId
      }
    }
    return -1
  }

  const mapCharSetToMinterms = (set: CharSet): readonly number[] => {
    if (set.length === 0) {
      return []
    }
    const ids: number[] = []
    for (const m of minterms) {
      if (charSetContains(set, m.representative)) {
        ids.push(m.id)
      }
    }
    return ids
  }

  const mapCharSetToMask = (set: CharSet): Uint8Array => {
    const mask = new Uint8Array(minterms.length)
    if (set.length === 0) {
      return mask
    }
    for (const m of minterms) {
      if (charSetContains(set, m.representative)) {
        mask[m.id] = 1
      }
    }
    return mask
  }

  return {
    alphabet: normAlpha,
    minterms,
    mapCharSetToMinterms,
    mapCharSetToMask,
    codeUnitToMinterm,
  }
}
