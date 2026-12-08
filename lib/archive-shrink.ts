// Predicate-preserving multi-entry archive shrinker (ddmin + field/path reducer).
// Reduces multi-entry TAR and ZIP failure witnesses to minimal 1-2 entry
// canonical witnesses while re-building valid binary archives at every step
// and preserving the exact disagreement / containment classification.

import {
  buildArchiveBytes,
  toBytes,
  type ArchiveSpec,
  type TarArchiveSpec,
  type TarEntrySpec,
  type ZipArchiveSpec,
  type ZipEntrySpec,
} from './archive-binary-builder'

export interface ArchiveShrinkResult {
  seed: ArchiveSpec
  minimized: ArchiveSpec
  minimizedBytes: Buffer
  initialEntries: number
  finalEntries: number
  initialBytes: number
  finalBytes: number
  steps: number
  oneMinimalEntries: boolean
}

function tarEntryTextLength(e: TarEntrySpec): number {
  let total =
    e.name.length +
    (e.ustarName?.length ?? 0) +
    (e.ustarPrefix?.length ?? 0) +
    (e.linkname?.length ?? 0) +
    (e.ustarLinkname?.length ?? 0) +
    (e.gnuLongName?.length ?? 0) +
    (e.gnuLongLink?.length ?? 0) +
    toBytes(e.content).length +
    toBytes(e.rawPaxBody).length
  if (e.pax) {
    for (const [k, v] of Object.entries(e.pax)) {
      total += k.length + v.length
    }
  }
  if (e.paxGlobal) {
    for (const [k, v] of Object.entries(e.paxGlobal)) {
      total += k.length + v.length
    }
  }
  return total
}

function zipEntryTextLength(e: ZipEntrySpec): number {
  return (
    e.cdName.length +
    (e.lfhName?.length ?? 0) +
    (e.unicodePathExtra?.length ?? 0) +
    (e.comment?.length ?? 0) +
    toBytes(e.content).length
  )
}

export function archiveComplexityScore(spec: ArchiveSpec): number {
  const byteLen = buildArchiveBytes(spec).length
  if (spec.kind === 'tar') {
    const entryCount = spec.entries.length + (spec.trailingEntryAfterNullBlock ? 1 : 0)
    const fieldSum =
      spec.entries.reduce((acc, e) => acc + tarEntryTextLength(e), 0) +
      (spec.trailingEntryAfterNullBlock
        ? tarEntryTextLength(spec.trailingEntryAfterNullBlock)
        : 0)
    return entryCount * 100_000 + fieldSum * 100 + byteLen
  }
  const entryCount = spec.entries.length
  const fieldSum =
    spec.entries.reduce((acc, e) => acc + zipEntryTextLength(e), 0) +
    (spec.comment?.length ?? 0)
  return entryCount * 100_000 + fieldSum * 100 + byteLen
}

function cloneSpec(spec: ArchiveSpec): ArchiveSpec {
  if (spec.kind === 'tar') {
    return {
      kind: 'tar',
      trailerBlocks: spec.trailerBlocks,
      trailingEntryAfterNullBlock: spec.trailingEntryAfterNullBlock
        ? {
            ...spec.trailingEntryAfterNullBlock,
            pax: spec.trailingEntryAfterNullBlock.pax
              ? { ...spec.trailingEntryAfterNullBlock.pax }
              : undefined,
            paxGlobal: spec.trailingEntryAfterNullBlock.paxGlobal
              ? { ...spec.trailingEntryAfterNullBlock.paxGlobal }
              : undefined,
          }
        : undefined,
      entries: spec.entries.map((e) => ({
        ...e,
        pax: e.pax ? { ...e.pax } : undefined,
        paxGlobal: e.paxGlobal ? { ...e.paxGlobal } : undefined,
      })),
    }
  }
  return {
    kind: 'zip',
    comment: spec.comment,
    entries: spec.entries.map((e) => ({ ...e })),
  }
}

function replaceEntries(spec: ArchiveSpec, entries: TarEntrySpec[] | ZipEntrySpec[]): ArchiveSpec {
  if (spec.kind === 'tar') {
    return {
      ...spec,
      entries: entries as TarEntrySpec[],
    }
  }
  return {
    ...spec,
    entries: entries as ZipEntrySpec[],
  }
}

function generatePathReductions(raw: string): string[] {
  if (raw.length <= 1) return []
  const candidates: string[] = []
  const seen = new Set<string>([raw])
  const push = (s: string): void => {
    if (!seen.has(s) && s.length < raw.length) {
      seen.add(s)
      candidates.push(s)
    }
  }

  // 1. Drop redundant interior segments (preserving leading /, trailing /, \, \0)
  const sep = raw.includes('\\') && !raw.includes('/') ? '\\' : '/'
  const parts = raw.split(sep)
  const dotDotCount = parts.filter((p) => p === '..').length
  if (parts.length >= 2) {
    for (let i = 0; i < parts.length; i++) {
      if (parts[i] === '') continue
      if (parts[i] === '..' && dotDotCount <= 1) continue
      const without = [...parts.slice(0, i), ...parts.slice(i + 1)].join(sep)
      if (without.length > 0) push(without)
    }
  }

  // 2. Shorten multi-character identifier segments while keeping structural tokens
  const dotIdx = raw.lastIndexOf('.')
  const segParts = raw.split('/')
  for (let i = 0; i < segParts.length; i++) {
    const seg = segParts[i]
    if (seg === '' || seg === '.' || seg === '..' || seg.includes('\0') || seg.includes('\\')) {
      continue
    }
    if (seg.length > 1) {
      // Keep extension if final segment has one, or reduce to single char
      const extMatch = i === segParts.length - 1 && dotIdx !== -1 ? seg.match(/^([^.]+)(\.[^.]+)$/) : null
      if (extMatch && extMatch[1].length > 1) {
        const shortened = `${extMatch[1][0]}${extMatch[2]}`
        const copy = [...segParts]
        copy[i] = shortened
        push(copy.join('/'))
      }
      const single = seg[0]
      const copy2 = [...segParts]
      copy2[i] = single
      push(copy2.join('/'))
    }
  }

  return candidates
}

async function ddminEntries(
  spec: ArchiveSpec,
  predicate: (candidate: ArchiveSpec) => Promise<boolean>
): Promise<{ spec: ArchiveSpec; steps: number }> {
  let current = cloneSpec(spec)
  let steps = 0

  const getEntries = (s: ArchiveSpec): ReadonlyArray<TarEntrySpec | ZipEntrySpec> =>
    s.entries

  let n = 2
  while (getEntries(current).length > 1) {
    const items = getEntries(current)
    const len = items.length
    const chunkSize = Math.ceil(len / n)
    let reduced = false

    // Try keeping only a single chunk first (aggressive reduction)
    for (let start = 0; start < len; start += chunkSize) {
      const subset = items.slice(start, start + chunkSize)
      if (subset.length === 0 || subset.length >= len) continue
      const cand = replaceEntries(current, subset as TarEntrySpec[] | ZipEntrySpec[])
      if (await predicate(cand)) {
        current = cand
        n = 2
        steps += 1
        reduced = true
        break
      }
    }
    if (reduced) continue

    // Try removing one chunk (complement)
    for (let start = 0; start < len; start += chunkSize) {
      const complement = [...items.slice(0, start), ...items.slice(start + chunkSize)]
      if (complement.length === 0 || complement.length >= len) continue
      const cand = replaceEntries(current, complement as TarEntrySpec[] | ZipEntrySpec[])
      if (await predicate(cand)) {
        current = cand
        n = Math.max(n - 1, 2)
        steps += 1
        reduced = true
        break
      }
    }
    if (reduced) continue

    if (n >= len) break
    n = Math.min(n * 2, len)
  }

  return { spec: current, steps }
}

async function shrinkTarFieldsAndPaths(
  seed: TarArchiveSpec,
  predicate: (candidate: ArchiveSpec) => Promise<boolean>
): Promise<{ spec: TarArchiveSpec; steps: number }> {
  let current = cloneSpec(seed) as TarArchiveSpec
  let steps = 0

  const tryAccept = async (cand: TarArchiveSpec): Promise<boolean> => {
    if (archiveComplexityScore(cand) >= archiveComplexityScore(current)) return false
    if (await predicate(cand)) {
      current = cand
      steps += 1
      return true
    }
    return false
  }

  // Archive-level simplifications
  if (current.trailingEntryAfterNullBlock) {
    await tryAccept({ ...current, trailingEntryAfterNullBlock: undefined })
  }
  if (current.trailerBlocks !== undefined && current.trailerBlocks !== 2) {
    await tryAccept({ ...current, trailerBlocks: 2 })
  }

  let changed = true
  while (changed) {
    changed = false
    for (let i = 0; i < current.entries.length; i++) {
      const e = current.entries[i]
      const updateEntry = (patch: Partial<TarEntrySpec>): TarArchiveSpec => ({
        ...current,
        entries: current.entries.map((item, idx) =>
          idx === i ? { ...item, ...patch } : item
        ),
      })

      if (e.paxGlobal !== undefined) {
        if (await tryAccept(updateEntry({ paxGlobal: undefined }))) {
          changed = true
          break
        }
        const keys = Object.keys(e.paxGlobal)
        if (keys.length > 1) {
          for (const k of keys) {
            const nextGlobal = { ...e.paxGlobal }
            delete nextGlobal[k]
            if (await tryAccept(updateEntry({ paxGlobal: nextGlobal }))) {
              changed = true
              break
            }
          }
          if (changed) break
        }
      }

      if (e.pax !== undefined) {
        if (await tryAccept(updateEntry({ pax: undefined }))) {
          changed = true
          break
        }
        const keys = Object.keys(e.pax)
        if (keys.length > 1) {
          for (const k of keys) {
            const nextPax = { ...e.pax }
            delete nextPax[k]
            if (await tryAccept(updateEntry({ pax: nextPax }))) {
              changed = true
              break
            }
          }
          if (changed) break
        }
      }

      for (const optField of [
        'ustarPrefix',
        'ustarName',
        'ustarLinkname',
        'gnuLongName',
        'gnuLongLink',
        'declaredSize',
        'uname',
        'gname',
      ] as const) {
        if (e[optField] !== undefined) {
          if (await tryAccept(updateEntry({ [optField]: undefined }))) {
            changed = true
            break
          }
        }
      }
      if (changed) break

      // Shrink content bytes to minimal '' or 'a'
      const bodyLen = toBytes(e.content).length
      if (bodyLen > 0) {
        if (await tryAccept(updateEntry({ content: undefined }))) {
          changed = true
          break
        }
        if (bodyLen > 1 && (await tryAccept(updateEntry({ content: 'a' })))) {
          changed = true
          break
        }
      }

      // Shrink string path fields
      for (const candName of generatePathReductions(e.name)) {
        if (await tryAccept(updateEntry({ name: candName }))) {
          changed = true
          break
        }
      }
      if (changed) break

      if (e.linkname !== undefined) {
        for (const candLink of generatePathReductions(e.linkname)) {
          if (await tryAccept(updateEntry({ linkname: candLink }))) {
            changed = true
            break
          }
        }
        if (changed) break
      }

      if (e.pax?.path !== undefined) {
        for (const candPaxPath of generatePathReductions(e.pax.path)) {
          if (await tryAccept(updateEntry({ pax: { ...e.pax, path: candPaxPath } }))) {
            changed = true
            break
          }
        }
        if (changed) break
      }
    }
  }

  return { spec: current, steps }
}

async function shrinkZipFieldsAndPaths(
  seed: ZipArchiveSpec,
  predicate: (candidate: ArchiveSpec) => Promise<boolean>
): Promise<{ spec: ZipArchiveSpec; steps: number }> {
  let current = cloneSpec(seed) as ZipArchiveSpec
  let steps = 0

  const tryAccept = async (cand: ZipArchiveSpec): Promise<boolean> => {
    if (archiveComplexityScore(cand) >= archiveComplexityScore(current)) return false
    if (await predicate(cand)) {
      current = cand
      steps += 1
      return true
    }
    return false
  }

  if (current.comment !== undefined) {
    await tryAccept({ ...current, comment: undefined })
  }

  let changed = true
  while (changed) {
    changed = false
    for (let i = 0; i < current.entries.length; i++) {
      const e = current.entries[i]
      const updateEntry = (patch: Partial<ZipEntrySpec>): ZipArchiveSpec => ({
        ...current,
        entries: current.entries.map((item, idx) =>
          idx === i ? { ...item, ...patch } : item
        ),
      })

      for (const optField of [
        'lfhName',
        'unicodePathExtra',
        'unicodePathLocation',
        'comment',
        'declaredUncompressedSize',
        'declaredCrc32',
        'externalAttributes',
      ] as const) {
        if (e[optField] !== undefined) {
          if (await tryAccept(updateEntry({ [optField]: undefined }))) {
            changed = true
            break
          }
        }
      }
      if (changed) break

      if (e.compression === 'deflate') {
        if (await tryAccept(updateEntry({ compression: 'store' }))) {
          changed = true
          break
        }
      }

      const bodyLen = toBytes(e.content).length
      if (bodyLen > 0) {
        if (await tryAccept(updateEntry({ content: undefined }))) {
          changed = true
          break
        }
        if (bodyLen > 1 && (await tryAccept(updateEntry({ content: 'a' })))) {
          changed = true
          break
        }
      }

      for (const candCd of generatePathReductions(e.cdName)) {
        if (await tryAccept(updateEntry({ cdName: candCd }))) {
          changed = true
          break
        }
      }
      if (changed) break

      if (e.lfhName !== undefined) {
        for (const candLfh of generatePathReductions(e.lfhName)) {
          if (await tryAccept(updateEntry({ lfhName: candLfh }))) {
            changed = true
            break
          }
        }
        if (changed) break
      }
    }
  }

  return { spec: current, steps }
}

export async function isOneMinimalArchiveEntries(
  spec: ArchiveSpec,
  predicate: (candidate: ArchiveSpec) => Promise<boolean>
): Promise<boolean> {
  if (!(await predicate(spec))) return false
  if (spec.entries.length <= 1) return true
  for (let i = 0; i < spec.entries.length; i++) {
    const without = [...spec.entries.slice(0, i), ...spec.entries.slice(i + 1)]
    const cand = replaceEntries(spec, without as TarEntrySpec[] | ZipEntrySpec[])
    if (await predicate(cand)) return false
  }
  return true
}

export async function shrinkArchiveSpec(
  seed: ArchiveSpec,
  predicate: (candidate: ArchiveSpec) => Promise<boolean>
): Promise<ArchiveShrinkResult> {
  const initialBytes = buildArchiveBytes(seed).length
  const initialEntries = seed.entries.length

  if (!(await predicate(seed))) {
    throw new Error('shrinkArchiveSpec: seed archive does not satisfy predicate')
  }

  const dd = await ddminEntries(seed, predicate)
  let steps = dd.steps
  let reduced = dd.spec

  if (reduced.kind === 'tar') {
    const f = await shrinkTarFieldsAndPaths(reduced, predicate)
    reduced = f.spec
    steps += f.steps
  } else {
    const f = await shrinkZipFieldsAndPaths(reduced, predicate)
    reduced = f.spec
    steps += f.steps
  }

  // Final single-entry ddmin pass in case field simplification made an entry redundant
  const dd2 = await ddminEntries(reduced, predicate)
  reduced = dd2.spec
  steps += dd2.steps

  const minimizedBytes = buildArchiveBytes(reduced)
  const oneMinimalEntries = await isOneMinimalArchiveEntries(reduced, predicate)

  return {
    seed,
    minimized: reduced,
    minimizedBytes,
    initialEntries,
    finalEntries: reduced.entries.length,
    initialBytes,
    finalBytes: minimizedBytes.length,
    steps,
    oneMinimalEntries,
  }
}
