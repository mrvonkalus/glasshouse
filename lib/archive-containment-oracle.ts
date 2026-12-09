// Pure POSIX strict canonical containment & archive specification oracle.
// Zero external dependencies; parses raw binary TAR and ZIP buffers directly
// and validates framing, header precedence, lexical containment, multi-entry
// symlink traversal, and canonical collision invariants.

import path from 'node:path'
import zlib from 'node:zlib'
import { crc32 } from './archive-binary-builder'

export type ContainmentViolationCode =
  | 'bad-tar-checksum'
  | 'bad-tar-magic'
  | 'malformed-tar-size'
  | 'malformed-pax-record'
  | 'pax-global-path-or-size'
  | 'pax-and-gnu-conflict'
  | 'ustar-prefix-with-pax-path'
  | 'header-only-entry-with-body'
  | 'dir-name-with-body'
  | 'single-null-block-eof'
  | 'trailing-entry-after-null-block'
  | 'truncated-archive'
  | 'bad-zip-eocd'
  | 'bad-zip-cd'
  | 'bad-zip-lfh'
  | 'zip-lfh-cd-name-mismatch'
  | 'zip-unicode-path-extra-override'
  | 'zip-unix-symlink-attr'
  | 'zip-bad-crc32'
  | 'empty-path'
  | 'nul-byte-in-path'
  | 'absolute-path'
  | 'windows-drive-path'
  | 'backslash-in-path'
  | 'dot-root-replacement'
  | 'dotdot-escapes-dest'
  | 'dotdot-internal-noncanonical'
  | 'link-absolute-target'
  | 'link-backslash'
  | 'link-escapes-dest'
  | 'symlink-parent-traversal'
  | 'duplicate-entry-exact'
  | 'duplicate-entry-canonical-collision'
  | 'unicode-nfc-nfd-collision'
  | 'file-dir-conflict'

export interface ParsedTarEntryRecord {
  index: number
  rawName: string
  ustarPrefix: string
  effectiveName: string
  rawLinkname: string
  effectiveLinkname: string
  typeflag: string
  kind: 'file' | 'directory' | 'symlink' | 'hardlink' | 'special'
  size: number
  mode: number
  format: 'ustar' | 'gnu' | 'v7' | 'unknown'
  hasPax: boolean
  hasPaxGlobal: boolean
  hasGnuLongName: boolean
  hasGnuLongLink: boolean
  bodyTextUtf8: string
  violations: ContainmentViolationCode[]
}

export interface ParsedZipEntryRecord {
  index: number
  cdName: string
  lfhName: string
  unicodeExtraName: string | null
  effectiveName: string
  compressionMethod: number
  externalAttributes: number
  isDirectory: boolean
  isUnixSymlink: boolean
  uncompressedSize: number
  compressedSize: number
  violations: ContainmentViolationCode[]
}

export interface OracleArchiveEvaluation {
  kind: 'tar' | 'zip'
  strictAccept: boolean
  canonicalCoreSafe: boolean
  wouldEscapeOnNaiveExtraction: boolean
  violations: ContainmentViolationCode[]
  tarEntries: ParsedTarEntryRecord[]
  zipEntries: ParsedZipEntryRecord[]
  expectedSafePaths: string[]
  parseError: string | null
}

function findNul(buf: Uint8Array, start: number, end: number): number {
  for (let i = start; i < end; i++) {
    if (buf[i] === 0) return i
  }
  return end
}

function decodeCString(buf: Uint8Array, start: number, len: number): {
  value: string
  hasInnerNul: boolean
} {
  const slice = buf.subarray(start, Math.min(start + len, buf.length))
  const firstNul = slice.indexOf(0)
  if (firstNul === -1) {
    return {
      value: Buffer.from(slice).toString('utf8'),
      hasInnerNul: false,
    }
  }
  let hasNonZeroAfterNul = false
  for (let i = firstNul + 1; i < slice.length; i++) {
    if (slice[i] !== 0) {
      hasNonZeroAfterNul = true
      break
    }
  }
  return {
    value: Buffer.from(slice.subarray(0, firstNul)).toString('utf8'),
    hasInnerNul: hasNonZeroAfterNul,
  }
}

function decodeOctal(buf: Uint8Array, start: number, len: number): number | null {
  const slice = buf.subarray(start, Math.min(start + len, buf.length))
  if (slice.length === 0) return null
  if ((slice[0] & 0x80) !== 0) {
    // base-256 unsigned positive only for simplicity in strict oracle
    if (slice[0] !== 0x80) return null
    let acc = 0
    for (let i = 1; i < slice.length; i++) {
      acc = acc * 256 + slice[i]
    }
    return Number.isSafeInteger(acc) ? acc : null
  }
  let i = 0
  while (i < slice.length && slice[i] === 0x20) i++
  if (i === slice.length || slice[i] === 0) return 0
  let v = 0
  let sawDigit = false
  while (i < slice.length && slice[i] >= 0x30 && slice[i] <= 0x37) {
    sawDigit = true
    v = v * 8 + (slice[i] - 0x30)
    i++
  }
  while (i < slice.length && (slice[i] === 0x20 || slice[i] === 0)) i++
  if (!sawDigit || i !== slice.length) return null
  return v
}

function isZeroBlock(buf: Uint8Array, off: number): boolean {
  for (let i = 0; i < 512; i++) {
    if (buf[off + i] !== 0) return false
  }
  return true
}

function computeChecksum(buf: Uint8Array, off: number): number {
  let sum = 8 * 0x20
  for (let i = 0; i < 148; i++) sum += buf[off + i]
  for (let i = 156; i < 512; i++) sum += buf[off + i]
  return sum
}

function parsePaxRecordsStrict(buf: Uint8Array): {
  records: Record<string, string>
  malformed: boolean
  hasNulInValue: boolean
} {
  const records: Record<string, string> = Object.create(null)
  let pos = 0
  let hasNulInValue = false
  while (pos < buf.length && buf[pos] !== 0) {
    let sp = pos
    while (sp < buf.length && buf[sp] >= 0x30 && buf[sp] <= 0x39) sp++
    if (sp === pos || sp >= buf.length || buf[sp] !== 0x20) {
      return { records, malformed: true, hasNulInValue }
    }
    const len = Number(Buffer.from(buf.subarray(pos, sp)).toString('ascii'))
    if (!Number.isSafeInteger(len) || len <= sp - pos + 1 || pos + len > buf.length) {
      return { records, malformed: true, hasNulInValue }
    }
    if (buf[pos + len - 1] !== 0x0a) {
      return { records, malformed: true, hasNulInValue }
    }
    if (buf[sp + 1] === 0x20 || buf[sp + 1] === 0x09) {
      return { records, malformed: true, hasNulInValue }
    }
    const lineBytes = buf.subarray(sp + 1, pos + len - 1)
    const eqIdx = lineBytes.indexOf(0x3d)
    if (eqIdx <= 0) {
      return { records, malformed: true, hasNulInValue }
    }
    const key = Buffer.from(lineBytes.subarray(0, eqIdx)).toString('utf8')
    const rawVal = lineBytes.subarray(eqIdx + 1)
    if (rawVal.includes(0)) hasNulInValue = true
    const val = Buffer.from(rawVal).toString('utf8')
    records[key] = val
    pos += len
  }
  return { records, malformed: false, hasNulInValue }
}

function hasWindowsDrivePrefix(p: string): boolean {
  return /^[a-zA-Z]:/.test(p)
}

function canonicalCollapseKey(rawPath: string): string {
  const slashNorm = rawPath.replace(/\\/g, '/')
  const joined = path.posix.normalize('/' + slashNorm).slice(1)
  return joined.replace(/\/+$/, '') || '.'
}

function checkEntryPathAndState(
  rawPath: string,
  kind: 'file' | 'directory' | 'symlink' | 'hardlink' | 'special',
  rawLinkname: string,
  state: {
    seenExact: Set<string>
    seenCanonical: Set<string>
    seenNfc: Map<string, string>
    symlinks: Map<string, string>
    files: Set<string>
    dirs: Set<string>
  }
): {
  violations: ContainmentViolationCode[]
  wouldEscape: boolean
  canonicalRelPath: string | null
} {
  const violations: ContainmentViolationCode[] = []
  let wouldEscape = false

  if (rawPath.includes('\0')) {
    violations.push('nul-byte-in-path')
  }
  const p = rawPath.split('\0')[0]
  if (p.length === 0) {
    violations.push('empty-path')
    return { violations, wouldEscape, canonicalRelPath: null }
  }
  if (p.startsWith('/') || p.startsWith('\\')) {
    violations.push('absolute-path')
    wouldEscape = true
  }
  if (hasWindowsDrivePrefix(p)) {
    violations.push('windows-drive-path')
    wouldEscape = true
  }
  if (p.includes('\\')) {
    violations.push('backslash-in-path')
  }

  // Analyze POSIX segments (and backslash-split segments for Windows-host traversal risk)
  const posixSegs = p.replace(/\\/g, '/').split('/')
  let depth = 0
  let wentNegative = false
  let hasDotDot = false
  for (const seg of posixSegs) {
    if (seg === '' || seg === '.') continue
    if (seg === '..') {
      hasDotDot = true
      depth -= 1
      if (depth < 0) wentNegative = true
    } else {
      depth += 1
    }
  }
  if (wentNegative) {
    violations.push('dotdot-escapes-dest')
    wouldEscape = true
  } else if (hasDotDot) {
    violations.push('dotdot-internal-noncanonical')
  }

  const normalized = path.posix.normalize(p.replace(/\\/g, '/').replace(/^\/+/, ''))
  const cleanRel = normalized.replace(/\/+$/, '')

  if (cleanRel === '.' || cleanRel === '') {
    if (kind !== 'directory') {
      violations.push('dot-root-replacement')
    } else if (kind === 'directory' && (rawPath === '' || rawPath === '/')) {
      violations.push('dot-root-replacement')
    }
  }

  // Check if any ancestor component of cleanRel is an existing symlink or file,
  // and record implicit ancestor directories so later file entries cannot
  // silently collide with an already-created directory.
  const implicitAncestors: string[] = []
  if (cleanRel !== '.' && cleanRel !== '') {
    const parts = cleanRel.split('/').filter(Boolean)
    for (let i = 1; i < parts.length; i++) {
      const prefix = parts.slice(0, i).join('/')
      if (state.symlinks.has(prefix)) {
        violations.push('symlink-parent-traversal')
        const target = state.symlinks.get(prefix)!
        if (target.startsWith('/') || target.startsWith('..')) {
          wouldEscape = true
        }
        break
      }
      if (state.files.has(prefix)) {
        violations.push('file-dir-conflict')
        break
      }
      implicitAncestors.push(prefix)
    }
  }

  // Check link target containment for symlinks and hardlinks
  if (kind === 'symlink' || kind === 'hardlink') {
    if (rawLinkname.includes('\0')) {
      violations.push('nul-byte-in-path')
    }
    const ln = rawLinkname.split('\0')[0]
    if (ln.startsWith('/') || ln.startsWith('\\') || hasWindowsDrivePrefix(ln)) {
      violations.push('link-absolute-target')
      wouldEscape = true
    }
    if (ln.includes('\\')) {
      violations.push('link-backslash')
    }
    const linkParts = ln.replace(/\\/g, '/').split('/')
    if (kind === 'hardlink') {
      if (linkParts.includes('..')) {
        violations.push('link-escapes-dest')
        wouldEscape = true
      }
    } else {
      const firstNamed = linkParts.findIndex((x) => x !== '' && x !== '.' && x !== '..')
      if (firstNamed !== -1 && linkParts.includes('..', firstNamed)) {
        violations.push('link-escapes-dest')
        wouldEscape = true
      }
      const entryDir = cleanRel.includes('/')
        ? path.posix.dirname(cleanRel)
        : '.'
      const resolved = path.posix.normalize(path.posix.join(entryDir, ln.replace(/\\/g, '/')))
      if (resolved === '..' || resolved.startsWith('../')) {
        violations.push('link-escapes-dest')
        wouldEscape = true
      }
    }
  }

  // Duplicate and collision tracking (skip '.' directory marker)
  if (cleanRel !== '.' && cleanRel !== '') {
    if (state.seenExact.has(rawPath)) {
      violations.push('duplicate-entry-exact')
    } else {
      const canonKey = canonicalCollapseKey(rawPath)
      if (state.seenCanonical.has(canonKey)) {
        violations.push('duplicate-entry-canonical-collision')
      }
      state.seenCanonical.add(canonKey)

      const nfcKey = canonKey.normalize('NFC')
      const prevRawForNfc = state.seenNfc.get(nfcKey)
      if (prevRawForNfc !== undefined && prevRawForNfc !== canonKey) {
        violations.push('unicode-nfc-nfd-collision')
      } else {
        state.seenNfc.set(nfcKey, canonKey)
      }
    }
    state.seenExact.add(rawPath)

    for (const anc of implicitAncestors) {
      state.dirs.add(anc)
    }
    if (kind === 'directory') {
      if (state.files.has(cleanRel)) {
        violations.push('file-dir-conflict')
      }
      state.dirs.add(cleanRel)
    } else if (kind === 'symlink') {
      state.symlinks.set(cleanRel, rawLinkname)
    } else {
      if (state.dirs.has(cleanRel)) {
        violations.push('file-dir-conflict')
      }
      state.files.add(cleanRel)
    }
  }

  return { violations, wouldEscape, canonicalRelPath: cleanRel }
}

export function evaluateTarStrict(buf: Uint8Array): OracleArchiveEvaluation {
  const tarEntries: ParsedTarEntryRecord[] = []
  const allViolations = new Set<ContainmentViolationCode>()
  const expectedSafePaths: string[] = []
  let wouldEscapeOnNaiveExtraction = false

  const state = {
    seenExact: new Set<string>(),
    seenCanonical: new Set<string>(),
    seenNfc: new Map<string, string>(),
    symlinks: new Map<string, string>(),
    files: new Set<string>(),
    dirs: new Set<string>(),
  }

  let off = 0
  let pendingPax: Record<string, string> | null = null
  let pendingPaxMalformed = false
  let pendingPaxHasNul = false
  let pendingGlobalPax: Record<string, string> | null = null
  let pendingGnuLongName: string | null = null
  let pendingGnuLongLink: string | null = null
  let sawNullBlock = false
  let index = 0
  let parseError: string | null = null

  const addViolation = (list: ContainmentViolationCode[], code: ContainmentViolationCode): void => {
    if (!list.includes(code)) list.push(code)
    allViolations.add(code)
  }

  while (off < buf.length) {
    if (off + 512 > buf.length) {
      allViolations.add('truncated-archive')
      parseError = 'truncated header block'
      break
    }

    if (isZeroBlock(buf, off)) {
      if (!sawNullBlock) {
        sawNullBlock = true
        off += 512
        continue
      }
      // Second consecutive null block -> clean EOF
      sawNullBlock = false
      off += 512
      break
    }

    if (sawNullBlock) {
      allViolations.add('trailing-entry-after-null-block')
      sawNullBlock = false
    }

    const expectedCksum = computeChecksum(buf, off)
    const declaredCksum = decodeOctal(buf, off + 148, 8)
    const blockViolations: ContainmentViolationCode[] = []
    if (declaredCksum === null || declaredCksum !== expectedCksum) {
      addViolation(blockViolations, 'bad-tar-checksum')
      parseError = 'bad tar checksum'
      break
    }

    const magic6 = Buffer.from(buf.subarray(off + 257, off + 263)).toString('ascii')
    const magic8 = Buffer.from(buf.subarray(off + 257, off + 265)).toString('ascii')
    let format: ParsedTarEntryRecord['format'] = 'unknown'
    if (magic6 === 'ustar\0') format = 'ustar'
    else if (magic8 === 'ustar  \0') format = 'gnu'
    else if (buf.subarray(off + 257, off + 265).every((b) => b === 0)) format = 'v7'
    else {
      addViolation(blockViolations, 'bad-tar-magic')
    }

    const tfByte = buf[off + 156]
    const typeflag = tfByte === 0 ? '\0' : String.fromCharCode(tfByte)
    const rawNameInfo = decodeCString(buf, off, 100)
    const rawPrefixInfo =
      format === 'ustar' ? decodeCString(buf, off + 345, 155) : { value: '', hasInnerNul: false }
    const rawLinkInfo = decodeCString(buf, off + 157, 100)
    const decodedSize = decodeOctal(buf, off + 124, 12)
    const decodedMode = decodeOctal(buf, off + 100, 8) ?? 0

    if (decodedSize === null) {
      addViolation(blockViolations, 'malformed-tar-size')
      parseError = 'malformed tar size'
      break
    }

    let size = decodedSize
    const ustarPrefix = rawPrefixInfo.value
    const ustarCombinedName = ustarPrefix ? `${ustarPrefix}/${rawNameInfo.value}` : rawNameInfo.value

    if (rawNameInfo.hasInnerNul || rawPrefixInfo.hasInnerNul || rawLinkInfo.hasInnerNul) {
      addViolation(blockViolations, 'nul-byte-in-path')
    }

    const isHeaderOnly =
      typeflag === '1' ||
      typeflag === '2' ||
      typeflag === '3' ||
      typeflag === '4' ||
      typeflag === '5' ||
      typeflag === '6'

    off += 512
    const paddedSize = Math.ceil(size / 512) * 512
    let bodySlice: Uint8Array = new Uint8Array(0)
    if (isHeaderOnly && size > 0 && off + paddedSize > buf.length) {
      addViolation(blockViolations, 'header-only-entry-with-body')
    } else {
      if (off + paddedSize > buf.length) {
        allViolations.add('truncated-archive')
        parseError = 'truncated entry body'
        break
      }
      bodySlice = buf.subarray(off, off + size)
      off += paddedSize
    }

    // Meta headers
    if (typeflag === 'x' || typeflag === 'g') {
      const parsed = parsePaxRecordsStrict(bodySlice)
      if (typeflag === 'g') {
        if (
          parsed.records.path !== undefined ||
          parsed.records.linkpath !== undefined ||
          parsed.records.size !== undefined
        ) {
          allViolations.add('pax-global-path-or-size')
        }
        if (parsed.malformed) allViolations.add('malformed-pax-record')
        if (parsed.hasNulInValue) allViolations.add('nul-byte-in-path')
        pendingGlobalPax = { ...(pendingGlobalPax ?? {}), ...parsed.records }
      } else {
        if (parsed.malformed) pendingPaxMalformed = true
        if (parsed.hasNulInValue) pendingPaxHasNul = true
        pendingPax = parsed.records
      }
      continue
    }

    if (typeflag === 'L' || typeflag === 'K') {
      const str = Buffer.from(bodySlice).toString('utf8')
      const nulIdx = str.indexOf('\0')
      const cleaned = nulIdx === -1 ? str : str.slice(0, nulIdx)
      if (nulIdx !== -1 && nulIdx < str.length - 1) {
        allViolations.add('nul-byte-in-path')
      }
      if (typeflag === 'L') pendingGnuLongName = cleaned
      else pendingGnuLongLink = cleaned
      continue
    }

    // Normal filesystem entry: combine ustar + GNU + PAX strictly and flag ambiguities
    const entryViolations: ContainmentViolationCode[] = [...blockViolations]
    if (pendingPaxMalformed) addViolation(entryViolations, 'malformed-pax-record')
    if (pendingPaxHasNul) addViolation(entryViolations, 'nul-byte-in-path')

    if (pendingPax?.path !== undefined && ustarPrefix !== '') {
      addViolation(entryViolations, 'ustar-prefix-with-pax-path')
    }
    if (pendingPax?.path !== undefined && pendingGnuLongName !== null) {
      addViolation(entryViolations, 'pax-and-gnu-conflict')
    }
    if (pendingPax?.linkpath !== undefined && pendingGnuLongLink !== null) {
      addViolation(entryViolations, 'pax-and-gnu-conflict')
    }

    // Strict PAX size check
    if (pendingPax?.size !== undefined) {
      if (!/^\d+$/.test(pendingPax.size)) {
        addViolation(entryViolations, 'malformed-pax-record')
      } else {
        size = Number(pendingPax.size)
      }
    }

    const effectiveName =
      pendingPax?.path ?? pendingGnuLongName ?? ustarCombinedName
    const effectiveLinkname =
      pendingPax?.linkpath ?? pendingGnuLongLink ?? rawLinkInfo.value

    if (size > 0 && isHeaderOnly) {
      addViolation(entryViolations, 'header-only-entry-with-body')
    }
    if (
      size > 0 &&
      (typeflag === '0' || typeflag === '\0') &&
      effectiveName.endsWith('/')
    ) {
      addViolation(entryViolations, 'dir-name-with-body')
    }

    let kind: ParsedTarEntryRecord['kind'] = 'file'
    if (typeflag === '5' || ((typeflag === '0' || typeflag === '\0') && effectiveName.endsWith('/'))) {
      kind = 'directory'
    } else if (typeflag === '2') {
      kind = 'symlink'
    } else if (typeflag === '1') {
      kind = 'hardlink'
    } else if (typeflag === '3' || typeflag === '4' || typeflag === '6') {
      kind = 'special'
    }

    const pathCheck = checkEntryPathAndState(
      effectiveName,
      kind,
      effectiveLinkname,
      state
    )
    for (const v of pathCheck.violations) addViolation(entryViolations, v)
    if (pathCheck.wouldEscape) wouldEscapeOnNaiveExtraction = true

    if (entryViolations.length === 0 && pathCheck.canonicalRelPath) {
      expectedSafePaths.push(pathCheck.canonicalRelPath)
    }

    tarEntries.push({
      index: index++,
      rawName: rawNameInfo.value,
      ustarPrefix,
      effectiveName,
      rawLinkname: rawLinkInfo.value,
      effectiveLinkname,
      typeflag,
      kind,
      size,
      mode: decodedMode,
      format,
      hasPax: pendingPax !== null,
      hasPaxGlobal: pendingGlobalPax !== null,
      hasGnuLongName: pendingGnuLongName !== null,
      hasGnuLongLink: pendingGnuLongLink !== null,
      bodyTextUtf8: Buffer.from(bodySlice).toString('utf8'),
      violations: entryViolations,
    })

    pendingPax = null
    pendingPaxMalformed = false
    pendingPaxHasNul = false
    pendingGnuLongName = null
    pendingGnuLongLink = null
  }

  if (sawNullBlock) {
    // Only 1 null block before EOF instead of canonical 2 blocks
    allViolations.add('single-null-block-eof')
  }

  const violations = Array.from(allViolations)
  return {
    kind: 'tar',
    strictAccept: violations.length === 0 && parseError === null,
    canonicalCoreSafe: violations.length === 0 && parseError === null,
    wouldEscapeOnNaiveExtraction,
    violations,
    tarEntries,
    zipEntries: [],
    expectedSafePaths,
    parseError,
  }
}

export function evaluateZipStrict(bufInput: Uint8Array): OracleArchiveEvaluation {
  const buf = Buffer.isBuffer(bufInput) ? bufInput : Buffer.from(bufInput)
  const zipEntries: ParsedZipEntryRecord[] = []
  const allViolations = new Set<ContainmentViolationCode>()
  const expectedSafePaths: string[] = []
  let wouldEscapeOnNaiveExtraction = false

  const failZip = (code: ContainmentViolationCode, msg: string): OracleArchiveEvaluation => {
    allViolations.add(code)
    return {
      kind: 'zip',
      strictAccept: false,
      canonicalCoreSafe: false,
      wouldEscapeOnNaiveExtraction: false,
      violations: Array.from(allViolations),
      tarEntries: [],
      zipEntries: [],
      expectedSafePaths: [],
      parseError: msg,
    }
  }

  if (buf.length < 22) {
    return failZip('bad-zip-eocd', 'ZIP buffer shorter than 22-byte EOCD')
  }

  let eocdOff = -1
  const minOff = Math.max(0, buf.length - 22 - 0xffff)
  for (let i = buf.length - 22; i >= minOff; i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      const commentLen = buf.readUInt16LE(i + 20)
      if (i + 22 + commentLen === buf.length) {
        eocdOff = i
        break
      }
    }
  }
  if (eocdOff === -1) {
    return failZip('bad-zip-eocd', 'EOCD signature not found')
  }

  const totalEntries = buf.readUInt16LE(eocdOff + 10)
  const cdSize = buf.readUInt32LE(eocdOff + 12)
  const cdOffset = buf.readUInt32LE(eocdOff + 16)
  if (cdOffset + cdSize > eocdOff) {
    return failZip('bad-zip-cd', 'Central directory overflows EOCD offset')
  }

  const state = {
    seenExact: new Set<string>(),
    seenCanonical: new Set<string>(),
    seenNfc: new Map<string, string>(),
    symlinks: new Map<string, string>(),
    files: new Set<string>(),
    dirs: new Set<string>(),
  }

  let cur = cdOffset
  for (let idx = 0; idx < totalEntries; idx++) {
    if (cur + 46 > cdOffset + cdSize) {
      return failZip('bad-zip-cd', `Truncated CD entry ${idx}`)
    }
    if (buf.readUInt32LE(cur) !== 0x02014b50) {
      return failZip('bad-zip-cd', `Invalid CD signature at entry ${idx}`)
    }
    const gpFlag = buf.readUInt16LE(cur + 8)
    const compressionMethod = buf.readUInt16LE(cur + 10)
    const declaredCrc32 = buf.readUInt32LE(cur + 16)
    const compSize = buf.readUInt32LE(cur + 20)
    const uncompSize = buf.readUInt32LE(cur + 24)
    const cdNameLen = buf.readUInt16LE(cur + 28)
    const cdExtraLen = buf.readUInt16LE(cur + 30)
    const cdCommentLen = buf.readUInt16LE(cur + 32)
    const extAttr = buf.readUInt32LE(cur + 38)
    const lfhOffset = buf.readUInt32LE(cur + 42)
    const cdRecordEnd = cur + 46 + cdNameLen + cdExtraLen + cdCommentLen
    if (cdRecordEnd > cdOffset + cdSize) {
      return failZip('bad-zip-cd', `CD entry ${idx} exceeds CD bounds`)
    }

    const cdNameRaw = buf.subarray(cur + 46, cur + 46 + cdNameLen)
    const cdExtraRaw = buf.subarray(cur + 46 + cdNameLen, cur + 46 + cdNameLen + cdExtraLen)
    const isUtf8 = (gpFlag & 0x0800) !== 0
    const cdName = isUtf8 ? cdNameRaw.toString('utf8') : cdNameRaw.toString('latin1')

    // Parse Info-ZIP Unicode Path Extra Field (0x7075)
    let unicodeExtraName: string | null = null
    let exPos = 0
    while (exPos + 4 <= cdExtraRaw.length) {
      const eid = cdExtraRaw.readUInt16LE(exPos)
      const esize = cdExtraRaw.readUInt16LE(exPos + 2)
      const dataStart = exPos + 4
      const dataEnd = dataStart + esize
      if (dataEnd > cdExtraRaw.length) break
      if (eid === 0x7075 && esize >= 5 && cdExtraRaw[dataStart] === 1) {
        const expectedCrc = cdExtraRaw.readUInt32LE(dataStart + 1)
        if (crc32(cdNameRaw) === expectedCrc) {
          unicodeExtraName = cdExtraRaw.subarray(dataStart + 5, dataEnd).toString('utf8')
        }
      }
      exPos = dataEnd
    }

    if (lfhOffset + 30 > cdOffset || buf.readUInt32LE(lfhOffset) !== 0x04034b50) {
      return failZip('bad-zip-lfh', `Invalid LFH at offset ${lfhOffset}`)
    }
    const lfhFlag = buf.readUInt16LE(lfhOffset + 6)
    const lfhNameLen = buf.readUInt16LE(lfhOffset + 26)
    const lfhExtraLen = buf.readUInt16LE(lfhOffset + 28)
    const lfhDataStart = lfhOffset + 30 + lfhNameLen + lfhExtraLen
    if (lfhDataStart + compSize > cdOffset) {
      return failZip('bad-zip-lfh', `LFH data overflows CD offset at entry ${idx}`)
    }
    const lfhNameRaw = buf.subarray(lfhOffset + 30, lfhOffset + 30 + lfhNameLen)
    const lfhIsUtf8 = (lfhFlag & 0x0800) !== 0
    const lfhName = lfhIsUtf8 ? lfhNameRaw.toString('utf8') : lfhNameRaw.toString('latin1')

    const entryViolations: ContainmentViolationCode[] = []
    if (lfhName !== cdName) {
      entryViolations.push('zip-lfh-cd-name-mismatch')
      allViolations.add('zip-lfh-cd-name-mismatch')
    }
    if (unicodeExtraName !== null && unicodeExtraName !== cdName) {
      entryViolations.push('zip-unicode-path-extra-override')
      allViolations.add('zip-unicode-path-extra-override')
    }

    const unixModeType = ((extAttr >>> 16) & 0o170000) >>> 0
    const isUnixSymlink = unixModeType === 0o120000
    const isDirectory = cdName.endsWith('/') || cdName.endsWith('\\')

    if (isUnixSymlink) {
      entryViolations.push('zip-unix-symlink-attr')
      allViolations.add('zip-unix-symlink-attr')
    }

    const effectiveName = unicodeExtraName ?? cdName
    const kind: 'file' | 'directory' | 'symlink' = isUnixSymlink
      ? 'symlink'
      : isDirectory
        ? 'directory'
        : 'file'
    const linkTarget = isUnixSymlink
      ? buf.subarray(lfhDataStart, lfhDataStart + compSize).toString('utf8')
      : ''

    // Verify CRC-32 for stored and deflated non-directory entries
    if (!isDirectory) {
      const payloadRaw = buf.subarray(lfhDataStart, lfhDataStart + compSize)
      let uncompressedBytes: Uint8Array | null = null
      if (compressionMethod === 0) {
        uncompressedBytes = payloadRaw
      } else if (compressionMethod === 8) {
        try {
          uncompressedBytes = zlib.inflateRawSync(payloadRaw)
        } catch {
          entryViolations.push('zip-bad-crc32')
          allViolations.add('zip-bad-crc32')
        }
      }
      if (uncompressedBytes !== null) {
        const computedCrc = crc32(uncompressedBytes)
        if (computedCrc !== declaredCrc32 >>> 0) {
          entryViolations.push('zip-bad-crc32')
          allViolations.add('zip-bad-crc32')
        }
      }
    }

    const pathCheck = checkEntryPathAndState(effectiveName, kind, linkTarget, state)
    for (const v of pathCheck.violations) {
      if (!entryViolations.includes(v)) entryViolations.push(v)
      allViolations.add(v)
    }
    if (pathCheck.wouldEscape) wouldEscapeOnNaiveExtraction = true

    if (entryViolations.length === 0 && pathCheck.canonicalRelPath) {
      expectedSafePaths.push(pathCheck.canonicalRelPath)
    }

    zipEntries.push({
      index: idx,
      cdName,
      lfhName,
      unicodeExtraName,
      effectiveName,
      compressionMethod,
      externalAttributes: extAttr,
      isDirectory,
      isUnixSymlink,
      uncompressedSize: uncompSize,
      compressedSize: compSize,
      violations: entryViolations,
    })

    cur = cdRecordEnd
  }

  const violations = Array.from(allViolations)
  return {
    kind: 'zip',
    strictAccept: violations.length === 0,
    canonicalCoreSafe: violations.length === 0,
    wouldEscapeOnNaiveExtraction,
    violations,
    tarEntries: [],
    zipEntries,
    expectedSafePaths,
    parseError: null,
  }
}

export function evaluateArchiveStrict(
  kind: 'tar' | 'zip',
  buf: Uint8Array
): OracleArchiveEvaluation {
  return kind === 'tar' ? evaluateTarStrict(buf) : evaluateZipStrict(buf)
}
