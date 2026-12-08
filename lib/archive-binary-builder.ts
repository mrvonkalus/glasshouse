// Raw deterministic binary TAR (v7 / ustar / PAX x,g / GNU L,K) and ZIP
// (LFH + Central Directory + EOCD) archive builders.
//
// Builds exact byte-level archives with valid checksums and CRC-32 values so
// adversarial, boundary, and dialect-specific headers are preserved verbatim
// without being sanitized by high-level archive writers.

import zlib from 'node:zlib'

export type TarTypeFlag =
  | '0'
  | '1'
  | '2'
  | '3'
  | '4'
  | '5'
  | '6'
  | '7'
  | '\0'
  | 'x'
  | 'g'
  | 'L'
  | 'K'

export type TarFormat = 'ustar' | 'gnu' | 'v7'

export interface TarEntrySpec {
  name: string
  ustarName?: string
  ustarPrefix?: string
  typeflag?: TarTypeFlag
  linkname?: string
  ustarLinkname?: string
  content?: string | Uint8Array
  mode?: number
  uid?: number
  gid?: number
  mtime?: number
  uname?: string
  gname?: string
  devmajor?: number
  devminor?: number
  format?: TarFormat
  declaredSize?: number
  badChecksum?: boolean
  pax?: Record<string, string>
  rawPaxBody?: string | Uint8Array
  paxGlobal?: Record<string, string>
  gnuLongName?: string
  gnuLongLink?: string
  metaOrder?: 'pax-then-gnu' | 'gnu-then-pax'
}

export interface TarArchiveSpec {
  kind: 'tar'
  entries: TarEntrySpec[]
  trailerBlocks?: 0 | 1 | 2
  trailingEntryAfterNullBlock?: TarEntrySpec
}

export interface ZipEntrySpec {
  cdName: string
  lfhName?: string
  content?: string | Uint8Array
  compression?: 'store' | 'deflate'
  utf8Flag?: boolean
  unicodePathExtra?: string
  unicodePathLocation?: 'cd' | 'lfh' | 'both'
  unicodePathCrcOverride?: number
  externalAttributes?: number
  versionMadeBy?: number
  isDirectory?: boolean
  declaredUncompressedSize?: number
  declaredCrc32?: number
  comment?: string
}

export interface ZipArchiveSpec {
  kind: 'zip'
  entries: ZipEntrySpec[]
  comment?: string
}

export type ArchiveSpec = TarArchiveSpec | ZipArchiveSpec

const DEFAULT_TAR_MTIME = 1_700_000_000
const DEFAULT_DOS_TIME = 0
const DEFAULT_DOS_DATE = ((2024 - 1980) << 9) | (1 << 5) | 1

// Deterministic IEEE 802.3 CRC-32 table (works identically across Node 20/22).
const CRC32_TABLE = (() => {
  const table = new Uint32Array(256)
  for (let i = 0; i < 256; i++) {
    let c = i
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1
    }
    table[i] = c >>> 0
  }
  return table
})()

export function crc32(data: Uint8Array): number {
  let c = 0xffffffff
  for (let i = 0; i < data.length; i++) {
    c = CRC32_TABLE[(c ^ data[i]) & 0xff] ^ (c >>> 8)
  }
  return (c ^ 0xffffffff) >>> 0
}

export function toBytes(data: string | Uint8Array | undefined): Uint8Array {
  if (data === undefined) return new Uint8Array(0)
  if (typeof data === 'string') return Buffer.from(data, 'utf8')
  return data
}

function padTo512(data: Uint8Array): Uint8Array {
  if (data.length === 0) return new Uint8Array(0)
  const rem = data.length % 512
  if (rem === 0) return data
  const out = new Uint8Array(data.length + (512 - rem))
  out.set(data, 0)
  return out
}

function writeRawBytes(
  block: Uint8Array,
  offset: number,
  maxLen: number,
  value: string | Uint8Array
): void {
  const bytes = typeof value === 'string' ? Buffer.from(value, 'utf8') : value
  const copyLen = Math.min(bytes.length, maxLen)
  block.set(bytes.subarray(0, copyLen), offset)
}

function encodeOctalField(
  block: Uint8Array,
  offset: number,
  width: number,
  value: number
): void {
  const safeVal = Math.max(0, Math.floor(value))
  const oct = safeVal.toString(8)
  const maxDigits = width - 2
  const padded =
    oct.length >= maxDigits
      ? oct.slice(-maxDigits)
      : '0'.repeat(maxDigits - oct.length) + oct
  const field = `${padded} \0`
  Buffer.from(field, 'ascii').copy(block, offset, 0, width)
}

export function computeTarHeaderChecksum(block: Uint8Array): number {
  let sum = 8 * 0x20
  for (let i = 0; i < 148; i++) sum += block[i]
  for (let i = 156; i < 512; i++) sum += block[i]
  return sum
}

export function buildRawTarBlock(fields: {
  name: string
  prefix?: string
  typeflag: TarTypeFlag
  linkname?: string
  mode: number
  uid: number
  gid: number
  size: number
  mtime: number
  uname?: string
  gname?: string
  devmajor?: number
  devminor?: number
  format: TarFormat
  badChecksum?: boolean
}): Uint8Array {
  const block = new Uint8Array(512)
  writeRawBytes(block, 0, 100, fields.name)
  encodeOctalField(block, 100, 8, fields.mode & 0o7777)
  encodeOctalField(block, 108, 8, fields.uid)
  encodeOctalField(block, 116, 8, fields.gid)
  encodeOctalField(block, 124, 12, fields.size)
  encodeOctalField(block, 136, 12, fields.mtime)

  // Placeholder spaces in checksum field during calculation
  block.fill(0x20, 148, 156)

  block[156] = fields.typeflag === '\0' ? 0 : fields.typeflag.charCodeAt(0)
  if (fields.linkname !== undefined && fields.linkname.length > 0) {
    writeRawBytes(block, 157, 100, fields.linkname)
  }

  if (fields.format === 'ustar') {
    Buffer.from('ustar\0' + '00', 'ascii').copy(block, 257)
  } else if (fields.format === 'gnu') {
    Buffer.from('ustar  \0', 'ascii').copy(block, 257)
  }

  if (fields.format !== 'v7') {
    if (fields.uname) writeRawBytes(block, 265, 32, fields.uname)
    if (fields.gname) writeRawBytes(block, 297, 32, fields.gname)
    encodeOctalField(block, 329, 8, fields.devmajor ?? 0)
    encodeOctalField(block, 337, 8, fields.devminor ?? 0)
    if (fields.prefix && fields.format === 'ustar') {
      writeRawBytes(block, 345, 155, fields.prefix)
    }
  }

  const cksum = computeTarHeaderChecksum(block)
  encodeOctalField(block, 148, 8, fields.badChecksum ? cksum ^ 0x55 : cksum)
  return block
}

export function formatPaxRecord(key: string, value: string): string {
  const rest = ` ${key}=${value}\n`
  const restLen = Buffer.byteLength(rest, 'utf8')
  let digits = 1
  while (digits + restLen >= Math.pow(10, digits)) {
    digits += 1
  }
  const totalLen = digits + restLen
  return `${totalLen}${rest}`
}

export function encodePaxPayload(records: Record<string, string>): Uint8Array {
  let out = ''
  for (const key of Object.keys(records)) {
    out += formatPaxRecord(key, records[key])
  }
  return Buffer.from(out, 'utf8')
}

function sanitizeMetaDisplayPath(prefix: string, name: string): string {
  const clean = name.replace(/[\0/]+/g, '_').slice(0, 60) || 'entry'
  return `${prefix}/${clean}`
}

function encodeTarEntryChunks(entry: TarEntrySpec): Uint8Array[] {
  const chunks: Uint8Array[] = []
  const format: TarFormat = entry.format ?? 'ustar'
  const typeflag: TarTypeFlag = entry.typeflag ?? '0'
  const body = toBytes(entry.content)
  const declaredSize = entry.declaredSize ?? body.length
  const mode =
    entry.mode ??
    (typeflag === '5' ? 0o755 : typeflag === '2' ? 0o777 : 0o644)

  const emitPax = (records: Record<string, string> | undefined, rawBody: string | Uint8Array | undefined, isGlobal: boolean): void => {
    if (records === undefined && rawBody === undefined) return
    const payload =
      rawBody !== undefined ? toBytes(rawBody) : encodePaxPayload(records!)
    const hdr = buildRawTarBlock({
      name: isGlobal
        ? 'pax_global_header'
        : sanitizeMetaDisplayPath('PaxHeader', entry.name),
      typeflag: isGlobal ? 'g' : 'x',
      mode: 0o644,
      uid: 0,
      gid: 0,
      size: payload.length,
      mtime: entry.mtime ?? DEFAULT_TAR_MTIME,
      format: 'ustar',
    })
    chunks.push(hdr)
    if (payload.length > 0) chunks.push(padTo512(payload))
  }

  const emitGnuLong = (value: string | undefined, kind: 'L' | 'K'): void => {
    if (value === undefined) return
    // GNU LongName/LongLink payloads conventionally end with a trailing NUL byte.
    const raw = Buffer.concat([Buffer.from(value, 'utf8'), Buffer.from([0])])
    const hdr = buildRawTarBlock({
      name: '././@LongLink',
      typeflag: kind,
      mode: 0o644,
      uid: 0,
      gid: 0,
      size: raw.length,
      mtime: 0,
      format: 'gnu',
    })
    chunks.push(hdr)
    chunks.push(padTo512(raw))
  }

  if (entry.paxGlobal !== undefined) {
    emitPax(entry.paxGlobal, undefined, true)
  }

  const metaOrder = entry.metaOrder ?? 'pax-then-gnu'
  if (metaOrder === 'pax-then-gnu') {
    emitPax(entry.pax, entry.rawPaxBody, false)
    emitGnuLong(entry.gnuLongName, 'L')
    emitGnuLong(entry.gnuLongLink, 'K')
  } else {
    emitGnuLong(entry.gnuLongName, 'L')
    emitGnuLong(entry.gnuLongLink, 'K')
    emitPax(entry.pax, entry.rawPaxBody, false)
  }

  const hdrBlock = buildRawTarBlock({
    name: entry.ustarName ?? entry.name,
    prefix: entry.ustarPrefix,
    typeflag,
    linkname: entry.ustarLinkname ?? entry.linkname,
    mode,
    uid: entry.uid ?? 1000,
    gid: entry.gid ?? 1000,
    size: declaredSize,
    mtime: entry.mtime ?? DEFAULT_TAR_MTIME,
    uname: entry.uname ?? 'user',
    gname: entry.gname ?? 'group',
    devmajor: entry.devmajor ?? 0,
    devminor: entry.devminor ?? 0,
    format,
    badChecksum: entry.badChecksum,
  })
  chunks.push(hdrBlock)

  if (body.length > 0) {
    chunks.push(padTo512(body))
  }
  return chunks
}

export function buildTarArchive(spec: TarArchiveSpec): Buffer {
  const chunks: Uint8Array[] = []
  for (const entry of spec.entries) {
    chunks.push(...encodeTarEntryChunks(entry))
  }
  const trailerBlocks = spec.trailerBlocks ?? 2
  if (spec.trailingEntryAfterNullBlock) {
    chunks.push(new Uint8Array(512))
    chunks.push(...encodeTarEntryChunks(spec.trailingEntryAfterNullBlock))
    if (trailerBlocks > 0) {
      chunks.push(new Uint8Array(512 * trailerBlocks))
    }
  } else if (trailerBlocks > 0) {
    chunks.push(new Uint8Array(512 * trailerBlocks))
  }
  return Buffer.concat(chunks)
}

function isAsciiString(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    if (s.charCodeAt(i) > 0x7f) return false
  }
  return true
}

function buildInfoZipUnicodePathExtraField(
  originalCdNameBytes: Uint8Array,
  unicodeName: string,
  crcOverride?: number
): Buffer {
  const unicodeBytes = Buffer.from(unicodeName, 'utf8')
  const nameCrc = crcOverride ?? crc32(originalCdNameBytes)
  const dataLen = 1 + 4 + unicodeBytes.length
  const field = Buffer.alloc(4 + dataLen)
  field.writeUInt16LE(0x7075, 0) // Info-ZIP Unicode Path Extra Field ID
  field.writeUInt16LE(dataLen, 2)
  field.writeUInt8(1, 4) // version 1
  field.writeUInt32LE(nameCrc >>> 0, 5)
  unicodeBytes.copy(field, 9)
  return field
}

export function buildZipArchive(spec: ZipArchiveSpec): Buffer {
  const localChunks: Buffer[] = []
  const centralChunks: Buffer[] = []
  let offset = 0

  for (const entry of spec.entries) {
    const isDir = entry.isDirectory ?? entry.cdName.endsWith('/')
    const rawContent = isDir ? new Uint8Array(0) : toBytes(entry.content)
    const compressionMethod = entry.compression === 'deflate' ? 8 : 0
    const compressed =
      compressionMethod === 8 && rawContent.length > 0
        ? zlib.deflateRawSync(rawContent)
        : rawContent
    const actualCrc = entry.declaredCrc32 ?? crc32(rawContent)
    const uncompSize = entry.declaredUncompressedSize ?? rawContent.length
    const compSize = compressed.length

    const cdNameBytes = Buffer.from(entry.cdName, 'utf8')
    const lfhNameStr = entry.lfhName ?? entry.cdName
    const lfhNameBytes = Buffer.from(lfhNameStr, 'utf8')
    const commentBytes = entry.comment ? Buffer.from(entry.comment, 'utf8') : Buffer.alloc(0)

    const needsUtf8 =
      entry.utf8Flag ??
      (!isAsciiString(entry.cdName) ||
        !isAsciiString(lfhNameStr) ||
        (entry.comment ? !isAsciiString(entry.comment) : false))
    const gpFlag = needsUtf8 ? 0x0800 : 0

    let lfhExtra: Buffer = Buffer.alloc(0)
    let cdExtra: Buffer = Buffer.alloc(0)
    if (entry.unicodePathExtra !== undefined) {
      const loc = entry.unicodePathLocation ?? 'both'
      const ef = buildInfoZipUnicodePathExtraField(
        cdNameBytes,
        entry.unicodePathExtra,
        entry.unicodePathCrcOverride
      )
      if (loc === 'lfh' || loc === 'both') lfhExtra = ef
      if (loc === 'cd' || loc === 'both') cdExtra = ef
    }

    // 1. Local File Header (30 bytes + lfhName + lfhExtra)
    const lfh = Buffer.alloc(30 + lfhNameBytes.length + lfhExtra.length)
    lfh.writeUInt32LE(0x04034b50, 0)
    lfh.writeUInt16LE(20, 4) // version needed
    lfh.writeUInt16LE(gpFlag, 6)
    lfh.writeUInt16LE(compressionMethod, 8)
    lfh.writeUInt16LE(DEFAULT_DOS_TIME, 10)
    lfh.writeUInt16LE(DEFAULT_DOS_DATE, 12)
    lfh.writeUInt32LE(actualCrc >>> 0, 14)
    lfh.writeUInt32LE(compSize >>> 0, 18)
    lfh.writeUInt32LE(uncompSize >>> 0, 22)
    lfh.writeUInt16LE(lfhNameBytes.length, 26)
    lfh.writeUInt16LE(lfhExtra.length, 28)
    lfhNameBytes.copy(lfh, 30)
    if (lfhExtra.length > 0) lfhExtra.copy(lfh, 30 + lfhNameBytes.length)

    const lfhOffset = offset
    localChunks.push(lfh)
    const payloadBuf = Buffer.from(compressed)
    localChunks.push(payloadBuf)
    offset += lfh.length + payloadBuf.length

    // 2. Central Directory Header (46 bytes + cdName + cdExtra + comment)
    const extAttrs =
      entry.externalAttributes ??
      (isDir ? ((0o040755 << 16) | 0x10) >>> 0 : (0o100644 << 16) >>> 0)
    const verMadeBy = entry.versionMadeBy ?? 0x0314 // Unix (3), zip spec 2.0 (20)

    const cdh = Buffer.alloc(
      46 + cdNameBytes.length + cdExtra.length + commentBytes.length
    )
    cdh.writeUInt32LE(0x02014b50, 0)
    cdh.writeUInt16LE(verMadeBy, 4)
    cdh.writeUInt16LE(20, 6)
    cdh.writeUInt16LE(gpFlag, 8)
    cdh.writeUInt16LE(compressionMethod, 10)
    cdh.writeUInt16LE(DEFAULT_DOS_TIME, 12)
    cdh.writeUInt16LE(DEFAULT_DOS_DATE, 14)
    cdh.writeUInt32LE(actualCrc >>> 0, 16)
    cdh.writeUInt32LE(compSize >>> 0, 20)
    cdh.writeUInt32LE(uncompSize >>> 0, 24)
    cdh.writeUInt16LE(cdNameBytes.length, 28)
    cdh.writeUInt16LE(cdExtra.length, 30)
    cdh.writeUInt16LE(commentBytes.length, 32)
    cdh.writeUInt16LE(0, 34) // disk number start
    cdh.writeUInt16LE(0, 36) // internal file attrs
    cdh.writeUInt32LE(extAttrs >>> 0, 38)
    cdh.writeUInt32LE(lfhOffset >>> 0, 42)
    cdNameBytes.copy(cdh, 46)
    if (cdExtra.length > 0) cdExtra.copy(cdh, 46 + cdNameBytes.length)
    if (commentBytes.length > 0) {
      commentBytes.copy(cdh, 46 + cdNameBytes.length + cdExtra.length)
    }
    centralChunks.push(cdh)
  }

  const cdBuf = Buffer.concat(centralChunks)
  const cdOffset = offset
  const zipComment = spec.comment ? Buffer.from(spec.comment, 'utf8') : Buffer.alloc(0)
  const eocd = Buffer.alloc(22 + zipComment.length)
  eocd.writeUInt32LE(0x06054b50, 0)
  eocd.writeUInt16LE(0, 4) // disk number
  eocd.writeUInt16LE(0, 6) // disk where CD starts
  eocd.writeUInt16LE(spec.entries.length, 8)
  eocd.writeUInt16LE(spec.entries.length, 10)
  eocd.writeUInt32LE(cdBuf.length >>> 0, 12)
  eocd.writeUInt32LE(cdOffset >>> 0, 16)
  eocd.writeUInt16LE(zipComment.length, 20)
  if (zipComment.length > 0) zipComment.copy(eocd, 22)

  return Buffer.concat([...localChunks, cdBuf, eocd])
}

export function buildArchiveBytes(spec: ArchiveSpec): Buffer {
  return spec.kind === 'tar' ? buildTarArchive(spec) : buildZipArchive(spec)
}
