// Pure 32/128-bit BigInt strict RFC 4632 / 4291 / 5952 / 4007 / 6874 math oracle.
// Zero external dependencies; linear-time parsing with no backtracking regexes.

export type IpFamily = 4 | 6

export type ZoneGrammar = 'rfc6874-unreserved' | 'rfc6874-pct-encoded'

export type ZonedIpv6Policy = 'reject' | 'ignore'

export type ParseIpErrorCode =
  | 'empty-input'
  | 'invalid-ipv4-octet-count'
  | 'invalid-ipv4-octet'
  | 'ipv4-octet-out-of-range'
  | 'ipv4-zone-not-allowed'
  | 'zone-not-allowed-in-cidr'
  | 'empty-zone-id'
  | 'invalid-zone-id'
  | 'multiple-double-colons'
  | 'invalid-colon-placement'
  | 'invalid-ipv6-embedded-ipv4'
  | 'invalid-ipv6-hextet'
  | 'invalid-ipv6-group-count'
  | 'double-colon-zero-expansion'

export type ParseCidrErrorCode =
  | 'empty-input'
  | 'missing-prefix'
  | 'multiple-slashes'
  | 'zone-not-allowed-in-cidr'
  | 'invalid-address'
  | 'invalid-prefix'
  | 'prefix-out-of-range'

export interface ParsedIp {
  family: IpFamily
  value: bigint
  canonical: string
  zoneId: string | null
  isIpv4Mapped: boolean
}

export type ParseIpResult =
  | { ok: true; ip: ParsedIp }
  | { ok: false; code: ParseIpErrorCode; reason: string }

export interface ParsedCidr {
  family: IpFamily
  prefixLen: number
  mask: bigint
  network: bigint
  broadcast: bigint
  isCanonicalNetwork: boolean
  inputAddress: bigint
  canonicalNetwork: string
  canonicalBroadcast: string
  canonicalCidr: string
}

export type ParseCidrResult =
  | { ok: true; cidr: ParsedCidr }
  | { ok: false; code: ParseCidrErrorCode; reason: string; addressError?: ParseIpErrorCode }

export interface ParseIpOptions {
  allowZone?: boolean
  zoneGrammar?: ZoneGrammar
}

export interface ContainmentOptions {
  zonedIpv6Policy?: ZonedIpv6Policy
}

export interface OracleContainmentEvaluation {
  ipInput: string
  cidrInput: string
  ip: ParseIpResult
  cidr: ParseCidrResult
  strictContains: boolean | null
  maskedContains: boolean | null
  maskedContainsIgnoringZone: boolean | null
  zonedIpv6: boolean
  crossFamily: boolean
  nonCanonicalHostBits: boolean
}

export const IPV4_MAX = 0xffffffffn
export const IPV6_MAX = (1n << 128n) - 1n
export const MAX_CORPUS_INPUT_LENGTH = 128

const STRICT_DEC_OCTET_RE = /^(?:0|[1-9][0-9]{0,2})$/
const STRICT_PREFIX_LEN_RE = /^(?:0|[1-9][0-9]{0,2})$/
const STRICT_HEXTET_RE = /^[0-9A-Fa-f]{1,4}$/
const ZONE_UNRESERVED_RE = /^[A-Za-z0-9._~-]+$/
const ZONE_PCT_ENCODED_RE = /^(?:[A-Za-z0-9._~-]|%[0-9A-Fa-f]{2})+$/
const PCT25_ZONE_CANDIDATE_RE = /^25.+/

export function isPct25EncodedZoneCandidate(zoneId: string | null): boolean {
  return zoneId !== null && PCT25_ZONE_CANDIDATE_RE.test(zoneId)
}

export function formatIpv4Canonical(value: bigint): string {
  if (value < 0n || value > IPV4_MAX) {
    throw new RangeError(`IPv4 value out of range [0, 2^32 - 1]: ${value.toString()}`)
  }
  const a = Number((value >> 24n) & 0xffn)
  const b = Number((value >> 16n) & 0xffn)
  const c = Number((value >> 8n) & 0xffn)
  const d = Number(value & 0xffn)
  return `${a}.${b}.${c}.${d}`
}

export function formatIpv6Canonical(value: bigint, zoneId?: string | null): string {
  if (value < 0n || value > IPV6_MAX) {
    throw new RangeError(`IPv6 value out of range [0, 2^128 - 1]: ${value.toString()}`)
  }

  let base: string
  // RFC 5952 §5: format ::ffff:0:0/96 with dotted-quad low 32 bits for exact
  // parity with Python 3.12 ipaddress and Go 1.24 net/netip.
  if ((value >> 32n) === 0xffffn) {
    base = `::ffff:${formatIpv4Canonical(value & IPV4_MAX)}`
  } else {
    const hextets: number[] = new Array<number>(8)
    for (let i = 0; i < 8; i++) {
      const shift = BigInt((7 - i) * 16)
      hextets[i] = Number((value >> shift) & 0xffffn)
    }

    // RFC 5952 §4.2: compress the longest run of >= 2 zero hextets, breaking
    // equal-length ties strictly leftmost (curLen > bestLen).
    let bestStart = -1
    let bestLen = 0
    let curStart = -1
    let curLen = 0
    for (let i = 0; i < 8; i++) {
      if (hextets[i] === 0) {
        if (curStart === -1) {
          curStart = i
          curLen = 1
        } else {
          curLen += 1
        }
        if (curLen >= 2 && curLen > bestLen) {
          bestStart = curStart
          bestLen = curLen
        }
      } else {
        curStart = -1
        curLen = 0
      }
    }

    if (bestStart === -1) {
      base = hextets.map((h) => h.toString(16)).join(':')
    } else {
      const left = hextets
        .slice(0, bestStart)
        .map((h) => h.toString(16))
        .join(':')
      const right = hextets
        .slice(bestStart + bestLen)
        .map((h) => h.toString(16))
        .join(':')
      base = `${left}::${right}`
    }
  }

  if (zoneId !== undefined && zoneId !== null && zoneId.length > 0) {
    return `${base}%${zoneId}`
  }
  return base
}

export function formatIpCanonical(
  family: IpFamily,
  value: bigint,
  zoneId?: string | null
): string {
  if (family === 4) {
    if (zoneId !== undefined && zoneId !== null && zoneId.length > 0) {
      throw new RangeError('IPv4 addresses cannot carry a zone identifier')
    }
    return formatIpv4Canonical(value)
  }
  return formatIpv6Canonical(value, zoneId)
}

export function parseIpv4Strict(input: string): ParseIpResult {
  if (input.length === 0) {
    return { ok: false, code: 'empty-input', reason: 'IPv4 input is empty' }
  }
  if (input.includes('%')) {
    return {
      ok: false,
      code: 'ipv4-zone-not-allowed',
      reason: 'Zone identifiers are not permitted in IPv4 addresses',
    }
  }

  const parts = input.split('.')
  if (parts.length !== 4) {
    return {
      ok: false,
      code: 'invalid-ipv4-octet-count',
      reason: `Expected 4 dotted-decimal octets, got ${parts.length}`,
    }
  }

  let value = 0n
  for (let i = 0; i < 4; i++) {
    const part = parts[i]
    if (!STRICT_DEC_OCTET_RE.test(part)) {
      return {
        ok: false,
        code: 'invalid-ipv4-octet',
        reason: `Octet ${i} (${JSON.stringify(part)}) is not a canonical decimal integer without leading zeros`,
      }
    }
    const num = Number(part)
    if (num > 255) {
      return {
        ok: false,
        code: 'ipv4-octet-out-of-range',
        reason: `Octet ${i} (${num}) exceeds 255`,
      }
    }
    value = (value << 8n) | BigInt(num)
  }

  return {
    ok: true,
    ip: {
      family: 4,
      value,
      canonical: formatIpv4Canonical(value),
      zoneId: null,
      isIpv4Mapped: false,
    },
  }
}

function parseHextetSequence(
  tokens: string[],
  allowTrailingIpv4: boolean
):
  | { ok: true; hextets: number[] }
  | { ok: false; code: ParseIpErrorCode; reason: string } {
  const hextets: number[] = []
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i]
    if (tok.length === 0) {
      return {
        ok: false,
        code: 'invalid-colon-placement',
        reason: 'Unexpected empty hextet token',
      }
    }
    if (tok.includes('.')) {
      const isFinalToken = i === tokens.length - 1
      if (!allowTrailingIpv4 || !isFinalToken) {
        return {
          ok: false,
          code: 'invalid-ipv6-embedded-ipv4',
          reason: `Embedded IPv4 tail is only permitted as the final IPv6 token (${JSON.stringify(tok)})`,
        }
      }
      const v4 = parseIpv4Strict(tok)
      if (!v4.ok) {
        return {
          ok: false,
          code: 'invalid-ipv6-embedded-ipv4',
          reason: `Invalid embedded IPv4 tail ${JSON.stringify(tok)}: ${v4.reason}`,
        }
      }
      hextets.push(Number((v4.ip.value >> 16n) & 0xffffn))
      hextets.push(Number(v4.ip.value & 0xffffn))
    } else {
      if (!STRICT_HEXTET_RE.test(tok)) {
        return {
          ok: false,
          code: 'invalid-ipv6-hextet',
          reason: `Invalid IPv6 hextet ${JSON.stringify(tok)}`,
        }
      }
      hextets.push(Number.parseInt(tok, 16))
    }
  }
  return { ok: true, hextets }
}

export function parseIpv6Strict(
  input: string,
  options: ParseIpOptions = {}
): ParseIpResult {
  if (input.length === 0) {
    return { ok: false, code: 'empty-input', reason: 'IPv6 input is empty' }
  }
  if (!input.includes(':')) {
    return {
      ok: false,
      code: 'invalid-ipv6-hextet',
      reason: 'IPv6 address must contain at least one colon',
    }
  }

  const allowZone = options.allowZone ?? true
  const zoneGrammar = options.zoneGrammar ?? 'rfc6874-unreserved'

  let addrPart = input
  let zoneId: string | null = null
  const pctIndex = input.indexOf('%')
  if (pctIndex !== -1) {
    if (!allowZone) {
      return {
        ok: false,
        code: 'zone-not-allowed-in-cidr',
        reason: 'Zone identifiers are not permitted in CIDR prefixes',
      }
    }
    addrPart = input.slice(0, pctIndex)
    const rawZone = input.slice(pctIndex + 1)
    if (rawZone.length === 0) {
      return {
        ok: false,
        code: 'empty-zone-id',
        reason: 'IPv6 zone identifier after "%" cannot be empty',
      }
    }
    const zoneRe =
      zoneGrammar === 'rfc6874-pct-encoded' ? ZONE_PCT_ENCODED_RE : ZONE_UNRESERVED_RE
    if (!zoneRe.test(rawZone)) {
      return {
        ok: false,
        code: 'invalid-zone-id',
        reason: `IPv6 zone identifier ${JSON.stringify(rawZone)} violates ${zoneGrammar} grammar`,
      }
    }
    zoneId = rawZone
  }

  if (addrPart.length === 0 || !addrPart.includes(':')) {
    return {
      ok: false,
      code: 'invalid-colon-placement',
      reason: 'Missing IPv6 address before zone identifier',
    }
  }

  const doubleColonParts = addrPart.split('::')
  if (doubleColonParts.length > 2) {
    return {
      ok: false,
      code: 'multiple-double-colons',
      reason: 'IPv6 address may contain at most one "::" compression marker',
    }
  }

  const hasDoubleColon = doubleColonParts.length === 2
  let leftTokens: string[]
  let rightTokens: string[]

  if (hasDoubleColon) {
    const [leftStr, rightStr] = doubleColonParts
    if (
      leftStr.startsWith(':') ||
      leftStr.endsWith(':') ||
      rightStr.startsWith(':') ||
      rightStr.endsWith(':')
    ) {
      return {
        ok: false,
        code: 'invalid-colon-placement',
        reason: 'Invalid adjacent or boundary single colon next to "::"',
      }
    }
    leftTokens = leftStr.length === 0 ? [] : leftStr.split(':')
    rightTokens = rightStr.length === 0 ? [] : rightStr.split(':')
  } else {
    if (addrPart.startsWith(':') || addrPart.endsWith(':')) {
      return {
        ok: false,
        code: 'invalid-colon-placement',
        reason: 'Leading or trailing single colon in uncompressed IPv6 address',
      }
    }
    leftTokens = addrPart.split(':')
    rightTokens = []
  }

  const leftParsed = parseHextetSequence(leftTokens, !hasDoubleColon)
  if (!leftParsed.ok) {
    return leftParsed
  }
  const rightParsed = parseHextetSequence(rightTokens, hasDoubleColon)
  if (!rightParsed.ok) {
    return rightParsed
  }

  let allHextets: number[]
  if (hasDoubleColon) {
    const presentCount = leftParsed.hextets.length + rightParsed.hextets.length
    if (presentCount === 8) {
      return {
        ok: false,
        code: 'double-colon-zero-expansion',
        reason: 'RFC 4291 §2.2 requires "::" to compress at least one 16-bit zero group',
      }
    }
    if (presentCount > 8) {
      return {
        ok: false,
        code: 'invalid-ipv6-group-count',
        reason: `IPv6 address has too many 16-bit groups (${presentCount})`,
      }
    }
    const zeroFill = new Array<number>(8 - presentCount).fill(0)
    allHextets = [...leftParsed.hextets, ...zeroFill, ...rightParsed.hextets]
  } else {
    if (leftParsed.hextets.length !== 8) {
      return {
        ok: false,
        code: 'invalid-ipv6-group-count',
        reason: `Uncompressed IPv6 address must have 8 groups, got ${leftParsed.hextets.length}`,
      }
    }
    allHextets = leftParsed.hextets
  }

  let value = 0n
  for (let i = 0; i < 8; i++) {
    value = (value << 16n) | BigInt(allHextets[i])
  }

  const isIpv4Mapped = (value >> 32n) === 0xffffn
  return {
    ok: true,
    ip: {
      family: 6,
      value,
      canonical: formatIpv6Canonical(value, zoneId),
      zoneId,
      isIpv4Mapped,
    },
  }
}

export function parseIpStrict(
  input: string,
  options: ParseIpOptions = {}
): ParseIpResult {
  if (input.length === 0) {
    return { ok: false, code: 'empty-input', reason: 'IP input is empty' }
  }
  if (input.includes(':')) {
    return parseIpv6Strict(input, options)
  }
  return parseIpv4Strict(input)
}

export function parseCidrStrict(input: string): ParseCidrResult {
  if (input.length === 0) {
    return { ok: false, code: 'empty-input', reason: 'CIDR input is empty' }
  }

  const firstSlash = input.indexOf('/')
  if (firstSlash === -1) {
    return {
      ok: false,
      code: 'missing-prefix',
      reason: 'CIDR must include a "/<prefix-length>" suffix',
    }
  }
  if (input.indexOf('/', firstSlash + 1) !== -1) {
    return {
      ok: false,
      code: 'multiple-slashes',
      reason: 'CIDR must contain exactly one "/" delimiter',
    }
  }

  const addrPart = input.slice(0, firstSlash)
  const prefixPart = input.slice(firstSlash + 1)

  if (addrPart.includes('%')) {
    return {
      ok: false,
      code: 'zone-not-allowed-in-cidr',
      reason: 'Zone identifiers are not permitted in CIDR prefixes',
    }
  }

  const parsedAddr = parseIpStrict(addrPart, { allowZone: false })
  if (!parsedAddr.ok) {
    return {
      ok: false,
      code: 'invalid-address',
      reason: `Invalid CIDR address component: ${parsedAddr.reason}`,
      addressError: parsedAddr.code,
    }
  }

  if (!STRICT_PREFIX_LEN_RE.test(prefixPart)) {
    return {
      ok: false,
      code: 'invalid-prefix',
      reason: `Invalid CIDR prefix length ${JSON.stringify(prefixPart)}`,
    }
  }

  const prefixLen = Number(prefixPart)
  const bitWidth = parsedAddr.ip.family === 4 ? 32 : 128
  if (prefixLen < 0 || prefixLen > bitWidth) {
    return {
      ok: false,
      code: 'prefix-out-of-range',
      reason: `CIDR prefix length /${prefixLen} exceeds IPv${parsedAddr.ip.family} width (${bitWidth})`,
    }
  }

  const allOnes = parsedAddr.ip.family === 4 ? IPV4_MAX : IPV6_MAX
  const mask =
    prefixLen === 0 ? 0n : (allOnes << BigInt(bitWidth - prefixLen)) & allOnes
  const network = parsedAddr.ip.value & mask
  const broadcast = network | (allOnes ^ mask)
  const isCanonicalNetwork = parsedAddr.ip.value === network
  const canonicalNetwork = formatIpCanonical(parsedAddr.ip.family, network)
  const canonicalBroadcast = formatIpCanonical(parsedAddr.ip.family, broadcast)

  return {
    ok: true,
    cidr: {
      family: parsedAddr.ip.family,
      prefixLen,
      mask,
      network,
      broadcast,
      isCanonicalNetwork,
      inputAddress: parsedAddr.ip.value,
      canonicalNetwork,
      canonicalBroadcast,
      canonicalCidr: `${canonicalNetwork}/${prefixLen}`,
    },
  }
}

export function strictCidrContains(
  ip: ParsedIp,
  cidr: ParsedCidr,
  options: ContainmentOptions = {}
): boolean {
  if (!cidr.isCanonicalNetwork) {
    return false
  }
  if (ip.family !== cidr.family) {
    return false
  }
  const zonePolicy = options.zonedIpv6Policy ?? 'reject'
  if (ip.zoneId !== null && zonePolicy === 'reject') {
    return false
  }
  return (ip.value & cidr.mask) === cidr.network
}

export function maskedCidrContains(
  ip: ParsedIp,
  cidr: ParsedCidr,
  options: ContainmentOptions = {}
): boolean {
  if (ip.family !== cidr.family) {
    return false
  }
  const zonePolicy = options.zonedIpv6Policy ?? 'reject'
  if (ip.zoneId !== null && zonePolicy === 'reject') {
    return false
  }
  return (ip.value & cidr.mask) === cidr.network
}

export function evaluateContainment(
  ipInput: string,
  cidrInput: string,
  options: ParseIpOptions & ContainmentOptions = {}
): OracleContainmentEvaluation {
  const ip = parseIpStrict(ipInput, options)
  const cidr = parseCidrStrict(cidrInput)
  const zonePolicy = options.zonedIpv6Policy ?? 'reject'

  const strictContains =
    ip.ok && cidr.ok && cidr.cidr.isCanonicalNetwork
      ? strictCidrContains(ip.ip, cidr.cidr, { zonedIpv6Policy: zonePolicy })
      : null

  const maskedContains =
    ip.ok && cidr.ok
      ? maskedCidrContains(ip.ip, cidr.cidr, { zonedIpv6Policy: zonePolicy })
      : null

  const maskedContainsIgnoringZone =
    ip.ok && cidr.ok
      ? maskedCidrContains(ip.ip, cidr.cidr, { zonedIpv6Policy: 'ignore' })
      : null

  return {
    ipInput,
    cidrInput,
    ip,
    cidr,
    strictContains,
    maskedContains,
    maskedContainsIgnoringZone,
    zonedIpv6: ip.ok && ip.ip.family === 6 && ip.ip.zoneId !== null,
    crossFamily: ip.ok && cidr.ok && ip.ip.family !== cidr.cidr.family,
    nonCanonicalHostBits: cidr.ok && !cidr.cidr.isCanonicalNetwork,
  }
}
