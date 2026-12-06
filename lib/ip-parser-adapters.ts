// Normalized tri-state containment adapters and auxiliary API probes for the
// 5 npm CIDR/IP libraries under study:
//   - ipaddr.js@2.5.0
//   - netmask@2.1.2
//   - ip-cidr@4.0.2 (ESM-only -> loaded via TS-safe dynamic import())
//   - cidr-matcher@2.1.1 (public API only)
//   - range_check@4.1.0 (loaded via TS-safe dynamic import() -> dist/index.mjs,
//     avoiding keverw/range_check#46 ERR_REQUIRE_ESM on older Node 20.x releases)

import fs from 'node:fs'
import path from 'node:path'
import { pathToFileURL } from 'node:url'
import ipaddr from 'ipaddr.js'
import { Netmask } from 'netmask'
import Matcher from 'cidr-matcher'
import type IPCIDRClass from 'ip-cidr'
import type * as RangeCheckNamespace from 'range_check'
import { MAX_CORPUS_INPUT_LENGTH } from './ip-math-oracle'

export type ParserLibraryId =
  | 'ipaddr.js'
  | 'netmask'
  | 'ip-cidr'
  | 'cidr-matcher'
  | 'range_check'

export type ContainmentOutcome =
  | 'match'
  | 'no-match'
  | 'invalid-cidr'
  | 'invalid-ip'
  | 'invalid-or-error'

export interface AdapterMetadata {
  crossFamilyThrow?: boolean
  threwInContains?: boolean
  invalidIpSwallowed?: boolean
  mayHaveSwallowedInvalidIp?: boolean
  threwUncaught?: boolean
  inputLengthCapExceeded?: boolean
  isRange?: boolean
  isIP?: boolean
  isRangeContradiction?: boolean
  isIpContradiction?: boolean
  cidrNormalized?: string
  rangeStart?: string
  rangeEnd?: string
}

export interface AdapterContainmentResult {
  status: ContainmentOutcome
  value: boolean | null
  error: string | null
  metadata?: AdapterMetadata
}

export interface IpParserAdapter {
  id: ParserLibraryId
  version: string
  loadMode: 'cjs-require' | 'esm-dynamic-import'
  contains(ip: string, cidr: string): AdapterContainmentResult
}

export interface AuxiliaryApiProbesReport {
  ipaddrIsIpv4Bug222: {
    invalidOctalInput: string
    isIpv4Threw: boolean
    isIpv4Error: string | null
    isValidResult: boolean
    outOfRangeOctetInput: string
    outOfRangeIsIpv4Result: boolean | null
    ipv6SixDigitInput: string
    ipv6IsIpv6Result: boolean | null
  }
  ipaddrProcessUnwrap: Array<{
    input: string
    kind: string | null
    isIpv4Mapped: boolean | null
    processed: string | null
    rfc5952: string | null
    error: string | null
  }>
  netmaskNormalization: Array<{
    input: string
    valid: boolean
    toString: string | null
    base: string | null
    bitmask: number | null
    error: string | null
  }>
  ipCidrMutationProbes: Array<{
    input: string
    valid: boolean
    toString: string | null
    start: string | null
    end: string | null
    size: string | null
    error: string | null
  }>
  rangeCheckNormalization: Array<{
    input: string
    isIP: boolean
    storeIP: string | null
    displayIP: string | null
  }>
}

type IpCidrModule = { default: typeof IPCIDRClass }
type RangeCheckModule = typeof RangeCheckNamespace

// TypeScript compiles static `import(specifier)` down to `require()` when
// `"module": "CommonJS"`. Indirect `new Function` preserves native ESM import()
// at runtime across both Node 20.x and Node 22.x.
const nativeDynamicImport = new Function(
  'specifier',
  'return import(specifier)'
) as <T>(specifier: string) => Promise<T>

let cachedIpCidrClass: typeof IPCIDRClass | null = null
let cachedRangeCheckModule: RangeCheckModule | null = null

export function isWithinInputLengthCap(input: string): boolean {
  return input.length <= MAX_CORPUS_INPUT_LENGTH
}

function formatErrorMessage(err: unknown): string {
  if (err instanceof Error) {
    return err.message
  }
  return String(err)
}

interface PackageMeta {
  dir: string
  version: string
  main?: string
  exports?: unknown
}

function locatePackageMeta(pkgName: string): PackageMeta | null {
  try {
    const pkgJsonPath = require.resolve(`${pkgName}/package.json`)
    const parsed = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8')) as {
      version?: string
      main?: string
      exports?: unknown
    }
    return {
      dir: path.dirname(pkgJsonPath),
      version: typeof parsed.version === 'string' ? parsed.version : 'unknown',
      main: typeof parsed.main === 'string' ? parsed.main : undefined,
      exports: parsed.exports,
    }
  } catch {
    // Packages with restricted "exports" (e.g. range_check@4.1.0) reject
    // require.resolve('<pkg>/package.json') with ERR_PACKAGE_PATH_NOT_EXPORTED.
    // Walk upward from the resolved entrypoint to find the owning package.json.
  }

  try {
    let cur = path.dirname(require.resolve(pkgName))
    for (let depth = 0; depth < 5; depth++) {
      const candidate = path.join(cur, 'package.json')
      if (fs.existsSync(candidate)) {
        const parsed = JSON.parse(fs.readFileSync(candidate, 'utf8')) as {
          name?: string
          version?: string
          main?: string
          exports?: unknown
        }
        if (parsed.name === pkgName) {
          return {
            dir: cur,
            version: typeof parsed.version === 'string' ? parsed.version : 'unknown',
            main: typeof parsed.main === 'string' ? parsed.main : undefined,
            exports: parsed.exports,
          }
        }
      }
      const parent = path.dirname(cur)
      if (parent === cur) {
        break
      }
      cur = parent
    }
  } catch {
    // Fall through to unknown
  }

  return null
}

function readPackageVersion(pkgName: string): string {
  return locatePackageMeta(pkgName)?.version ?? 'unknown'
}

function resolveEsmEntryUrl(pkgName: string): string | null {
  const meta = locatePackageMeta(pkgName)
  if (!meta) {
    return null
  }
  const exportsObj = meta.exports as Record<string, unknown> | undefined
  const dotExport = exportsObj && typeof exportsObj === 'object' ? exportsObj['.'] : undefined
  if (dotExport && typeof dotExport === 'object') {
    const importEntry = (dotExport as { import?: unknown }).import
    if (typeof importEntry === 'string') {
      return pathToFileURL(path.resolve(meta.dir, importEntry)).href
    }
  }
  if (meta.main) {
    return pathToFileURL(path.resolve(meta.dir, meta.main)).href
  }
  return null
}

async function importEsmPackage<T>(pkgName: string): Promise<T> {
  try {
    return await nativeDynamicImport<T>(pkgName)
  } catch (err) {
    // Native ESM import() ignores NODE_PATH (used by isolated tsc --outDir builds).
    // Fall back to resolving the package's ESM entry file via CJS require.resolve().
    const entryUrl = resolveEsmEntryUrl(pkgName)
    if (entryUrl !== null) {
      return await nativeDynamicImport<T>(entryUrl)
    }
    throw err
  }
}

function checkLengthCap(ip: string, cidr: string): AdapterContainmentResult | null {
  if (!isWithinInputLengthCap(ip) || !isWithinInputLengthCap(cidr)) {
    return {
      status: 'invalid-or-error',
      value: null,
      error: `Input exceeds MAX_CORPUS_INPUT_LENGTH (${MAX_CORPUS_INPUT_LENGTH})`,
      metadata: { inputLengthCapExceeded: true },
    }
  }
  return null
}

export async function loadIpCidrClass(): Promise<typeof IPCIDRClass> {
  if (cachedIpCidrClass === null) {
    const mod = await importEsmPackage<IpCidrModule>('ip-cidr')
    cachedIpCidrClass = mod.default
  }
  return cachedIpCidrClass
}

export async function loadRangeCheckModule(): Promise<RangeCheckModule> {
  if (cachedRangeCheckModule === null) {
    cachedRangeCheckModule = await importEsmPackage<RangeCheckModule>('range_check')
  }
  return cachedRangeCheckModule
}

function createIpaddrAdapter(): IpParserAdapter {
  return {
    id: 'ipaddr.js',
    version: readPackageVersion('ipaddr.js'),
    loadMode: 'cjs-require',
    contains(ip: string, cidr: string): AdapterContainmentResult {
      const capErr = checkLengthCap(ip, cidr)
      if (capErr !== null) {
        return capErr
      }

      let parsedCidr: [ipaddr.IPv4 | ipaddr.IPv6, number]
      try {
        parsedCidr = ipaddr.parseCIDR(cidr)
      } catch (err) {
        return {
          status: 'invalid-cidr',
          value: null,
          error: formatErrorMessage(err),
        }
      }

      let parsedIp: ipaddr.IPv4 | ipaddr.IPv6
      try {
        parsedIp = ipaddr.parse(ip)
      } catch (err) {
        return {
          status: 'invalid-ip',
          value: null,
          error: formatErrorMessage(err),
        }
      }

      // Guard against ipaddr.js throwing on cross-family .match() even though
      // both inputs parsed validly (never misclassify as invalid-ip).
      if (parsedIp.kind() !== parsedCidr[0].kind()) {
        let rawError: string | null = null
        try {
          parsedIp.match(parsedCidr)
        } catch (err) {
          rawError = formatErrorMessage(err)
        }
        return {
          status: 'no-match',
          value: false,
          error: rawError,
          metadata: { crossFamilyThrow: true },
        }
      }

      try {
        const matched = parsedIp.match(parsedCidr)
        return {
          status: matched ? 'match' : 'no-match',
          value: matched,
          error: null,
        }
      } catch (err) {
        return {
          status: 'invalid-or-error',
          value: null,
          error: formatErrorMessage(err),
        }
      }
    },
  }
}

function createNetmaskAdapter(): IpParserAdapter {
  return {
    id: 'netmask',
    version: readPackageVersion('netmask'),
    loadMode: 'cjs-require',
    contains(ip: string, cidr: string): AdapterContainmentResult {
      const capErr = checkLengthCap(ip, cidr)
      if (capErr !== null) {
        return capErr
      }

      let block: Netmask
      try {
        block = new Netmask(cidr)
      } catch (err) {
        return {
          status: 'invalid-cidr',
          value: null,
          error: formatErrorMessage(err),
        }
      }

      try {
        const matched = block.contains(ip)
        return {
          status: matched ? 'match' : 'no-match',
          value: matched,
          error: null,
          metadata: {
            cidrNormalized: block.toString(),
          },
        }
      } catch (err) {
        return {
          status: 'invalid-ip',
          value: null,
          error: formatErrorMessage(err),
          metadata: {
            threwInContains: true,
            cidrNormalized: block.toString(),
          },
        }
      }
    },
  }
}

function createIpCidrAdapter(IPCIDR: typeof IPCIDRClass): IpParserAdapter {
  return {
    id: 'ip-cidr',
    version: readPackageVersion('ip-cidr'),
    loadMode: 'esm-dynamic-import',
    contains(ip: string, cidr: string): AdapterContainmentResult {
      const capErr = checkLengthCap(ip, cidr)
      if (capErr !== null) {
        return capErr
      }

      let block: IPCIDRClass
      try {
        block = new IPCIDR(cidr)
      } catch (err) {
        return {
          status: 'invalid-cidr',
          value: null,
          error: formatErrorMessage(err),
        }
      }

      const rangeStart = block.start<string>()
      const rangeEnd = block.end<string>()
      const cidrNormalized = block.toString()

      try {
        const matched = block.contains(ip)
        if (matched) {
          return {
            status: 'match',
            value: true,
            error: null,
            metadata: { cidrNormalized, rangeStart, rangeEnd },
          }
        }
        // IPCIDR.contains() catches internal parse exceptions and silently
        // returns false; check IPCIDR.isValidAddress(ip) to separate genuine
        // no-match from swallowed invalid-ip.
        let validAddr = false
        try {
          validAddr = IPCIDR.isValidAddress(ip)
        } catch {
          validAddr = false
        }
        if (!validAddr) {
          return {
            status: 'invalid-ip',
            value: null,
            error: 'Invalid IP address (swallowed by IPCIDR.contains)',
            metadata: {
              invalidIpSwallowed: true,
              cidrNormalized,
              rangeStart,
              rangeEnd,
            },
          }
        }
        return {
          status: 'no-match',
          value: false,
          error: null,
          metadata: { cidrNormalized, rangeStart, rangeEnd },
        }
      } catch (err) {
        return {
          status: 'invalid-or-error',
          value: null,
          error: formatErrorMessage(err),
          metadata: { cidrNormalized, rangeStart, rangeEnd },
        }
      }
    },
  }
}

function createCidrMatcherAdapter(): IpParserAdapter {
  return {
    id: 'cidr-matcher',
    version: readPackageVersion('cidr-matcher'),
    loadMode: 'cjs-require',
    contains(ip: string, cidr: string): AdapterContainmentResult {
      const capErr = checkLengthCap(ip, cidr)
      if (capErr !== null) {
        return capErr
      }

      let matcher: Matcher
      try {
        matcher = new Matcher([cidr])
      } catch (err) {
        return {
          status: 'invalid-cidr',
          value: null,
          error: formatErrorMessage(err),
        }
      }

      // Public API only (do NOT import transitive ip6addr): Matcher.contains()
      // catches parse errors internally and returns false (node-cidr-matcher#16),
      // so a no-match result cannot distinguish a valid miss from a swallowed
      // invalid IP without invoking internal dependencies.
      try {
        const matched = matcher.contains(ip)
        return {
          status: matched ? 'match' : 'no-match',
          value: matched,
          error: null,
          metadata: matched ? undefined : { mayHaveSwallowedInvalidIp: true },
        }
      } catch (err) {
        return {
          status: 'invalid-or-error',
          value: null,
          error: formatErrorMessage(err),
        }
      }
    },
  }
}

function createRangeCheckAdapter(rangeCheck: RangeCheckModule): IpParserAdapter {
  return {
    id: 'range_check',
    version: readPackageVersion('range_check'),
    loadMode: 'esm-dynamic-import',
    contains(ip: string, cidr: string): AdapterContainmentResult {
      const capErr = checkLengthCap(ip, cidr)
      if (capErr !== null) {
        return capErr
      }

      // Record auxiliary isRange / isIP diagnostics WITHOUT gating inRange(),
      // so internal contradictions (isRange === false while inRange === true)
      // remain fully visible.
      let isRangeFlag = false
      try {
        isRangeFlag = rangeCheck.isRange(cidr)
      } catch {
        isRangeFlag = false
      }

      let isIpFlag = false
      try {
        isIpFlag = rangeCheck.isIP(ip)
      } catch {
        isIpFlag = false
      }

      try {
        const matched = rangeCheck.inRange(ip, cidr)
        return {
          status: matched ? 'match' : 'no-match',
          value: matched,
          error: null,
          metadata: {
            isRange: isRangeFlag,
            isIP: isIpFlag,
            isRangeContradiction: matched && !isRangeFlag,
            isIpContradiction: matched && !isIpFlag,
          },
        }
      } catch (err) {
        // Captures uncaught bare-IP IPv6 ip6.normalize() throws cleanly.
        return {
          status: 'invalid-or-error',
          value: null,
          error: formatErrorMessage(err),
          metadata: {
            threwUncaught: true,
            isRange: isRangeFlag,
            isIP: isIpFlag,
          },
        }
      }
    },
  }
}

export async function loadIpParserAdapters(): Promise<IpParserAdapter[]> {
  const [IPCIDR, rangeCheck] = await Promise.all([
    loadIpCidrClass(),
    loadRangeCheckModule(),
  ])
  return [
    createIpaddrAdapter(),
    createNetmaskAdapter(),
    createIpCidrAdapter(IPCIDR),
    createCidrMatcherAdapter(),
    createRangeCheckAdapter(rangeCheck),
  ]
}

export async function runAuxiliaryApiProbes(): Promise<AuxiliaryApiProbesReport> {
  const [IPCIDR, rangeCheck] = await Promise.all([
    loadIpCidrClass(),
    loadRangeCheckModule(),
  ])

  // 1. ipaddr.js#222 probe (IPv4.isIPv4 throws on '08.0.0.1' and accepts '1024.0.0.1')
  let isIpv4Threw = false
  let isIpv4Error: string | null = null
  try {
    ipaddr.IPv4.isIPv4('08.0.0.1')
  } catch (err) {
    isIpv4Threw = true
    isIpv4Error = formatErrorMessage(err)
  }

  let outOfRangeIsIpv4Result: boolean | null = null
  try {
    outOfRangeIsIpv4Result = ipaddr.IPv4.isIPv4('1024.0.0.1')
  } catch {
    outOfRangeIsIpv4Result = null
  }

  let ipv6IsIpv6Result: boolean | null = null
  try {
    ipv6IsIpv6Result = ipaddr.IPv6.isIPv6('200001::1')
  } catch {
    ipv6IsIpv6Result = null
  }

  // 2. ipaddr.process() & RFC 5952 formatting probes
  const processInputs = [
    '::ffff:127.0.0.1',
    '::127.0.0.1',
    '2001:db8:0:1:1:1:1:1',
    '2001:db8:0:0:1:0:0:1',
    'fe80::1%eth0',
    '0177.0.0.1',
  ]
  const ipaddrProcessUnwrap = processInputs.map((input) => {
    try {
      const parsed = ipaddr.parse(input)
      const processed = ipaddr.process(input).toString()
      const isMapped =
        parsed.kind() === 'ipv6'
          ? (parsed as ipaddr.IPv6).isIPv4MappedAddress()
          : false
      const rfc5952 =
        parsed.kind() === 'ipv6'
          ? (parsed as ipaddr.IPv6).toRFC5952String()
          : parsed.toString()
      return {
        input,
        kind: parsed.kind(),
        isIpv4Mapped: isMapped,
        processed,
        rfc5952,
        error: null,
      }
    } catch (err) {
      return {
        input,
        kind: null,
        isIpv4Mapped: null,
        processed: null,
        rfc5952: null,
        error: formatErrorMessage(err),
      }
    }
  })

  // 3. netmask normalization probes
  const netmaskInputs = [
    '2001:db8:0:1:1:1:1:1/128',
    '2001:db8:0:0:1:0:0:1/128',
    '10.0.0.5/8',
    '127.1',
    '10/8',
    '10.0.0.0/',
    '10.0.0.0/-1',
  ]
  const netmaskNormalization = netmaskInputs.map((input) => {
    try {
      const nm = new Netmask(input)
      return {
        input,
        valid: true,
        toString: nm.toString(),
        base: nm.base,
        bitmask: nm.bitmask,
        error: null,
      }
    } catch (err) {
      return {
        input,
        valid: false,
        toString: null,
        base: null,
        bitmask: null,
        error: formatErrorMessage(err),
      }
    }
  })

  // 4. ip-cidr mutation & formatting probes
  const ipCidrInputs = [
    '::ffff:10.0.0.0/104',
    '::ffff:1.0.0.0/104',
    '2001:db8::1.2.3.0/24',
    '2001:db8::10.0.0.0/120',
    '2001:db8:0:1:1:1:1:1/128',
    '10.0.0.5/8',
    '2001:db8::/32/64',
  ]
  const ipCidrMutationProbes = ipCidrInputs.map((input) => {
    try {
      const block = new IPCIDR(input)
      return {
        input,
        valid: true,
        toString: block.toString(),
        start: block.start<string>(),
        end: block.end<string>(),
        size: String(block.size),
        error: null,
      }
    } catch (err) {
      return {
        input,
        valid: false,
        toString: null,
        start: null,
        end: null,
        size: null,
        error: formatErrorMessage(err),
      }
    }
  })

  // 5. range_check storeIP / displayIP probes (explicitly narrowed)
  const rcNormInputs = [
    '2001:db8:0:1:1:1:1:1',
    '2001:db8:0:0:1:0:0:1',
    '::ffff:127.0.0.1',
    '::127.0.0.1',
    'fe80::1%eth0',
    '2001:db8::1.2.3.4',
    '0177.0.0.1',
    '127.1',
  ]
  const rangeCheckNormalization = rcNormInputs.map((input) => {
    const isIpVal = rangeCheck.isIP(input)
    const rawStored: unknown = rangeCheck.storeIP(input)
    const rawDisplay: unknown = rangeCheck.displayIP(input)
    return {
      input,
      isIP: isIpVal,
      storeIP: typeof rawStored === 'string' && rawStored.length > 0 ? rawStored : null,
      displayIP:
        typeof rawDisplay === 'string' && rawDisplay.length > 0 ? rawDisplay : null,
    }
  })

  return {
    ipaddrIsIpv4Bug222: {
      invalidOctalInput: '08.0.0.1',
      isIpv4Threw,
      isIpv4Error,
      isValidResult: ipaddr.IPv4.isValid('08.0.0.1'),
      outOfRangeOctetInput: '1024.0.0.1',
      outOfRangeIsIpv4Result,
      ipv6SixDigitInput: '200001::1',
      ipv6IsIpv6Result,
    },
    ipaddrProcessUnwrap,
    netmaskNormalization,
    ipCidrMutationProbes,
    rangeCheckNormalization,
  }
}
