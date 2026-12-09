'use strict'

// Deterministic 14-category CIDR/IP containment & normalization differential
// harness (Glasshouse Milestone 3 — Hunt B).
//
// 3-tier verification architecture:
//   Tier 1: Pure 32/128-bit BigInt strict RFC 4632/4291/5952/4007/6874 oracle
//           (lib/ip-math-oracle.ts)
//   Tier 2: Batched Python 3 `ipaddress` & Go `net/netip` cross-runtime oracles
//           (lib/ip-cross-runtime-oracles.ts + lib/oracles/netip_oracle.go)
//   Tier 3: 5 pinned npm libraries via normalized tri-state adapters
//           (lib/ip-parser-adapters.ts): ipaddr.js@2.5.0, netmask@2.1.2,
//           ip-cidr@4.0.2, cidr-matcher@2.1.1, range_check@4.1.0.

import {
  MAX_CORPUS_INPUT_LENGTH,
  evaluateContainment,
  formatIpv4Canonical,
  formatIpv6Canonical,
  parseIpStrict,
  type OracleContainmentEvaluation,
} from '../lib/ip-math-oracle'
import {
  runGoNetipOracleBatch,
  runPythonIpOracleBatch,
  type CrossRuntimeOracleResult,
  type GoNetipOracleRow,
  type PythonIpOracleRow,
} from '../lib/ip-cross-runtime-oracles'
import {
  loadIpParserAdapters,
  runAuxiliaryApiProbes,
  type AdapterContainmentResult,
  type AuxiliaryApiProbesReport,
  type IpParserAdapter,
  type ParserLibraryId,
} from '../lib/ip-parser-adapters'

const { makeRand } = require('../lib/rand') as {
  makeRand: (seed?: number) => {
    rnd: () => number
    int: (n: number) => number
    pick: <T>(arr: readonly T[]) => T
  }
}

export type CorpusCategory =
  | 'canonical-core'
  | 'ipv4-mapped-ipv6'
  | 'ipv4-compat-and-embedded'
  | 'non-canonical-ipv4-inet-aton'
  | 'leading-zeros-and-invalid-octal'
  | 'non-canonical-cidr-host-bits'
  | 'extreme-prefix-boundaries'
  | 'ipv6-zone-ids'
  | 'ipv6-compression-and-hextets'
  | 'whitespace-and-control'
  | 'malformed-and-missing-masks'
  | 'overflow-and-out-of-range'
  | 'cross-family'
  | 'seeded-fuzzer'

export type TaxonomyBucket =
  | 'canonical-core-agreement'
  | 'documented-dialect'
  | 'known-upstream'
  | 'candidate-novel-correctness-drift'
  | 'unclassified'

export interface CorpusCase {
  id: string
  category: CorpusCategory
  ip: string
  cidr: string
  note?: string
}

export interface DriftClassification {
  bucket: Exclude<TaxonomyBucket, 'canonical-core-agreement'>
  ruleId: string
  summary: string
  reference: string
}

export interface DriftSample {
  caseId: string
  category: CorpusCategory
  library: ParserLibraryId
  ip: string
  cidr: string
  oracleExpected: string
  libraryStatus: AdapterContainmentResult['status']
  libraryValue: boolean | null
  libraryError: string | null
  classification: DriftClassification
}

export interface DriftRuleSummary {
  bucket: Exclude<TaxonomyBucket, 'canonical-core-agreement'>
  ruleId: string
  libraries: ParserLibraryId[]
  curatedCount: number
  fuzzedCount: number
  totalCount: number
  summary: string
  reference: string
  sample: {
    caseId: string
    category: CorpusCategory
    library: ParserLibraryId
    ip: string
    cidr: string
    oracleExpected: string
    libraryStatus: AdapterContainmentResult['status']
    libraryError: string | null
  }
}

export interface OracleParitySummary {
  pythonStatus: 'available' | 'unavailable'
  pythonVersion: string | null
  pythonReason: string | null
  goStatus: 'available' | 'unavailable'
  goVersion: string | null
  goReason: string | null
  goOraclePath: string | null
  strictNonZonedCanonicalChecked: number
  strictNonZonedAllChecked: number
  pythonStrictParityMismatches: number
  goStrictParityMismatches: number
  threeWayCanonicalFormattingMismatches: number
  documentedOracleBoundaries: {
    zonedIpv6ContainmentSplit: number
    pythonAcceptsZonedCidr: number
    pythonAcceptsLeadingZeroPrefix: number
    pythonAcceptsBareOrDottedMaskCidr: number
    permissiveZoneCharactersSplit: number
  }
  unexpectedOracleMismatches: Array<{
    caseId: string
    ip: string
    cidr: string
    oracle: 'python' | 'go'
    detail: string
  }>
}

export interface CidrDifferentialReport {
  name: string
  seed: number
  fuzzCount: number
  maxInputLength: number
  provenance: {
    nodeVersion: string
    platform: string
    libraries: Array<{
      id: ParserLibraryId
      version: string
      loadMode: IpParserAdapter['loadMode']
    }>
    pythonOracle: {
      status: 'available' | 'unavailable'
      version: string | null
      reason: string | null
    }
    goOracle: {
      status: 'available' | 'unavailable'
      version: string | null
      reason: string | null
      oraclePath: string | null
    }
  }
  totals: {
    curatedCases: number
    fuzzedCases: number
    totalCases: number
    totalAdapterEvaluations: number
    categoryCounts: Record<CorpusCategory, number>
  }
  canonicalCoreBaseline: {
    curatedCases: number
    curatedUnanimousAgreement: number
    curatedDisagreements: number
    fuzzedCanonicalCases: number
    fuzzedCanonicalUnanimousAgreement: number
    fuzzedCanonicalDisagreements: number
    combinedCanonicalCases: number
    combinedUnanimousAgreement: number
    combinedDisagreements: number
  }
  oracleParity: OracleParitySummary
  taxonomyCounts: {
    documentedDialect: number
    knownUpstream: number
    candidateNovelCorrectnessDrift: number
    unclassified: number
    totalClassifiedDisagreements: number
  }
  perLibrarySummary: Record<
    ParserLibraryId,
    {
      agreements: number
      documentedDialect: number
      knownUpstream: number
      candidateNovelCorrectnessDrift: number
      unclassified: number
    }
  >
  ruleSummaries: DriftRuleSummary[]
  unclassifiedSamples: DriftSample[]
  auxiliaryProbes: AuxiliaryApiProbesReport
}

export interface BuildCidrReportOptions {
  seed?: number
  fuzzCount?: number
  skipExternalOracles?: boolean
}

export const DEFAULT_FUZZ_SEED = 4040
export const DEFAULT_FUZZ_COUNT = 2000

const ALL_CATEGORIES: readonly CorpusCategory[] = [
  'canonical-core',
  'ipv4-mapped-ipv6',
  'ipv4-compat-and-embedded',
  'non-canonical-ipv4-inet-aton',
  'leading-zeros-and-invalid-octal',
  'non-canonical-cidr-host-bits',
  'extreme-prefix-boundaries',
  'ipv6-zone-ids',
  'ipv6-compression-and-hextets',
  'whitespace-and-control',
  'malformed-and-missing-masks',
  'overflow-and-out-of-range',
  'cross-family',
  'seeded-fuzzer',
]

export function buildCuratedMatrix(): CorpusCase[] {
  const cases: CorpusCase[] = []
  let seq = 1
  const add = (category: CorpusCategory, ip: string, cidr: string, note?: string): void => {
    if (ip.length > MAX_CORPUS_INPUT_LENGTH || cidr.length > MAX_CORPUS_INPUT_LENGTH) {
      throw new Error(`Curated case exceeds ${MAX_CORPUS_INPUT_LENGTH} chars: ${ip} | ${cidr}`)
    }
    cases.push({
      id: `C${String(seq++).padStart(3, '0')}`,
      category,
      ip,
      cidr,
      note,
    })
  }

  // Category 1: Canonical RFC 4632 IPv4 & RFC 4291/5952 IPv6 baseline (26 cases)
  add('canonical-core', '10.0.0.0', '10.0.0.0/8', 'v4 /8 network lower bound')
  add('canonical-core', '10.0.0.1', '10.0.0.0/8', 'v4 /8 interior')
  add('canonical-core', '10.255.255.255', '10.0.0.0/8', 'v4 /8 broadcast upper bound')
  add('canonical-core', '9.255.255.255', '10.0.0.0/8', 'v4 /8 lower neighbor')
  add('canonical-core', '11.0.0.0', '10.0.0.0/8', 'v4 /8 upper neighbor')
  add('canonical-core', '192.168.1.0', '192.168.1.0/24', 'v4 /24 network')
  add('canonical-core', '192.168.1.42', '192.168.1.0/24', 'v4 /24 interior')
  add('canonical-core', '192.168.1.255', '192.168.1.0/24', 'v4 /24 broadcast')
  add('canonical-core', '192.168.2.0', '192.168.1.0/24', 'v4 /24 outside')
  add('canonical-core', '192.0.2.0', '192.0.2.0/31', 'RFC 3021 /31 low')
  add('canonical-core', '192.0.2.1', '192.0.2.0/31', 'RFC 3021 /31 high')
  add('canonical-core', '192.0.2.2', '192.0.2.0/31', 'RFC 3021 /31 outside')
  add('canonical-core', '127.0.0.1', '127.0.0.1/32', 'v4 /32 match')
  add('canonical-core', '127.0.0.2', '127.0.0.1/32', 'v4 /32 miss')
  add('canonical-core', '2001:db8::', '2001:db8::/32', 'v6 /32 lower bound')
  add('canonical-core', '2001:db8::1', '2001:db8::/32', 'v6 /32 interior')
  add('canonical-core', '2001:db8:ffff:ffff:ffff:ffff:ffff:ffff', '2001:db8::/32', 'v6 /32 upper bound')
  add('canonical-core', '2001:db7:ffff:ffff:ffff:ffff:ffff:ffff', '2001:db8::/32', 'v6 /32 lower neighbor')
  add('canonical-core', '2001:db9::', '2001:db8::/32', 'v6 /32 upper neighbor')
  add('canonical-core', '2001:db8:abcd::1234', '2001:db8:abcd::/48', 'v6 /48 match')
  add('canonical-core', '2001:db8:abce::1', '2001:db8:abcd::/48', 'v6 /48 miss')
  add('canonical-core', 'fe80::1', 'fe80::/64', 'v6 /64 match')
  add('canonical-core', 'fe80:0:0:1::1', 'fe80::/64', 'v6 /64 miss')
  add('canonical-core', '2001:db8::', '2001:db8::/127', 'RFC 6164 /127 low')
  add('canonical-core', '2001:db8::1', '2001:db8::/127', 'RFC 6164 /127 high')
  add('canonical-core', '2001:db8::2', '2001:db8::/127', 'RFC 6164 /127 outside')

  // Category 2: IPv4-mapped IPv6 dotted & hex (18 cases)
  add('ipv4-mapped-ipv6', '::ffff:127.0.0.1', '127.0.0.0/8', 'mapped dotted vs v4 CIDR')
  add('ipv4-mapped-ipv6', '::FFFF:127.0.0.1', '127.0.0.0/8', 'uppercase mapped dotted vs v4 CIDR')
  add('ipv4-mapped-ipv6', '0:0:0:0:0:ffff:127.0.0.1', '127.0.0.0/8', 'expanded mapped dotted vs v4 CIDR')
  add('ipv4-mapped-ipv6', '::ffff:7f00:1', '127.0.0.0/8', 'mapped hex vs v4 CIDR')
  add('ipv4-mapped-ipv6', '::ffff:1.2.3.4', '1.0.0.0/8', '1-digit mapped dotted vs v4 CIDR')
  add('ipv4-mapped-ipv6', '::ffff:10.0.0.1', '10.0.0.0/8', '2-digit mapped dotted vs v4 CIDR')
  add('ipv4-mapped-ipv6', '::ffff:127.0.0.1', '::ffff:7f00:0/104', 'mapped dotted vs mapped hex CIDR')
  add('ipv4-mapped-ipv6', '::ffff:7f00:1', '::ffff:7f00:0/104', 'mapped hex vs mapped hex CIDR')
  add('ipv4-mapped-ipv6', '::ffff:127.0.0.1', '::ffff:127.0.0.0/104', 'mapped dotted vs 3-digit mapped dotted CIDR')
  add('ipv4-mapped-ipv6', '::ffff:7f00:1', '::ffff:127.0.0.0/104', 'mapped hex vs 3-digit mapped dotted CIDR')
  add('ipv4-mapped-ipv6', '::ffff:1.2.3.4', '::ffff:1.0.0.0/104', 'mapped 1-digit dotted vs 1-digit mapped dotted CIDR')
  add('ipv4-mapped-ipv6', '::ffff:10.0.0.1', '::ffff:10.0.0.0/104', 'mapped 2-digit dotted vs 2-digit mapped dotted CIDR')
  add('ipv4-mapped-ipv6', '::ffff:10.0.0.0', '::ffff:10.0.0.0/104', 'mapped network addr vs 2-digit dotted CIDR')
  add('ipv4-mapped-ipv6', '::ffff:127.0.0.1', '::ffff:0:0/96', 'mapped dotted vs ::ffff:0:0/96')
  add('ipv4-mapped-ipv6', '::ffff:7f00:1', '::ffff:0:0/96', 'mapped hex vs ::ffff:0:0/96')
  add('ipv4-mapped-ipv6', '::ffff:0.0.0.0', '::ffff:0:0/96', 'mapped zero vs ::ffff:0:0/96')
  add('ipv4-mapped-ipv6', '127.0.0.1', '::ffff:127.0.0.0/104', 'bare v4 vs mapped dotted CIDR')
  add('ipv4-mapped-ipv6', '127.0.0.1', '::ffff:7f00:0/104', 'bare v4 vs mapped hex CIDR')

  // Category 3: IPv4-compatible & non-mapped embedded-IPv4 IPv6 (20 cases)
  add('ipv4-compat-and-embedded', '::127.0.0.1', '::/96', 'IPv4-compat in ::/96 (ipaddr#219)')
  add('ipv4-compat-and-embedded', '::127.0.0.1', '::ffff:0:0/96', 'IPv4-compat NOT in ::ffff:0:0/96 (ipaddr#219)')
  add('ipv4-compat-and-embedded', '::127.0.0.1', '127.0.0.0/8', 'IPv4-compat vs v4 CIDR')
  add('ipv4-compat-and-embedded', '::1.2.3.4', '::/96', '1-digit IPv4-compat in ::/96')
  add('ipv4-compat-and-embedded', '::1.2.3.4', '::ffff:0:0/96', '1-digit IPv4-compat NOT in ::ffff:0:0/96')
  add('ipv4-compat-and-embedded', '::1.2.3.4', '1.0.0.0/8', '1-digit IPv4-compat vs v4 CIDR')
  add('ipv4-compat-and-embedded', '::0.0.0.1', '::1/128', '::0.0.0.1 equals ::1')
  add('ipv4-compat-and-embedded', '2001:db8::1.2.3.4', '2001:db8::/32', '1-digit non-mapped embedded v4 in v6 CIDR')
  add('ipv4-compat-and-embedded', '2001:db8::1.2.3.4', '1.0.0.0/8', '1-digit non-mapped embedded v4 vs v4 CIDR')
  add('ipv4-compat-and-embedded', '2001:db8::10.0.0.1', '2001:db8::/32', '2-digit non-mapped embedded v4 in v6 CIDR')
  add('ipv4-compat-and-embedded', '2001:db8::10.0.0.1', '10.0.0.0/8', '2-digit non-mapped embedded v4 vs v4 CIDR')
  add('ipv4-compat-and-embedded', '2001:db8::127.0.0.1', '2001:db8::/32', '3-digit non-mapped embedded v4 in v6 CIDR')
  add('ipv4-compat-and-embedded', '2001:db8::127.0.0.1', '127.0.0.0/8', '3-digit non-mapped embedded v4 vs v4 CIDR')
  add('ipv4-compat-and-embedded', '64:ff9b::127.0.0.1', '64:ff9b::/96', 'RFC 6052 NAT64 embedded v4 in v6 CIDR')
  add('ipv4-compat-and-embedded', '64:ff9b::127.0.0.1', '127.0.0.0/8', 'RFC 6052 NAT64 embedded v4 vs v4 CIDR')
  add('ipv4-compat-and-embedded', '::fffe:127.0.0.1', '::fffe:0:0/96', '::fffe embedded v4 in v6 CIDR')
  add('ipv4-compat-and-embedded', '::fffe:127.0.0.1', '127.0.0.0/8', '::fffe embedded v4 vs v4 CIDR')
  add('ipv4-compat-and-embedded', '1.2.3.4', '2001:db8::1.2.3.0/120', 'v4 vs non-mapped embedded v4 CIDR /120')
  add('ipv4-compat-and-embedded', '1.2.3.4', '2001:db8::1.2.3.0/24', 'v4 vs non-mapped embedded v4 CIDR /24 (ip-cidr strips prefix!)')
  add('ipv4-compat-and-embedded', '2001:db8::1.2.3.4', '2001:db8::1.2.3.0/120', 'embedded v4 in embedded v4 CIDR /120')

  // Category 4: Non-canonical IPv4 (octal / hex / shorthand / integer) (22 cases)
  add('non-canonical-ipv4-inet-aton', '0177.0.0.1', '127.0.0.0/8', 'octal loopback vs 127/8')
  add('non-canonical-ipv4-inet-aton', '0177.0.0.1', '177.0.0.0/8', 'octal loopback vs 177/8 (ip6addr decimal!)')
  add('non-canonical-ipv4-inet-aton', '010.0.0.1', '8.0.0.0/8', 'octal 010 vs 8/8')
  add('non-canonical-ipv4-inet-aton', '010.0.0.1', '10.0.0.0/8', 'octal 010 vs 10/8 (ip6addr decimal!)')
  add('non-canonical-ipv4-inet-aton', '0x7f.0.0.1', '127.0.0.0/8', 'hex octet IPv4')
  add('non-canonical-ipv4-inet-aton', '0x7f000001', '127.0.0.0/8', 'single hex integer IPv4')
  add('non-canonical-ipv4-inet-aton', '127.1', '127.0.0.0/8', '2-part inet_aton shorthand vs /8')
  add('non-canonical-ipv4-inet-aton', '127.1', '127.0.0.0/24', '2-part shorthand (127.0.0.1) vs /24')
  add('non-canonical-ipv4-inet-aton', '127.1', '127.1.0.0/16', '2-part shorthand (127.0.0.1) NOT in 127.1/16')
  add('non-canonical-ipv4-inet-aton', '127.0.1', '127.0.0.0/24', '3-part inet_aton shorthand')
  add('non-canonical-ipv4-inet-aton', '2130706433', '127.0.0.0/8', 'single decimal integer IPv4')
  add('non-canonical-ipv4-inet-aton', '::ffff:0177.0.0.1', '::ffff:7f00:0/104', 'embedded octal 0177 vs 127/104 (ipaddr#213 vs netmask)')
  add('non-canonical-ipv4-inet-aton', '::ffff:0177.0.0.1', '::ffff:b100:0/104', 'embedded octal 0177 vs 177/104 (ipaddr#213 decimal!)')
  add('non-canonical-ipv4-inet-aton', '::ffff:010.0.0.1', '::ffff:800:0/104', 'embedded octal 010 vs 8/104')
  add('non-canonical-ipv4-inet-aton', '::ffff:010.0.0.1', '::ffff:a00:0/104', 'embedded octal 010 vs 10/104 (ipaddr#213 + ip6addr decimal!)')
  add('non-canonical-ipv4-inet-aton', '::ffff:0x7f.0.0.1', '::ffff:7f00:0/104', 'embedded hex in IPv6 (ipaddr#213 + netmask)')
  add('non-canonical-ipv4-inet-aton', '::ffff:127.1', '::ffff:7f00:0/104', 'embedded 2-part shorthand in IPv6 (netmask ip2long!)')
  add('non-canonical-ipv4-inet-aton', '127.0.0.1', '0177.0.0.0/8', 'octal CIDR network')
  add('non-canonical-ipv4-inet-aton', '177.0.0.1', '0177.0.0.0/8', 'octal CIDR network interpreted as decimal by ip6addr')
  add('non-canonical-ipv4-inet-aton', '127.0.0.1', '127.0/16', 'shorthand CIDR 127.0/16')
  add('non-canonical-ipv4-inet-aton', '0.0.0.10', '10/8', 'single-integer shorthand CIDR 10/8 (netmask 0.0.0.0/8)')
  add('non-canonical-ipv4-inet-aton', '10.0.0.1', '10/8', 'single-integer shorthand CIDR 10/8 miss')

  // Category 5: Leading zeros, invalid octal digits & leading-zero CIDR masks (12 cases)
  add('leading-zeros-and-invalid-octal', '08.0.0.1', '8.0.0.0/8', 'invalid octal 08 (ip6addr decimal!)')
  add('leading-zeros-and-invalid-octal', '09.0.0.1', '9.0.0.0/8', 'invalid octal 09 (ip6addr decimal!)')
  add('leading-zeros-and-invalid-octal', '008.0.0.1', '8.0.0.0/8', 'double leading zero invalid octal 008')
  add('leading-zeros-and-invalid-octal', '00.0.0.1', '0.0.0.0/8', 'leading zero 00')
  add('leading-zeros-and-invalid-octal', '10.00.0.1', '10.0.0.0/8', 'interior leading zero 00')
  add('leading-zeros-and-invalid-octal', '10.0.0.001', '10.0.0.0/8', 'trailing leading zero 001')
  add('leading-zeros-and-invalid-octal', '10.0.0.01', '10.0.0.0/8', 'trailing leading zero 01')
  add('leading-zeros-and-invalid-octal', '::ffff:08.0.0.1', '::ffff:800:0/104', 'embedded invalid octal 08 (ipaddr#213 + ip6addr)')
  add('leading-zeros-and-invalid-octal', '10.0.0.1', '10.0.0.0/08', 'leading-zero CIDR prefix /08 (JS + Python accept, Go rejects)')
  add('leading-zeros-and-invalid-octal', '192.168.1.1', '0.0.0.0/00', 'leading-zero CIDR prefix /00')
  add('leading-zeros-and-invalid-octal', '2001:db8::1', '2001:db8::/032', 'leading-zero IPv6 CIDR prefix /032')
  add('leading-zeros-and-invalid-octal', '10.0.0.1', '00.0.0.0/0', 'leading-zero CIDR address 00.0.0.0/0')

  // Category 6: Non-canonical CIDR host bits (8 cases)
  add('non-canonical-cidr-host-bits', '10.0.0.1', '10.0.0.5/8', 'v4 host bits set match')
  add('non-canonical-cidr-host-bits', '10.255.255.255', '10.0.0.5/8', 'v4 host bits set broadcast match')
  add('non-canonical-cidr-host-bits', '11.0.0.1', '10.0.0.5/8', 'v4 host bits set miss')
  add('non-canonical-cidr-host-bits', '192.168.1.193', '192.168.1.194/26', 'ip-cidr#51 host bits match')
  add('non-canonical-cidr-host-bits', '127.0.0.2', '127.0.0.1/8', 'loopback host bits match')
  add('non-canonical-cidr-host-bits', '2001:db8::2', '2001:db8::1/32', 'v6 host bits set match')
  add('non-canonical-cidr-host-bits', '2001:db9::1', '2001:db8::1/32', 'v6 host bits set miss')
  add('non-canonical-cidr-host-bits', 'fe80::1', 'fe80::dead:beef/10', 'link-local host bits set match')

  // Category 7: Extreme prefix boundaries (/0, /1, /32, /128 — 15 canonical + 2 host-bit /0; /31, /64, /127 in Category 1) (17 cases)
  add('extreme-prefix-boundaries', '0.0.0.0', '0.0.0.0/0', 'v4 /0 min')
  add('extreme-prefix-boundaries', '255.255.255.255', '0.0.0.0/0', 'v4 /0 max')
  add('extreme-prefix-boundaries', '192.168.1.1', '10.0.0.1/0', 'v4 /0 non-canonical host bits')
  add('extreme-prefix-boundaries', '127.255.255.255', '0.0.0.0/1', 'v4 /1 upper bound')
  add('extreme-prefix-boundaries', '128.0.0.0', '0.0.0.0/1', 'v4 /1 outside')
  add('extreme-prefix-boundaries', '128.0.0.0', '128.0.0.0/1', 'v4 /1 high half lower bound')
  add('extreme-prefix-boundaries', '0.0.0.0', '0.0.0.0/32', 'v4 /32 zero match')
  add('extreme-prefix-boundaries', '0.0.0.1', '0.0.0.0/32', 'v4 /32 zero miss')
  add('extreme-prefix-boundaries', '255.255.255.255', '255.255.255.255/32', 'v4 /32 max match')
  add('extreme-prefix-boundaries', '255.255.255.254', '255.255.255.255/32', 'v4 /32 max miss')
  add('extreme-prefix-boundaries', '::', '::/0', 'v6 /0 min')
  add('extreme-prefix-boundaries', 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', '::/0', 'v6 /0 max')
  add('extreme-prefix-boundaries', '2001:db9::1', '2001:db8::1/0', 'v6 /0 non-canonical host bits')
  add('extreme-prefix-boundaries', '::', '::/128', 'v6 /128 zero match')
  add('extreme-prefix-boundaries', '::1', '::/128', 'v6 /128 zero miss')
  add('extreme-prefix-boundaries', '::1', '::1/128', 'v6 /128 loopback match')
  add('extreme-prefix-boundaries', 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128', 'v6 /128 max match')

  // Category 8: IPv6 zone IDs (12 cases)
  add('ipv6-zone-ids', 'fe80::1%eth0', 'fe80::/10', 'standard RFC 4007 zoned link-local (Python True vs Go false)')
  add('ipv6-zone-ids', 'fe80::1%eth-0.1_~', 'fe80::/10', 'RFC 6874 unreserved zone chars (ipaddr PR #217)')
  add('ipv6-zone-ids', 'fe80::1%25eth0', 'fe80::/10', 'RFC 6874 URI %25 literal ambiguity')
  add('ipv6-zone-ids', 'fe80::1%', 'fe80::/10', 'empty zone ID after %')
  add('ipv6-zone-ids', 'fe80::1%eth 0', 'fe80::/10', 'space in zone ID')
  add('ipv6-zone-ids', 'fe80::1%foo%bar', 'fe80::/10', 'multiple % in zone ID (Go accepts, Python rejects)')
  add('ipv6-zone-ids', 'fe80::1', 'fe80::%eth0/64', 'zoned canonical CIDR (Python accepts, Go rejects)')
  add('ipv6-zone-ids', 'fe80::1', 'fe80::1%eth0/64', 'zoned host-bit CIDR')
  add('ipv6-zone-ids', 'fe80::1%eth0', 'fe80::1%eth0/64', 'zoned IP vs zoned CIDR')
  add('ipv6-zone-ids', '::1%lo', '::1/128', 'zoned loopback')
  add('ipv6-zone-ids', '::ffff:127.0.0.1%eth0', '::ffff:7f00:0/104', 'zoned IPv4-mapped IPv6')
  add('ipv6-zone-ids', '127.0.0.1%eth0', '127.0.0.0/8', 'invalid zone on IPv4')

  // Category 9: IPv6 compression, case & malformed hextets (18 cases)
  add('ipv6-compression-and-hextets', '::', '::/128', 'all-zero compressed')
  add('ipv6-compression-and-hextets', '0:0:0:0:0:0:0:0', '::/128', 'all-zero expanded')
  add('ipv6-compression-and-hextets', '2001:0db8:0000:0000:0000:0000:0000:0001', '2001:db8::/32', 'full 39-char expanded')
  add('ipv6-compression-and-hextets', '2001:DB8::1', '2001:db8::/32', 'uppercase hex')
  add('ipv6-compression-and-hextets', '2001:db8::1:1:1:1:1', '2001:db8::/32', 'RFC 4291 valid single-zero :: input')
  add('ipv6-compression-and-hextets', '1:2:3:4:5::1.2.3.4', '1:2:3:4::/64', 'valid single-zero :: with embedded IPv4')
  add('ipv6-compression-and-hextets', '2001::db8::1', '2001::/16', 'invalid double ::')
  add('ipv6-compression-and-hextets', ':::', '::/0', 'invalid triple colon')
  add('ipv6-compression-and-hextets', '1:2:3:4:5:6:7::8', '1:2:3:4::/64', 'invalid zero-length :: (netmask + ip6addr accept!)')
  add('ipv6-compression-and-hextets', '1:2:3:4:5:6::1.2.3.4', '1:2:3:4::/64', 'invalid zero-length :: with embedded v4')
  add('ipv6-compression-and-hextets', '0:0:0:0:0:0:0:0::', '::/128', 'invalid trailing zero-length ::')
  add('ipv6-compression-and-hextets', '2001:00db8::1', '2001:db8::/32', 'invalid 5-hex-digit group (ip6addr accepts!)')
  add('ipv6-compression-and-hextets', '00001::1', '1::/16', 'invalid leading-zero 5-hex-digit group (ip6addr accepts!)')
  add('ipv6-compression-and-hextets', '2001:db8::1g', '2001:db8::/32', 'invalid non-hex hextet 1g (netmask parseInt!)')
  add('ipv6-compression-and-hextets', '2001:db8::0x1', '2001:db8::/32', 'invalid 0x1 hextet (netmask parseInt!)')
  add('ipv6-compression-and-hextets', '2001:db8::-0', '2001:db8::/32', 'invalid -0 hextet (netmask parseInt!)')
  add('ipv6-compression-and-hextets', '2001:db8::+1', '2001:db8::/32', 'invalid +1 hextet (netmask parseInt!)')
  add('ipv6-compression-and-hextets', '2001:db8::1', '2001:db8:0:0:0:0:0:1g/32', 'malformed non-hex hextet in IPv6 CIDR (netmask!)')

  // Category 10: Whitespace & control characters (12 cases)
  add('whitespace-and-control', ' 127.0.0.1', '127.0.0.0/8', 'leading space v4')
  add('whitespace-and-control', '127.0.0.1 ', '127.0.0.0/8', 'trailing space v4')
  add('whitespace-and-control', '127.0.0.1\n', '127.0.0.0/8', 'trailing newline v4')
  add('whitespace-and-control', '\t127.0.0.1', '127.0.0.0/8', 'leading tab v4')
  add('whitespace-and-control', ' ::1', '::1/128', 'leading space v6')
  add('whitespace-and-control', '::1 ', '::1/128', 'trailing space v6 (netmask parseInt!)')
  add('whitespace-and-control', '::1\n', '::1/128', 'trailing newline v6 (netmask parseInt!)')
  add('whitespace-and-control', '2001:db8:: 1', '2001:db8::/32', 'space inside v6 hextet (netmask parseInt!)')
  add('whitespace-and-control', '10.0.0.1', ' 10.0.0.0/8', 'leading space CIDR')
  add('whitespace-and-control', '10.0.0.1', '10.0.0.0/8 ', 'trailing space v4 CIDR mask (netmask + range_check!)')
  add('whitespace-and-control', '10.0.0.1', '10.0.0.0/8\n', 'trailing newline v4 CIDR mask')
  add('whitespace-and-control', '2001:db8::1', '2001:db8::/32 ', 'trailing space v6 CIDR mask')

  // Category 11: Malformed / missing CIDR masks & bare-IP queries (35 cases)
  add('malformed-and-missing-masks', '10.0.0.1', '10.0.0.0/', 'empty v4 mask (netmask -> /32, range_check -> ALL v4!)')
  add('malformed-and-missing-masks', '10.0.0.0', '10.0.0.0/', 'empty v4 mask exact addr (netmask -> /32!)')
  add('malformed-and-missing-masks', '192.168.1.1', '10.0.0.0/', 'empty v4 mask unrelated IP (range_check -> ALL v4!)')
  add('malformed-and-missing-masks', '10.0.0.0', '10.0.0.0/33', 'v4 mask /33 overflow (range_check matches .0!)')
  add('malformed-and-missing-masks', '10.0.0.1', '10.0.0.0/33', 'v4 mask /33 overflow miss')
  add('malformed-and-missing-masks', '10.0.0.1', '10.0.0.0/-1', 'negative v4 mask (netmask stale dist + range_check -> ALL v4!)')
  add('malformed-and-missing-masks', '192.168.1.1', '10.0.0.0/-1', 'negative v4 mask unrelated IP')
  add('malformed-and-missing-masks', '10.0.0.1', '10.0.0.0/abc', 'alpha v4 mask (range_check -> ALL v4!)')
  add('malformed-and-missing-masks', '192.168.1.1', '10.0.0.0/abc', 'alpha v4 mask unrelated IP')
  add('malformed-and-missing-masks', '10.0.0.1', '10.0.0.0/8abc', 'trailing alpha v4 mask (netmask PR#65 + range_check -> ALL v4!)')
  add('malformed-and-missing-masks', '192.168.1.1', '10.0.0.0/8abc', 'trailing alpha v4 mask unrelated IP (range_check -> ALL v4!)')
  add('malformed-and-missing-masks', '10.0.0.1', '10.0.0.0/8/16', 'double slash v4 CIDR (netmask + range_check -> /8!)')
  add('malformed-and-missing-masks', '10.0.0.1', '10.0.0.0/8.5', 'float v4 mask (range_check -> /9!)')
  add('malformed-and-missing-masks', '10.128.0.1', '10.0.0.0/8.5', 'float v4 mask upper bit check')
  add('malformed-and-missing-masks', '10.0.0.1', '10.0.0.0/+8', 'signed +8 v4 mask (netmask PR#65 + range_check)')
  add('malformed-and-missing-masks', '10.0.0.1', '10.0.0.0/ 8', 'leading space v4 mask (netmask PR#65 + range_check)')
  add('malformed-and-missing-masks', '10.0.0.1', '10.0.0.0/255.0.0.0', 'dotted netmask (Python + netmask accept)')
  add('malformed-and-missing-masks', '10.0.0.1', '10.0.0.0/0.255.255.255', 'dotted hostmask (Python accepts)')
  add('malformed-and-missing-masks', '10.0.0.1', '10.0.0.1', 'bare IPv4 as CIDR (Python + netmask + range_check)')
  add('malformed-and-missing-masks', '0177.0.0.1', '127.0.0.1', 'octal IP vs bare IP (range_check bare vs /32 asymmetry!)')
  add('malformed-and-missing-masks', '0177.0.0.1', '127.0.0.1/32', 'octal IP vs /32 (range_check CIDR branch accepts!)')
  add('malformed-and-missing-masks', '127.1', '127.0.0.1', 'shorthand IP vs bare IP')
  add('malformed-and-missing-masks', '2001:db9::1', '2001:db8::/', 'empty v6 mask (range_check -> ALL v6!)')
  add('malformed-and-missing-masks', '2001:db9::1', '2001:db8::/-1', 'negative v6 mask (range_check -> ALL v6!)')
  add('malformed-and-missing-masks', '2001:db9::1', '2001:db8::/abc', 'alpha v6 mask (range_check -> ALL v6!)')
  add('malformed-and-missing-masks', '2001:db8::1', '2001:db8::/32/64', 'double slash v6 CIDR (netmask + ip-cidr + range_check!)')
  add('malformed-and-missing-masks', '2001:db8::1', '2001:db8::/32abc', 'trailing alpha v6 mask (netmask PR#65 + range_check)')
  add('malformed-and-missing-masks', '2001:db9::1', '2001:db8::/0x10', 'hex v6 mask (netmask PR#65 -> ::/0 match-all! + range_check)')
  add('malformed-and-missing-masks', '2001:db8::', '2001:db8::/129', 'v6 mask /129 overflow')
  add('malformed-and-missing-masks', '::ffff:127.0.0.1', '::ffff:127.0.0.1', 'bare mapped IPv6 (range_check uncaught throw!)')
  add('malformed-and-missing-masks', '::127.0.0.1', '::127.0.0.1', 'bare compat IPv6 (range_check uncaught throw!)')
  add('malformed-and-missing-masks', 'fe80::1%eth0', 'fe80::1%eth0', 'bare zoned IPv6 (range_check uncaught throw!)')
  add('malformed-and-missing-masks', '', '10.0.0.0/8', 'empty IP')
  add('malformed-and-missing-masks', '10.0.0.1', '', 'empty CIDR')
  add('malformed-and-missing-masks', '10.0.0.1', '/', 'bare slash CIDR')

  // Category 12: Overflow & out-of-range components (11 cases)
  add('overflow-and-out-of-range', '256.0.0.1', '0.0.0.0/0', 'octet 256 overflow')
  add('overflow-and-out-of-range', '4294967423.0.0.1', '127.0.0.0/8', '2^32+127 wrap (netmask#50 stale dist!)')
  add('overflow-and-out-of-range', '4294967296', '0.0.0.0/8', '2^32 wrap (netmask#50 stale dist!)')
  add('overflow-and-out-of-range', '4294967297', '0.0.0.0/8', '2^32+1 wrap (netmask#50 stale dist!)')
  add('overflow-and-out-of-range', '127.0.0.1', '4294967423.0.0.0/8', '2^32+127 wrap in CIDR (netmask#50 stale dist!)')
  add('overflow-and-out-of-range', '10.0x1000000', '10.0.0.0/8', '2-part overflow')
  add('overflow-and-out-of-range', '1.2.3.4.5', '1.0.0.0/8', '5 octets')
  add('overflow-and-out-of-range', '1.2.3.', '1.0.0.0/8', 'trailing dot')
  add('overflow-and-out-of-range', '.1.2.3', '1.0.0.0/8', 'leading dot')
  add('overflow-and-out-of-range', '1..2.3', '1.0.0.0/8', 'empty octet')
  add('overflow-and-out-of-range', '10.0.0.1', '256.0.0.0/8', 'octet 256 overflow in CIDR')

  // Category 13: Cross-family queries (10 cases)
  add('cross-family', '127.0.0.1', '::/0', 'v4 in v6 ::/0 (ip-cidr CVE-2026-101912 + cidr-matcher v4-in-v6)')
  add('cross-family', '127.0.0.1', '::ffff:0:0/96', 'v4 in ::ffff:0:0/96 (cidr-matcher v4-in-v6)')
  add('cross-family', '127.0.0.1', '2001:db8::/32', 'v4 in 2001:db8::/32')
  add('cross-family', '0.0.0.1', '::/96', 'v4 in ::/96')
  add('cross-family', '::1', '0.0.0.0/0', 'v6 in 0.0.0.0/0 (ip-cidr CVE-2026-101912)')
  add('cross-family', '::1', '127.0.0.0/8', 'v6 in 127.0.0.0/8')
  add('cross-family', '0a00::1', '10.0.0.0/8', 'v6 matching v4 top bits in 10/8 (ip-cidr CVE-2026-101912)')
  add('cross-family', '::ffff:127.0.0.1', '0.0.0.0/0', 'mapped dotted in 0.0.0.0/0')
  add('cross-family', '::ffff:7f00:1', '0.0.0.0/0', 'mapped hex in 0.0.0.0/0')
  add('cross-family', '2001:db8::1', '0.0.0.0/0', 'global v6 in 0.0.0.0/0')

  return cases
}

export function generateSeededFuzzCases(
  seed: number = DEFAULT_FUZZ_SEED,
  count: number = DEFAULT_FUZZ_COUNT
): CorpusCase[] {
  const r = makeRand(seed)
  const cases: CorpusCase[] = []

  const randV4Value = (): bigint => {
    const a = r.int(256)
    const b = r.int(256)
    const c = r.int(256)
    const d = r.int(256)
    return (BigInt(a) << 24n) | (BigInt(b) << 16n) | (BigInt(c) << 8n) | BigInt(d)
  }

  const randV6Value = (): bigint => {
    let val = 0n
    const template = r.int(5)
    if (template === 0) {
      // Sparse IPv6 with zero runs (exercises RFC 5952 compression)
      for (let i = 0; i < 8; i++) {
        const h = r.int(10) < 6 ? 0 : r.int(0x10000)
        val = (val << 16n) | BigInt(h)
      }
      return val
    }
    if (template === 1) {
      // 2001:db8::/32 documentation space
      val = 0x20010db8n << 96n
      for (let i = 0; i < 6; i++) {
        const h = r.int(10) < 5 ? 0 : r.int(0x10000)
        val = val | (BigInt(h) << BigInt((5 - i) * 16))
      }
      return val
    }
    if (template === 2) {
      // Link-local fe80::/10
      val = 0xfe80n << 112n
      val |= BigInt(r.int(0x10000))
      return val
    }
    if (template === 3) {
      // IPv4-mapped ::ffff:0:0/96
      return (0xffffn << 32n) | randV4Value()
    }
    // General 128-bit IPv6
    for (let i = 0; i < 8; i++) {
      val = (val << 16n) | BigInt(r.int(0x10000))
    }
    return val
  }

  const maskOf = (family: 4 | 6, prefixLen: number): bigint => {
    const bits = family === 4 ? 32 : 128
    const allOnes = family === 4 ? 0xffffffffn : (1n << 128n) - 1n
    return prefixLen === 0 ? 0n : (allOnes << BigInt(bits - prefixLen)) & allOnes
  }

  const pickV4Prefix = (): number => {
    const special = [0, 1, 8, 16, 24, 30, 31, 32]
    return r.int(3) === 0 ? r.pick(special) : r.int(33)
  }

  const pickV6Prefix = (): number => {
    const special = [0, 1, 10, 32, 48, 64, 96, 104, 120, 127, 128]
    return r.int(3) === 0 ? r.pick(special) : r.int(129)
  }

  const formatV6Varied = (val: bigint): string => {
    const mode = r.int(4)
    if (mode === 0) return formatIpv6Canonical(val)
    if (mode === 1) return formatIpv6Canonical(val).toUpperCase()
    const hextets: string[] = []
    for (let i = 0; i < 8; i++) {
      const h = Number((val >> BigInt((7 - i) * 16)) & 0xffffn)
      hextets.push(mode === 2 ? h.toString(16).padStart(4, '0') : h.toString(16))
    }
    return hextets.join(':')
  }

  for (let i = 0; i < count; i++) {
    const bucketRoll = r.int(100)
    let ip: string
    let cidr: string

    if (bucketRoll < 22) {
      // Pure canonical IPv4 (guaranteed canonical network)
      const pLen = pickV4Prefix()
      const mask = maskOf(4, pLen)
      const net = randV4Value() & mask
      const candidate =
        r.int(2) === 0
          ? net | (randV4Value() & (0xffffffffn ^ mask))
          : randV4Value()
      ip = formatIpv4Canonical(candidate)
      cidr = `${formatIpv4Canonical(net)}/${pLen}`
    } else if (bucketRoll < 42) {
      // Pure canonical IPv6 (guaranteed canonical network; excludes ::ffff: dotted CIDR to keep pure hex/canonical)
      const pLen = pickV6Prefix()
      const mask = maskOf(6, pLen)
      let net = randV6Value() & mask
      // Keep pure canonical bucket away from ::ffff: dotted-quad CIDRs which have ip-cidr bugs
      if ((net >> 32n) === 0xffffn) {
        net = (0x20010db8n << 96n) & mask
      }
      const allOnes6 = (1n << 128n) - 1n
      let candidate =
        r.int(2) === 0
          ? net | (randV6Value() & (allOnes6 ^ mask))
          : randV6Value()
      if ((candidate >> 32n) === 0xffffn) {
        candidate = (0x20010db8n << 96n) | BigInt(r.int(0x10000))
      }
      ip = formatV6Varied(candidate)
      cidr = `${formatIpv6Canonical(net)}/${pLen}`
    } else if (bucketRoll < 52) {
      // Non-canonical CIDR host bits (v4 or v6)
      if (r.int(2) === 0) {
        const pLen = 1 + r.int(31)
        const mask = maskOf(4, pLen)
        const base = randV4Value() | 1n
        const net = base & mask
        const candidate =
          r.int(2) === 0
            ? net | (randV4Value() & (0xffffffffn ^ mask))
            : randV4Value()
        ip = formatIpv4Canonical(candidate)
        cidr = `${formatIpv4Canonical(base)}/${pLen}`
      } else {
        const pLen = 1 + r.int(127)
        const mask = maskOf(6, pLen)
        const base = (0x20010db8n << 96n) | BigInt(1 + r.int(0xffff))
        const net = base & mask
        const candidate =
          r.int(2) === 0
            ? net | BigInt(r.int(0xffff))
            : (0x20010db9n << 96n) | BigInt(r.int(0xffff))
        ip = formatIpv6Canonical(candidate)
        cidr = `${formatIpv6Canonical(base)}/${pLen}`
      }
    } else if (bucketRoll < 64) {
      // IPv4-mapped & non-mapped embedded IPv4
      const a = r.pick([1, 8, 10, 127, 172, 192])
      const b = r.int(256)
      const c = r.int(256)
      const d = r.int(256)
      const v4Str = `${a}.${b}.${c}.${d}`
      const prefixStyle = r.pick(['::ffff:', '::', '2001:db8::', '64:ff9b::'])
      ip = r.int(4) === 0 ? v4Str : `${prefixStyle}${v4Str}`
      const cidrStyle = r.int(4)
      if (cidrStyle === 0) {
        cidr = `${a}.0.0.0/8`
      } else if (cidrStyle === 1) {
        cidr = `::ffff:${a}.0.0.0/104`
      } else if (cidrStyle === 2) {
        cidr = `::ffff:${((a << 8) | 0).toString(16)}:0/104`
      } else {
        cidr = prefixStyle === '::' ? '::/96' : `${prefixStyle}0:0/96`
        if (prefixStyle === '2001:db8::') cidr = '2001:db8::/32'
        if (prefixStyle === '64:ff9b::') cidr = '64:ff9b::/96'
      }
    } else if (bucketRoll < 76) {
      // Non-canonical IPv4 (octal, invalid octal, hex, shorthand, overflow)
      const variant = r.int(6)
      const a = r.pick([8, 10, 127, 177])
      const targetNet = `${a}.0.0.0/8`
      if (variant === 0) {
        // Octal first octet (010, 0177, 012)
        ip = `${r.pick(['010', '0177', '012', '00'])}.${r.int(256)}.${r.int(256)}.${r.int(256)}`
        cidr = targetNet
      } else if (variant === 1) {
        // Invalid octal 08/09
        ip = `${r.pick(['08', '09', '008'])}.${r.int(256)}.${r.int(256)}.${r.int(256)}`
        cidr = r.pick(['8.0.0.0/8', '9.0.0.0/8'])
      } else if (variant === 2) {
        // Hex or shorthand
        ip = r.pick([
          `0x${a.toString(16)}.0.0.${r.int(256)}`,
          `${a}.${r.int(256)}`,
          `${a}.0.${r.int(256)}`,
          String((a << 24) + r.int(256)),
        ])
        cidr = targetNet
      } else if (variant === 3) {
        // 32-bit overflow wrap
        const wrapped = 4294967296 + a
        ip = r.int(2) === 0 ? `${wrapped}.0.0.1` : String(4294967296 + r.int(10))
        cidr = r.int(2) === 0 ? targetNet : '0.0.0.0/8'
      } else if (variant === 4) {
        // Leading-zero CIDR mask
        ip = `${a}.0.0.${r.int(256)}`
        cidr = `${a}.0.0.0/${r.pick(['08', '00', '016'])}`
      } else {
        // Embedded octal/hex in IPv6
        const emb = r.pick(['0177.0.0.1', '010.0.0.1', '08.0.0.1', '0x7f.0.0.1', '127.1'])
        ip = `::ffff:${emb}`
        cidr = r.pick(['::ffff:7f00:0/104', '::ffff:a00:0/104', '::ffff:800:0/104', '::ffff:b100:0/104'])
      }
    } else if (bucketRoll < 84) {
      // IPv6 zones & zoned CIDRs
      const zone = r.pick(['eth0', 'lo', 'eth-0.1_~', '25eth0', '', 'eth 0', 'foo%bar'])
      ip = r.int(3) === 0 ? 'fe80::1' : `fe80::${(1 + r.int(255)).toString(16)}%${zone}`
      cidr = r.pick(['fe80::/10', 'fe80::%eth0/64', 'fe80::1%eth0/64', 'fe80::1%eth0'])
    } else if (bucketRoll < 92) {
      // Malformed IPv6 hextets, zero-length ::, 5-digit hex, whitespace
      const kind = r.int(5)
      if (kind === 0) {
        ip = `2001:db8::${r.pick(['1g', '0x1', '-0', '+1', ' 1', '1 ', '1\n'])}`
        cidr = '2001:db8::/32'
      } else if (kind === 1) {
        ip = r.pick(['1:2:3:4:5:6:7::8', '0:0:0:0:0:0:0:0::', '2001:00db8::1', '00001::1'])
        cidr = r.pick(['1:2:3:4::/64', '::/128', '2001:db8::/32', '1::/16'])
      } else if (kind === 2) {
        ip = '10.0.0.1'
        cidr = r.pick(['10.0.0.0/8 ', '10.0.0.0/8\n', ' 10.0.0.0/8'])
      } else if (kind === 3) {
        ip = r.pick([' 10.0.0.1', '10.0.0.1 ', ' ::1', '::1 ', '::1\n'])
        cidr = ip.includes(':') ? '::1/128' : '10.0.0.0/8'
      } else {
        ip = '2001:db8::1'
        cidr = r.pick(['2001:db8::/32 ', '2001:db8:0:0:0:0:0:1g/32', '2001:db8::/032'])
      }
    } else if (bucketRoll < 97) {
      // Malformed / missing CIDR masks
      if (r.int(2) === 0) {
        ip = formatIpv4Canonical(randV4Value())
        const badMask = r.pick(['', '-1', '33', 'abc', '8abc', '8/16', '8.5', '+8', ' 8', '255.0.0.0'])
        cidr = r.int(5) === 0 ? formatIpv4Canonical(randV4Value()) : `10.0.0.0/${badMask}`
      } else {
        ip = formatIpv6Canonical(randV6Value())
        const badMask = r.pick(['', '-1', '129', 'abc', '32abc', '32/64', '0x10'])
        cidr = `2001:db8::/${badMask}`
      }
    } else {
      // Cross-family queries
      if (r.int(2) === 0) {
        ip = formatIpv4Canonical(randV4Value())
        cidr = r.pick(['::/0', '::ffff:0:0/96', '2001:db8::/32', '::/96'])
      } else {
        ip = r.pick(['::1', '0a00::1', '2001:db8::1', '::ffff:7f00:1', '::ffff:127.0.0.1'])
        cidr = r.pick(['0.0.0.0/0', '10.0.0.0/8', '127.0.0.0/8'])
      }
    }

    if (ip.length > MAX_CORPUS_INPUT_LENGTH || cidr.length > MAX_CORPUS_INPUT_LENGTH) {
      throw new Error(`Fuzzed case exceeded ${MAX_CORPUS_INPUT_LENGTH} chars`)
    }
    cases.push({
      id: `F${String(i + 1).padStart(4, '0')}`,
      category: 'seeded-fuzzer',
      ip,
      cidr,
    })
  }

  return cases
}

function getOracleExpectedLabel(evalRes: OracleContainmentEvaluation): string {
  if (!evalRes.cidr.ok) return `invalid-cidr(${evalRes.cidr.code})`
  if (evalRes.nonCanonicalHostBits) {
    return `non-canonical-cidr(masked=${String(evalRes.maskedContains)})`
  }
  if (!evalRes.ip.ok) return `invalid-ip(${evalRes.ip.code})`
  if (evalRes.zonedIpv6) {
    return `zoned-ipv6(strict=false,ignoreZone=${String(evalRes.maskedContainsIgnoringZone)})`
  }
  return evalRes.strictContains ? 'match' : 'no-match'
}

function isStrictCanonicalCase(evalRes: OracleContainmentEvaluation): boolean {
  return (
    evalRes.ip.ok &&
    evalRes.cidr.ok &&
    evalRes.cidr.cidr.isCanonicalNetwork &&
    !evalRes.zonedIpv6 &&
    !evalRes.crossFamily &&
    !evalRes.ip.ip.isIpv4Mapped &&
    !(evalRes.ip.ip.family === 6 && evalRes.ipInput.includes('.')) &&
    !(evalRes.cidr.cidr.family === 6 && evalRes.cidrInput.includes('.'))
  )
}

function hasLeadingZeroDecimalOctet(s: string): boolean {
  const parts = s.split('.')
  if (parts.length !== 4) return false
  return parts.every((p) => /^\d+$/.test(p) && Number(p) <= 255) && parts.some((p) => p.length > 1 && p.startsWith('0'))
}

function hasEmbeddedIpv4Tail(s: string): boolean {
  if (!s.includes(':')) return false
  const addrPart = s.split('%')[0].split('/')[0]
  const lastColon = addrPart.lastIndexOf(':')
  if (lastColon === -1) return false
  return addrPart.slice(lastColon + 1).includes('.')
}

function isIpv4MappedDotted(s: string): boolean {
  const lower = s.toLowerCase().split('%')[0].split('/')[0]
  return (
    lower.startsWith('::ffff:') ||
    lower.startsWith('0:0:0:0:0:ffff:') ||
    lower.startsWith('0000:0000:0000:0000:0000:ffff:')
  ) && hasEmbeddedIpv4Tail(lower)
}

function isIpv4CompatDotted(s: string): boolean {
  const lower = s.toLowerCase().split('%')[0].split('/')[0]
  return lower.startsWith('::') && !lower.startsWith('::ffff:') && lower.indexOf(':', 2) === -1 && lower.includes('.')
}

function isInetAtonIpv4Shape(input: string): boolean {
  if (
    input.length === 0 ||
    /\s/.test(input) ||
    input.includes(':') ||
    input.includes('/') ||
    input.includes('%')
  ) {
    return false
  }
  const parts = input.split('.')
  if (parts.length < 1 || parts.length > 4) {
    return false
  }
  const values: bigint[] = []
  let hasNonCanonicalOctet = false
  for (const part of parts) {
    if (/^0[xX][0-9A-Fa-f]+$/.test(part)) {
      values.push(BigInt(part))
      hasNonCanonicalOctet = true
    } else if (/^0[0-7]+$/.test(part)) {
      values.push(BigInt(`0o${part.slice(1)}`))
      hasNonCanonicalOctet = true
    } else if (/^(?:0|[1-9][0-9]*)$/.test(part)) {
      values.push(BigInt(part))
    } else {
      return false
    }
  }
  if (parts.length === 1) {
    return values[0] <= 0xffffffffn
  }
  if (parts.length === 2) {
    return values[0] <= 0xffn && values[1] <= 0xffffffn
  }
  if (parts.length === 3) {
    return values[0] <= 0xffn && values[1] <= 0xffn && values[2] <= 0xffffn
  }
  // 4-part form: must have at least one octal/hex component (strict 4-part decimal is canonical, not inet_aton)
  return hasNonCanonicalOctet && values.every((v) => v <= 0xffn)
}

function isInetAtonIpv4CidrShape(cidr: string): boolean {
  const slashIdx = cidr.indexOf('/')
  if (slashIdx === -1 || cidr.indexOf('/', slashIdx + 1) !== -1) {
    return false
  }
  const addrPart = cidr.slice(0, slashIdx)
  const prefixPart = cidr.slice(slashIdx + 1)
  if (!isInetAtonIpv4Shape(addrPart)) {
    return false
  }
  if (!/^(?:0|[1-9][0-9]?|0[0-9]{1,2})$/.test(prefixPart)) {
    return false
  }
  const prefixLen = Number(prefixPart)
  return prefixLen >= 0 && prefixLen <= 32
}

function isLeadingZeroCidrPrefix(cidr: string): boolean {
  const idx = cidr.indexOf('/')
  if (idx === -1 || cidr.indexOf('/', idx + 1) !== -1) return false
  const addrPart = cidr.slice(0, idx)
  const p = cidr.slice(idx + 1)
  if (!/^0\d+$/.test(p)) return false
  const isV6 = addrPart.includes(':')
  const parsedAddr = parseIpStrict(addrPart, { allowZone: false })
  if (!parsedAddr.ok && !(isV6 ? false : isInetAtonIpv4Shape(addrPart))) {
    return false
  }
  const prefixLen = Number(p)
  const maxBits = isV6 ? 128 : 32
  return prefixLen >= 0 && prefixLen <= maxBits
}

function hasInvalidOrTrailingIpv6ZoneInCidr(cidr: string): boolean {
  if (!cidr.includes(':') || !cidr.includes('%')) return false
  const slashIdx = cidr.indexOf('/')
  if (slashIdx === -1) {
    const parsed = parseIpStrict(cidr)
    return !parsed.ok && (parsed.code === 'empty-zone-id' || parsed.code === 'invalid-zone-id')
  }
  const addrPart = cidr.slice(0, slashIdx)
  const prefixPart = cidr.slice(slashIdx + 1)
  if (prefixPart.includes('%')) {
    return true
  }
  if (addrPart.includes('%')) {
    const parsed = parseIpStrict(addrPart)
    return !parsed.ok && (parsed.code === 'empty-zone-id' || parsed.code === 'invalid-zone-id')
  }
  return false
}

function isOverlongIpv6Hextet(s: string): boolean {
  if (!s.includes(':')) return false
  const addr = s.split('/')[0].split('%')[0]
  return addr.split(':').some((tok) => tok.length > 4 && /^[0-9A-Fa-f]+$/.test(tok))
}

function hasOverflowIpv4Component(s: string): boolean {
  const addr = s.split('/')[0]
  if (addr.includes(':')) return false
  return addr.split('.').some((tok) => /^\d+$/.test(tok) && BigInt(tok) > 0xffffffffn)
}

function isBareIpString(cidr: string): boolean {
  return cidr.length > 0 && !cidr.includes('/') && parseIpStrict(cidr).ok
}

function isDocumentedNetmaskZonedNetwork(cidr: string): boolean {
  if (!cidr.includes(':') || !cidr.includes('%')) return false
  const slashIdx = cidr.indexOf('/')
  if (slashIdx !== -1 && cidr.indexOf('/', slashIdx + 1) !== -1) return false
  const address = slashIdx === -1 ? cidr : cidr.slice(0, slashIdx)
  if (!parseIpStrict(address).ok) return false
  if (slashIdx === -1) return true
  const prefix = cidr.slice(slashIdx + 1)
  return /^(?:0|[1-9][0-9]{0,2})$/.test(prefix) && Number(prefix) <= 128
}

function isDottedMaskCidr(cidr: string): boolean {
  const parts = cidr.split('/')
  return parts.length === 2 && parseIpStrict(parts[0]).ok && parseIpStrict(parts[1]).ok
}

const IP_ADDRESS_PERMISSIVE_ZONE_CLASSIFICATION: DriftClassification = {
  bucket: 'documented-dialect',
  ruleId: 'ip-address-permissive-zone-parsing',
  summary:
    'ip-cidr@4.0.2 (via ip-address) deliberately accepts any non-newline suffix after "%" (including empty "%", spaces, extra "%", and trailing "%zone" after "/prefix")',
  reference:
    'beaugunderson/ip-address src/ipv6.ts:150-156 / commit ec80fcd (deliberately accepts any non-newline suffix after "%" even on 10.7.7 main; CVE-2026-111997 fixed only quadratic regex backtracking while explicitly preserving zone parsing)',
}

function adapterAgreesWithStrictOracle(
  lib: ParserLibraryId,
  res: AdapterContainmentResult,
  ev: OracleContainmentEvaluation
): boolean {
  // 1. Strictly valid IP + canonical CIDR + non-zoned
  if (ev.ip.ok && ev.cidr.ok && ev.cidr.cidr.isCanonicalNetwork && !ev.zonedIpv6) {
    const expectedStatus = ev.strictContains ? 'match' : 'no-match'
    return res.status === expectedStatus
  }

  // 2. Invalid CIDR: strict expects rejection
  if (!ev.cidr.ok) {
    if (lib === 'range_check') {
      // range_check.inRange returns boolean false on invalid CIDR (no constructor).
      // Agreement requires no-match, no uncaught throw, and isRange === false.
      return (
        res.status === 'no-match' &&
        res.metadata?.threwUncaught !== true &&
        res.metadata?.isRange === false
      )
    }
    return res.status === 'invalid-cidr'
  }

  // 3. Non-canonical CIDR host bits: strict RFC rejects host bits; masked dialects diverge.
  if (ev.nonCanonicalHostBits) {
    return res.status === 'invalid-cidr'
  }

  // 4. Invalid IP (with canonical valid CIDR): strict expects rejection
  if (!ev.ip.ok) {
    if (lib === 'cidr-matcher') {
      // Public API swallows invalid IP as false (documented in node-cidr-matcher#16).
      // Accepting (match) is a disagreement; safe false is tracked as non-matching.
      return res.status === 'no-match'
    }
    if (lib === 'range_check') {
      return (
        res.status === 'no-match' &&
        res.metadata?.threwUncaught !== true &&
        res.metadata?.isIP === false
      )
    }
    return res.status === 'invalid-ip'
  }

  // 5. Zoned IPv6 (with canonical valid CIDR): strict default rejects zone containment (false)
  if (ev.zonedIpv6) {
    // Only Go/strict returns false without failing parse. Any match or parse-error on
    // a valid RFC 6874 unreserved zone is classified explicitly below.
    if (lib === 'cidr-matcher') {
      // cidr-matcher rejects all zoned IPv6 via node-ip6addr#3 (not zone-aware).
      return false
    }
    if (
      lib === 'ip-cidr' &&
      hasEmbeddedIpv4Tail(ev.ipInput) &&
      ev.cidr.ok &&
      ev.cidr.cidr.family === 6 &&
      ev.maskedContainsIgnoringZone === true
    ) {
      // Do not credit ip-cidr's IPv6-to-IPv4 coercion miss on ::ffff:a.b.c.d%zone
      // against an IPv6 CIDR as an agreement with Go's zonedIpv6Policy: 'reject'.
      return false
    }
    if (lib === 'range_check') {
      return res.status === 'no-match' && res.metadata?.isIP === true && res.metadata?.threwUncaught !== true
    }
    return res.status === 'no-match'
  }

  return false
}

export function classifyDisagreement(
  lib: ParserLibraryId,
  res: AdapterContainmentResult,
  ev: OracleContainmentEvaluation
): DriftClassification {
  const { ipInput, cidrInput } = ev

  // ---------------------------------------------------------------------------
  // A. range_check@4.1.0 specific rules
  // ---------------------------------------------------------------------------
  if (lib === 'range_check') {
    if (res.metadata?.threwUncaught) {
      return {
        bucket: 'candidate-novel-correctness-drift',
        ruleId: 'range-check-bare-ipv6-uncaught-throw',
        summary:
          'range_check.inRange() bare-IP branch calls ip6.normalize() without try/catch, throwing uncaught Error on embedded-IPv4 or zoned IPv6',
        reference:
          'keverw/range_check src/index.ts:64-68 (no upstream issue in range_check; adjacent to elgs/ip6#3)',
      }
    }

    if (!ev.cidr.ok) {
      if (isBareIpString(cidrInput)) {
        return {
          bucket: 'documented-dialect',
          ruleId: 'range-check-bare-ip-range-dialect',
          summary: 'range_check.inRange() accepts a bare IP address as an exact-match range',
          reference: 'keverw/range_check src/index.ts:64-68 (documented bare-IP comparison)',
        }
      }
      if (isLeadingZeroCidrPrefix(cidrInput)) {
        return {
          bucket: 'documented-dialect',
          ruleId: 'leading-zero-cidr-prefix-dialect',
          summary: 'Accepts leading-zero CIDR prefix length (e.g. /08, /00, /032) matching Python ipaddress vs Go net/netip',
          reference: 'ipaddr.js parseCIDR /^(.+)\\/(\\d+)$/ & Python ipaddress vs Go net/netip',
        }
      }
      if (ev.cidr.code === 'zone-not-allowed-in-cidr') {
        return {
          bucket: 'known-upstream',
          ruleId: 'ipaddr-zoned-cidr-acceptance',
          summary: 'Accepts IPv6 zone identifier inside CIDR prefix via ipaddr.js parseCIDR',
          reference: 'whitequark/ipaddr.js PR #217 (explicitly notes parseCIDR accepts zoned IPv6)',
        }
      }
      if (res.metadata?.isRange === true && isInetAtonIpv4CidrShape(cidrInput)) {
        return {
          bucket: 'documented-dialect',
          ruleId: 'inet-aton-non-canonical-ipv4-cidr',
          summary: 'Accepts BSD inet_aton octal/hex/shorthand IPv4 address in CIDR via ipaddr.js',
          reference: 'whitequark/ipaddr.js IPv4 inet_aton dialect',
        }
      }
      if (cidrInput.includes('/') && res.status === 'match') {
        return {
          bucket: 'candidate-novel-correctness-drift',
          ruleId: 'range-check-inrange-bypasses-parsecidr',
          summary:
            'range_check.inRange() splits CIDR on "/" and bypasses ipaddr.parseCIDR(), matching malformed masks (/, /-1, /abc, /8abc, /8/16, /8.5, /33, /+8, / 8, trailing space) while isRange() returns false',
          reference:
            'keverw/range_check src/index.ts:52-60 (no upstream issue in range_check; partially overlaps unreleased ipaddr.js PR #212 / 74ee4c5)',
        }
      }
    }

    if (ev.cidr.ok && ev.nonCanonicalHostBits) {
      if (!ev.ip.ok && isInetAtonIpv4Shape(ipInput) && res.status === 'match') {
        return {
          bucket: 'candidate-novel-correctness-drift',
          ruleId: 'range-check-inrange-inet-aton-asymmetry',
          summary:
            'range_check.inRange() uses raw ipaddr.parse() on CIDR queries (accepting inet_aton non-canonical IPv4 where isIP() returns false)',
          reference: 'keverw/range_check src/index.ts:56-57 vs version() #25',
        }
      }
      if (ev.ip.ok || res.status !== 'match') {
        return {
          bucket: 'documented-dialect',
          ruleId: 'non-canonical-cidr-host-bits-masked',
          summary: 'Accepts non-canonical CIDR host bits and applies network bitmask during containment',
          reference: 'RFC 4632 §3.1 host-in-subnet vs network-block mode (Go net/netip & Python strict=False)',
        }
      }
    }

    if (ev.ip.ok && ev.cidr.ok && isIpv4CompatDotted(ipInput)) {
      return {
        bucket: 'known-upstream',
        ruleId: 'ipaddr-ipv4-compat-rewritten-to-mapped',
        summary: 'Parses IPv4-compatible ::a.b.c.d as IPv4-mapped ::ffff:a.b.c.d (inherited from ipaddr.js@2.5.0)',
        reference: 'whitequark/ipaddr.js#219 / PR #220 (fixed on main 2145a6f, unreleased on npm 2.5.0)',
      }
    }

    if (ev.cidr.ok && !ev.ip.ok && hasEmbeddedIpv4Tail(ipInput)) {
      return {
        bucket: 'known-upstream',
        ruleId: 'ipaddr-embedded-ipv4-radixless-parseint',
        summary: 'Embedded IPv4 octets in IPv6 parsed via radix-less parseInt (inherited from ipaddr.js#213)',
        reference: 'whitequark/ipaddr.js#213 (closed NOT_PLANNED 2026-09-16)',
      }
    }

    if (ev.cidr.ok && !ev.ip.ok && isInetAtonIpv4Shape(ipInput) && res.status === 'match') {
      return {
        bucket: 'candidate-novel-correctness-drift',
        ruleId: 'range-check-inrange-inet-aton-asymmetry',
        summary:
          'range_check.inRange() matches inet_aton IPv4 forms against CIDRs even while range_check.isIP() returns false and bare-IP inRange() returns false',
        reference: 'keverw/range_check src/index.ts:56-68 vs #25 (no upstream issue)',
      }
    }

    if (ev.zonedIpv6) {
      if (res.metadata?.isIP === false) {
        return {
          bucket: 'known-upstream',
          ruleId: 'ipaddr-zone-unreserved-chars-rejected',
          summary: 'Rejects RFC 6874 unreserved zone characters (-, ., _, ~) on ipaddr.js@2.5.0',
          reference: 'whitequark/ipaddr.js PR #217 (fixed on main 3e7c4e7, unreleased on npm 2.5.0)',
        }
      }
      return {
        bucket: 'documented-dialect',
        ruleId: 'zoned-ipv6-containment-ignores-zone',
        summary: 'Ignores IPv6 zone ID during CIDR containment (matches Python ipaddress vs Go net/netip)',
        reference: 'RFC 4007 / Python ipaddress __contains__ vs Go netip.Prefix.Contains',
      }
    }
  }

  // ---------------------------------------------------------------------------
  // B. ipaddr.js@2.5.0 specific rules
  // ---------------------------------------------------------------------------
  if (lib === 'ipaddr.js') {
    if (!ev.cidr.ok) {
      if (isLeadingZeroCidrPrefix(cidrInput)) {
        return {
          bucket: 'documented-dialect',
          ruleId: 'leading-zero-cidr-prefix-dialect',
          summary: 'Accepts leading-zero CIDR prefix length (e.g. /08, /00, /032) matching Python ipaddress vs Go net/netip',
          reference: 'whitequark/ipaddr.js lib/ipaddr.js:418,917 & Python ipaddress vs Go net/netip',
        }
      }
      if (ev.cidr.code === 'zone-not-allowed-in-cidr') {
        return {
          bucket: 'known-upstream',
          ruleId: 'ipaddr-zoned-cidr-acceptance',
          summary: 'IPv6.parseCIDR accepts IPv6 zone identifier inside CIDR prefix',
          reference: 'whitequark/ipaddr.js PR #217 (explicitly notes parseCIDR accepts zoned IPv6)',
        }
      }
      if (isInetAtonIpv4CidrShape(cidrInput)) {
        return {
          bucket: 'documented-dialect',
          ruleId: 'inet-aton-non-canonical-ipv4-cidr',
          summary: 'Accepts BSD inet_aton octal/hex/shorthand IPv4 address in CIDR',
          reference: 'whitequark/ipaddr.js IPv4 inet_aton dialect',
        }
      }
    }

    if (ev.cidr.ok && ev.nonCanonicalHostBits) {
      if (!ev.ip.ok && isInetAtonIpv4Shape(ipInput)) {
        return {
          bucket: 'documented-dialect',
          ruleId: 'inet-aton-non-canonical-ipv4',
          summary: 'Accepts BSD inet_aton octal/hex/shorthand/integer IPv4 syntax',
          reference: 'whitequark/ipaddr.js documented IPv4 inet_aton parser',
        }
      }
      if (ev.ip.ok || res.status === 'invalid-ip') {
        return {
          bucket: 'documented-dialect',
          ruleId: 'non-canonical-cidr-host-bits-masked',
          summary: 'Accepts non-canonical CIDR host bits and masks during .match()',
          reference: 'whitequark/ipaddr.js#144 (by design; parseCIDR retains host bits, match masks)',
        }
      }
    }

    if (ev.ip.ok && ev.cidr.ok && isIpv4CompatDotted(ipInput)) {
      return {
        bucket: 'known-upstream',
        ruleId: 'ipaddr-ipv4-compat-rewritten-to-mapped',
        summary: 'IPv6.parse rewrites IPv4-compatible ::a.b.c.d to IPv4-mapped ::ffff:a.b.c.d',
        reference: 'whitequark/ipaddr.js#219 / PR #220 (fixed on main 2145a6f, unreleased on npm 2.5.0)',
      }
    }

    if (ev.cidr.ok && !ev.ip.ok && hasEmbeddedIpv4Tail(ipInput)) {
      return {
        bucket: 'known-upstream',
        ruleId: 'ipaddr-embedded-ipv4-radixless-parseint',
        summary: 'IPv6 transitional parser uses radix-less parseInt on embedded IPv4 octets (0177 -> 177, 08 -> 8, 0x7f -> 127)',
        reference: 'whitequark/ipaddr.js#213 (closed NOT_PLANNED 2026-09-16)',
      }
    }

    if (ev.cidr.ok && !ev.ip.ok && isInetAtonIpv4Shape(ipInput)) {
      return {
        bucket: 'documented-dialect',
        ruleId: 'inet-aton-non-canonical-ipv4',
        summary: 'Accepts BSD inet_aton octal/hex/shorthand/integer IPv4 syntax',
        reference: 'whitequark/ipaddr.js documented IPv4 inet_aton parser',
      }
    }

    if (ev.zonedIpv6) {
      if (res.status === 'invalid-ip') {
        return {
          bucket: 'known-upstream',
          ruleId: 'ipaddr-zone-unreserved-chars-rejected',
          summary: 'ipaddr.js@2.5.0 zoneIndex regex %[0-9a-z]{1,} rejects RFC 6874 unreserved characters (-, ., _, ~)',
          reference: 'whitequark/ipaddr.js PR #217 (fixed on main 3e7c4e7, unreleased on npm 2.5.0)',
        }
      }
      return {
        bucket: 'documented-dialect',
        ruleId: 'zoned-ipv6-containment-ignores-zone',
        summary: 'Ignores IPv6 zone ID during CIDR containment (matches Python ipaddress vs Go net/netip)',
        reference: 'RFC 4007 / Python ipaddress __contains__ vs Go netip.Prefix.Contains',
      }
    }
  }

  // ---------------------------------------------------------------------------
  // C. netmask@2.1.2 specific rules (accounting for stale npm dist/ vs master!)
  // ---------------------------------------------------------------------------
  if (lib === 'netmask') {
    // Stale npm dist/ missing #62 / PR #63 (cross-family .contains() throws)
    if (ev.crossFamily && res.metadata?.threwInContains) {
      return {
        bucket: 'known-upstream',
        ruleId: 'netmask-cross-family-throws-stale-dist',
        summary:
          'netmask@2.1.2 .contains() throws on cross-family IPv4/IPv6 queries (fixed on master 0cf598f, missing from stale npm 2.1.2 dist/)',
        reference: 'rs/node-netmask#62 / PR #63 (fixed on master; npm 2.1.2 dist/ byte-identical to 2.1.1)',
      }
    }

    // Stale npm dist/ missing #50 / PR #66 (32-bit >>> 0 overflow wrap in parseNum)
    if (hasOverflowIpv4Component(ipInput) || hasOverflowIpv4Component(cidrInput)) {
      return {
        bucket: 'known-upstream',
        ruleId: 'netmask-ipv4-32bit-wrap-stale-dist',
        summary:
          'netmask@2.1.2 parseNum wraps >2^32 IPv4 components via >>> 0 before bounds check (fixed on master e6065bb, missing from stale npm 2.1.2 dist/)',
        reference: 'rs/node-netmask#50 / PR #66 (fixed on master; npm 2.1.2 dist/ byte-identical to 2.1.1)',
      }
    }

    if (!ev.cidr.ok) {
      const slashIdx = cidrInput.indexOf('/')
      const maskPart = slashIdx !== -1 ? cidrInput.slice(slashIdx + 1) : ''

      // Stale npm dist/ missing PR #61 (negative IPv4 CIDR prefix)
      if (!cidrInput.includes(':') && slashIdx !== -1 && /^-\d+$/.test(maskPart)) {
        return {
          bucket: 'known-upstream',
          ruleId: 'netmask-negative-v4-prefix-stale-dist',
          summary:
            'netmask@2.1.2 accepts negative IPv4 CIDR prefix (/-1 -> maskLong=0 matching all IPv4; fixed on master 8d1da85, missing from stale npm 2.1.2 dist/)',
          reference: 'rs/node-netmask PR #61 (fixed on master; npm 2.1.2 dist/ byte-identical to 2.1.1)',
        }
      }

      // Candidate novel: IPv4 multi-slash (10.0.0.0/8/16) or empty trailing slash (10.0.0.0/ -> /32)
      if (
        !cidrInput.includes(':') &&
        slashIdx !== -1 &&
        (maskPart === '' || cidrInput.indexOf('/', slashIdx + 1) !== -1)
      ) {
        return {
          bucket: 'candidate-novel-correctness-drift',
          ruleId: 'netmask-v4-multi-slash-and-empty-mask',
          summary:
            'netmask4.ts split("/", 2) silently drops extra slash segments (10.0.0.0/8/16 -> /8) and defaults empty trailing slash (10.0.0.0/ -> /32), even with open PR #65',
          reference: 'rs/node-netmask lib/netmask4.ts:120,124 (reproduces on npm 2.1.2 & master; no open issue/PR)',
        }
      }

      // netmask README explicitly documents stripping zone IDs from network
      // strings, including bare fe80::1%eth0. Do not report valid zone IDs as
      // candidate-novel merely because the strict oracle rejects zoned CIDRs.
      if (ev.ip.ok && isDocumentedNetmaskZonedNetwork(cidrInput)) {
        return {
          bucket: 'documented-dialect',
          ruleId: 'netmask-documented-zoned-network',
          summary: 'Strips a valid IPv6 zone ID from the network address, as documented in the netmask README',
          reference: 'rs/node-netmask README.md IPv6 examples (fe80::1%eth0: Zone IDs are stripped)',
        }
      }

      // Candidate novel: an empty or malformed zone is silently stripped,
      // including from a queried IP. Valid zones are handled above.
      if (
        hasInvalidOrTrailingIpv6ZoneInCidr(cidrInput) ||
        (!ev.ip.ok &&
          (ev.ip.code === 'empty-zone-id' || ev.ip.code === 'invalid-zone-id') &&
          res.status !== 'invalid-ip' &&
          res.status !== 'invalid-cidr')
      ) {
        return {
          bucket: 'candidate-novel-correctness-drift',
          ruleId: 'netmask-v6-unconditional-zone-strip',
          summary:
            'netmask6.ts strips malformed empty/invalid zone IDs instead of rejecting the input; valid zone stripping is documented',
          reference: 'rs/node-netmask lib/netmask6.ts:7-10 and README.md IPv6 examples (malformed-zone behavior reproduces on npm 2.1.2 & master)',
        }
      }

      // Candidate novel: zero-length "::" inside IPv6 CIDR (e.g. 1:2:3:4:5:6:7::8/64)
      if (
        ev.cidr.code === 'invalid-address' &&
        cidrInput.includes(':') &&
        ev.cidr.addressError === 'double-colon-zero-expansion'
      ) {
        return {
          bucket: 'candidate-novel-correctness-drift',
          ruleId: 'netmask-v6-zero-length-double-colon',
          summary:
            'netmask6.ts checks missing < 0 instead of missing <= 0, accepting zero-length "::" (1:2:3:4:5:6:7::8) in violation of RFC 4291 §2.2',
          reference: 'rs/node-netmask lib/netmask6.ts:36 (reproduces on npm 2.1.2 & master; no open issue/PR)',
        }
      }

      // Candidate novel: embedded inet_aton IPv4 inside IPv6 CIDR
      if (
        ev.cidr.code === 'invalid-address' &&
        cidrInput.includes(':') &&
        ev.cidr.addressError === 'invalid-ipv6-embedded-ipv4'
      ) {
        return {
          bucket: 'candidate-novel-correctness-drift',
          ruleId: 'netmask-v6-embedded-ipv4-inet-aton',
          summary:
            'netmask6.ts delegates IPv6-embedded IPv4 to inet_aton ip2long(), accepting octal/hex/shorthand embedded IPv4 (::ffff:0177.0.0.1, ::ffff:127.1)',
          reference: 'rs/node-netmask lib/netmask6.ts:14-21 (reproduces on npm 2.1.2 & master; no open issue/PR)',
        }
      }

      // Candidate novel: non-hex or overlong IPv6 hextet inside CIDR (e.g. 2001:db8:...:1g/32, 2001:00db8::/32)
      if (
        ev.cidr.code === 'invalid-address' &&
        cidrInput.includes(':') &&
        (ev.cidr.addressError === 'invalid-ipv6-hextet' || isOverlongIpv6Hextet(cidrInput))
      ) {
        return {
          bucket: 'candidate-novel-correctness-drift',
          ruleId: 'netmask-v6-unvalidated-parseint-hextet',
          summary:
            'netmask6.ts parseIPv6Pure() uses unvalidated parseInt(g, 16), accepting non-hex suffixes (1g), 0x1, -0, +1, overlong hextets, and whitespace inside IPv6 hextets',
          reference: 'rs/node-netmask lib/netmask6.ts:54 (reproduces on npm 2.1.2 & master; no open issue/PR)',
        }
      }

      // Known upstream: open PR #65 for non-decimal parseInt prefix lengths (8abc, +8, " 8", "8 ", 32abc, 0x10, 32/64)
      if (
        slashIdx !== -1 &&
        (ev.cidr.code === 'invalid-prefix' ||
          (cidrInput.includes(':') && ev.cidr.code === 'multiple-slashes')) &&
        !isLeadingZeroCidrPrefix(cidrInput) &&
        !isDottedMaskCidr(cidrInput) &&
        !/^(?:0|[1-9][0-9]*)$/.test(maskPart)
      ) {
        return {
          bucket: 'known-upstream',
          ruleId: 'netmask-non-decimal-parseint-prefix',
          summary:
            'netmask accepts non-decimal/trailing-garbage CIDR prefix lengths via parseInt(..., 10) (e.g. /8abc, /+8, / 8, /8 , /32abc, /0x10 -> ::/0, /32/64)',
          reference: 'rs/node-netmask#50 / open PR #65 (Reject prefix lengths that are not plain decimal integers)',
        }
      }

      if (isLeadingZeroCidrPrefix(cidrInput)) {
        return {
          bucket: 'documented-dialect',
          ruleId: 'leading-zero-cidr-prefix-dialect',
          summary: 'Accepts leading-zero CIDR prefix length (e.g. /08, /00, /032) matching Python ipaddress vs Go net/netip',
          reference: 'rs/node-netmask & Python ipaddress vs Go net/netip',
        }
      }

      if (isBareIpString(cidrInput) || isDottedMaskCidr(cidrInput)) {
        return {
          bucket: 'documented-dialect',
          ruleId: 'netmask-bare-ip-or-dotted-mask-cidr',
          summary: 'netmask accepts bare IP (default /32 or /128) and dotted netmask notation',
          reference: 'rs/node-netmask documented constructor dialect (matches Python ip_network)',
        }
      }

      if (isInetAtonIpv4CidrShape(cidrInput) || isInetAtonIpv4Shape(cidrInput)) {
        return {
          bucket: 'documented-dialect',
          ruleId: 'inet-aton-non-canonical-ipv4-cidr',
          summary: 'Accepts BSD inet_aton octal/hex/shorthand IPv4 address in CIDR (note 10/8 -> 0.0.0.0/8)',
          reference: 'rs/node-netmask#45 (closed as intentional libc inet_aton dialect)',
        }
      }
    }

    if (ev.cidr.ok && ev.nonCanonicalHostBits) {
      if (ev.ip.ok || res.status === 'invalid-ip') {
        return {
          bucket: 'documented-dialect',
          ruleId: 'non-canonical-cidr-host-bits-masked',
          summary: 'Accepts non-canonical CIDR host bits and masks base network during construction',
          reference: 'RFC 4632 §3.1 host-in-subnet vs network-block mode',
        }
      }
    }

    if (ev.cidr.ok && !ev.ip.ok) {
      if (ev.ip.code === 'double-colon-zero-expansion') {
        return {
          bucket: 'candidate-novel-correctness-drift',
          ruleId: 'netmask-v6-zero-length-double-colon',
          summary:
            'netmask6.ts checks missing < 0 instead of missing <= 0, accepting zero-length "::" (1:2:3:4:5:6:7::8) in violation of RFC 4291 §2.2',
          reference: 'rs/node-netmask lib/netmask6.ts:36 (reproduces on npm 2.1.2 & master; no open issue/PR)',
        }
      }
      if (ev.ip.code === 'empty-zone-id' || ev.ip.code === 'invalid-zone-id') {
        return {
          bucket: 'candidate-novel-correctness-drift',
          ruleId: 'netmask-v6-unconditional-zone-strip',
          summary:
            'netmask6.ts strips malformed empty/invalid zone IDs instead of rejecting the input; valid zone stripping is documented',
          reference: 'rs/node-netmask lib/netmask6.ts:7-10 and README.md IPv6 examples (malformed-zone behavior reproduces on npm 2.1.2 & master)',
        }
      }
      if (ev.ip.code === 'invalid-ipv6-embedded-ipv4') {
        return {
          bucket: 'candidate-novel-correctness-drift',
          ruleId: 'netmask-v6-embedded-ipv4-inet-aton',
          summary:
            'netmask6.ts delegates IPv6-embedded IPv4 to inet_aton ip2long(), accepting octal/hex/shorthand embedded IPv4 (::ffff:0177.0.0.1, ::ffff:127.1)',
          reference: 'rs/node-netmask lib/netmask6.ts:14-21 (reproduces on npm 2.1.2 & master; no open issue/PR)',
        }
      }
      if (ev.ip.code === 'invalid-ipv6-hextet' || isOverlongIpv6Hextet(ipInput)) {
        return {
          bucket: 'candidate-novel-correctness-drift',
          ruleId: 'netmask-v6-unvalidated-parseint-hextet',
          summary:
            'netmask6.ts parseIPv6Pure() uses unvalidated parseInt(g, 16), accepting non-hex suffixes (1g), 0x1, -0, +1, overlong hextets, and trailing/leading whitespace in hextets',
          reference: 'rs/node-netmask lib/netmask6.ts:54 (reproduces on npm 2.1.2 & master; no open issue/PR)',
        }
      }
      if (isInetAtonIpv4Shape(ipInput)) {
        return {
          bucket: 'documented-dialect',
          ruleId: 'inet-aton-non-canonical-ipv4',
          summary: 'Accepts BSD inet_aton octal/hex/shorthand/integer IPv4 syntax',
          reference: 'rs/node-netmask#45 (closed as intentional libc inet_aton dialect)',
        }
      }
    }

    if (ev.zonedIpv6) {
      return {
        bucket: 'documented-dialect',
        ruleId: 'zoned-ipv6-containment-ignores-zone',
        summary: 'Strips IPv6 zone ID during CIDR containment (matches Python ipaddress vs Go net/netip)',
        reference: 'RFC 4007 / Python ipaddress __contains__ vs Go netip.Prefix.Contains',
      }
    }
  }

  // ---------------------------------------------------------------------------
  // D. ip-cidr@4.0.2 specific rules
  // ---------------------------------------------------------------------------
  if (lib === 'ip-cidr') {
    // Candidate novel: IPv6 embedded-IPv4 CIDR corruption (::ffff:1.0.0.0/104 throws,
    // ::ffff:10.0.0.0/104 & 2001:db8::10.0.0.0/120 collapse to IPv4 /32,
    // 2001:db8::1.2.3.0/24 collapses to IPv4 1.2.3.0/24)
    if (hasEmbeddedIpv4Tail(cidrInput)) {
      return {
        bucket: 'candidate-novel-correctness-drift',
        ruleId: 'ip-cidr-ipv6-dotted-cidr-corruption',
        summary:
          'ip-cidr IPCIDR.createAddress() strips IPv6 prefixes and discards /104 or /120 masks on dotted-quad IPv6 CIDRs (1-digit octets throw or become IPv4 /24; 2/3-digit octets collapse to IPv4 /32)',
        reference: 'ortexx/ip-cidr index.js:178,182-184 (reproduces on 4.0.2 & master; no open issue/PR)',
      }
    }

    // Evaluate CIDR-level rules BEFORE IP-level embedded-IPv4 coercion so invalid
    // or non-canonical CIDRs paired with ::ffff:a.b.c.d IPs are classified by
    // their exact CIDR rule and never falsely promoted to candidate-novel.
    if (!ev.cidr.ok) {
      if (cidrInput.includes(':') && ev.cidr.code === 'multiple-slashes') {
        return {
          bucket: 'known-upstream',
          ruleId: 'ip-cidr-ipv6-multi-slash-cidr',
          summary:
            'ip-cidr@4.0.2 accepts multi-slash IPv6 CIDR (e.g. 2001:db8::/32/64) by matching trailing /64 via transitive ip-address@9.0.5',
          reference:
            'ortexx/ip-cidr#53 (PR #52/#54) + beaugunderson/ip-address commit 56368cb / CVE-2026-69192 / GHSA-mwp4-54f8-5fhr (fixed in ip-address@10.3.1, src/ipv6.ts:140-145)',
        }
      }
      if (
        hasInvalidOrTrailingIpv6ZoneInCidr(cidrInput) ||
        (!ev.ip.ok &&
          (ev.ip.code === 'empty-zone-id' || ev.ip.code === 'invalid-zone-id') &&
          res.status !== 'invalid-ip' &&
          res.status !== 'invalid-cidr')
      ) {
        return IP_ADDRESS_PERMISSIVE_ZONE_CLASSIFICATION
      }
      if (isLeadingZeroCidrPrefix(cidrInput)) {
        return {
          bucket: 'documented-dialect',
          ruleId: 'leading-zero-cidr-prefix-dialect',
          summary: 'Accepts leading-zero CIDR prefix length (e.g. /08, /00, /032) matching Python ipaddress vs Go net/netip',
          reference: 'ortexx/ip-cidr (ip-address@9.0.5) & Python ipaddress vs Go net/netip',
        }
      }
      if (ev.cidr.code === 'zone-not-allowed-in-cidr') {
        return {
          bucket: 'documented-dialect',
          ruleId: 'ip-address-zoned-cidr-acceptance',
          summary: 'Accepts IPv6 zone identifier inside CIDR prefix via ip-address@9.0.5 Address6',
          reference: 'beaugunderson/ip-address@9.0.5 dist/ipv6.js:117-136 (also accepted by Python ipaddress)',
        }
      }
    }

    if (ev.cidr.ok && ev.nonCanonicalHostBits) {
      return {
        bucket: 'known-upstream',
        ruleId: 'ip-cidr-non-canonical-host-bits',
        summary: 'ip-cidr accepts non-canonical CIDR host bits and computes masked range bounds',
        reference: 'ortexx/ip-cidr#51 (open: Add stricter validation for CIDR checking)',
      }
    }

    // Documented dialect (ortexx/ip-cidr#16): ip-cidr intentionally unwraps valid
    // IPv4-mapped ::ffff:a.b.c.d against IPv4 CIDRs (e.g. ::ffff:127.0.0.1 in 127.0.0.0/8).
    if (
      ev.ip.ok &&
      ev.ip.ip.isIpv4Mapped &&
      isIpv4MappedDotted(ipInput) &&
      ev.cidr.ok &&
      !ev.nonCanonicalHostBits &&
      ev.cidr.cidr.family === 4 &&
      res.status === 'match'
    ) {
      return {
        bucket: 'documented-dialect',
        ruleId: 'ip-cidr-v4mapped-unwrapped-for-v4-cidr',
        summary:
          'ip-cidr@4.0.2 intentionally unwraps valid dotted ::ffff:a.b.c.d addresses when matching against IPv4 CIDRs (added in #16)',
        reference: 'ortexx/ip-cidr#16 (commits 8f76c93 & b5538c9)',
      }
    }

    // Candidate novel: IPv6 embedded-IPv4 IP address coercion to IPv4 — breaks
    // ::ffff:a.b.c.d against IPv6 CIDRs (::ffff:0:0/96), coerces non-mapped
    // IPv6 (2001:db8::a.b.c.d, 64:ff9b::a.b.c.d, ::a.b.c.d) to IPv4, and strips
    // invalid IPv6 prefixes like 1:2:3:4:5:6::1.2.3.4 into valid IPv4 1.2.3.4!
    if (
      ev.cidr.ok &&
      !ev.nonCanonicalHostBits &&
      hasEmbeddedIpv4Tail(ipInput) &&
      res.status !== 'invalid-ip'
    ) {
      return {
        bucket: 'candidate-novel-correctness-drift',
        ruleId: 'ip-cidr-ipv6-embedded-v4-coercion',
        summary:
          'ip-cidr IPCIDR.createAddress() unconditionally coerces dotted-quad IPv6 (including non-mapped 2001:db8::a.b.c.d, 64:ff9b::a.b.c.d, ::a.b.c.d, and invalid 1:2:3:4:5:6::1.2.3.4) into IPv4, causing matches against IPv4 CIDRs and misses against their own IPv6 CIDRs (including ::ffff:0:0/96)',
        reference: 'ortexx/ip-cidr index.js:178,182-184 (reproduces on 4.0.2 & master; no open issue/PR)',
      }
    }

    // Known upstream: cross-family isInSubnet via ip-address@9.0.5 (CVE-2026-101912 / #53)
    if (ev.crossFamily && res.status === 'match') {
      return {
        bucket: 'known-upstream',
        ruleId: 'ip-cidr-cross-family-isinsubnet',
        summary:
          'ip-cidr@4.0.2 inherits ip-address@9.0.5 cross-family isInSubnet() bug (e.g. ::1 in 0.0.0.0/0, 0a00::1 in 10.0.0.0/8, 127.0.0.1 in ::/0)',
        reference: 'ortexx/ip-cidr#53 (PR #52/#54) + beaugunderson/ip-address CVE-2026-101912 / GHSA-j6r3-76f7-8jcv',
      }
    }

    if (
      ev.cidr.ok &&
      !ev.ip.ok &&
      (ev.ip.code === 'empty-zone-id' || ev.ip.code === 'invalid-zone-id') &&
      res.status !== 'invalid-ip'
    ) {
      return IP_ADDRESS_PERMISSIVE_ZONE_CLASSIFICATION
    }

    if (ev.zonedIpv6) {
      return {
        bucket: 'documented-dialect',
        ruleId: 'zoned-ipv6-containment-ignores-zone',
        summary: 'Ignores IPv6 zone ID during CIDR containment (matches Python ipaddress vs Go net/netip)',
        reference: 'RFC 4007 / Python ipaddress __contains__ vs Go netip.Prefix.Contains',
      }
    }
  }

  // ---------------------------------------------------------------------------
  // E. cidr-matcher@2.1.1 / ip6addr@0.2.5 specific rules
  // ---------------------------------------------------------------------------
  if (lib === 'cidr-matcher') {
    // Candidate novel: leading-zero IPv4 octets parsed as DECIMAL via jsprim.parseInteger(base: 10)
    if (
      (!ev.ip.ok && (hasLeadingZeroDecimalOctet(ipInput) || (isIpv4MappedDotted(ipInput) && hasLeadingZeroDecimalOctet(ipInput.slice(ipInput.lastIndexOf(':') + 1))))) ||
      (!ev.cidr.ok && hasLeadingZeroDecimalOctet(cidrInput.split('/')[0]))
    ) {
      return {
        bucket: 'candidate-novel-correctness-drift',
        ruleId: 'cidr-matcher-leading-zero-decimal-ipv4',
        summary:
          'cidr-matcher (ip6addr@0.2.5) parses leading-zero IPv4 octets as DECIMAL via jsprim.parseInteger(base: 10) (0177 -> 177, 010 -> 10, 08 -> 8), contradicting both strict RFC and octal parsers',
        reference: 'TritonDataCenter/node-ip6addr ip6addr.js:625 + jsprim@2.0.2 (no upstream issue; distinct from node-cidr-matcher#16)',
      }
    }

    // Candidate novel: >4-hex-digit IPv6 hextets accepted (in IP or CIDR position)
    if (
      (!ev.ip.ok && isOverlongIpv6Hextet(ipInput)) ||
      (!ev.cidr.ok && isOverlongIpv6Hextet(cidrInput))
    ) {
      return {
        bucket: 'candidate-novel-correctness-drift',
        ruleId: 'cidr-matcher-v6-overlong-hextet',
        summary:
          'cidr-matcher (ip6addr@0.2.5) accepts >4-hex-digit IPv6 groups (e.g. 2001:00db8::1, 00001::1, 2001:00db8::/32) with no field.length <= 4 check',
        reference: 'TritonDataCenter/node-ip6addr ip6addr.js:615-621 (reproduces on 0.2.5 & master; no upstream issue)',
      }
    }

    // Candidate novel: zero-length :: accepted (in IP or CIDR position)
    if (
      (!ev.ip.ok && ev.ip.code === 'double-colon-zero-expansion') ||
      (!ev.cidr.ok &&
        ev.cidr.code === 'invalid-address' &&
        ev.cidr.addressError === 'double-colon-zero-expansion')
    ) {
      return {
        bucket: 'candidate-novel-correctness-drift',
        ruleId: 'cidr-matcher-v6-zero-length-double-colon',
        summary:
          'cidr-matcher (ip6addr@0.2.5) accepts zero-length "::" (1:2:3:4:5:6:7::8, 1:2:3:4:5:6:7::8/64) in violation of RFC 4291 §2.2',
        reference: 'TritonDataCenter/node-ip6addr ip6addr.js:639-649 (reproduces on 0.2.5 & master; no upstream issue)',
      }
    }

    // Documented dialect: unified ::ffff:0:0/96 IPv4 representation
    if (ev.crossFamily && res.status === 'match') {
      return {
        bucket: 'documented-dialect',
        ruleId: 'cidr-matcher-unified-v4mapped-space',
        summary:
          'cidr-matcher (ip6addr) embeds bare IPv4 inside ::ffff:0:0/96, causing cross-family matches (::ffff:127.0.0.1 in 127.0.0.0/8, 127.0.0.1 in ::/0 and ::ffff:0:0/96)',
        reference: 'TritonDataCenter/node-ip6addr ip6addr.js:186-192,362-364,600-604 (node-ip6addr#5, #7)',
      }
    }

    // Documented dialect / limitation: ip6addr restricts dotted-quad IPv6 strictly to ::ffff:0:0/96
    if (
      (ev.ip.ok && hasEmbeddedIpv4Tail(ipInput) && !isIpv4MappedDotted(ipInput)) ||
      (ev.cidr.ok && hasEmbeddedIpv4Tail(cidrInput) && !isIpv4MappedDotted(cidrInput))
    ) {
      return {
        bucket: 'documented-dialect',
        ruleId: 'cidr-matcher-rejects-non-mapped-embedded-ipv4',
        summary:
          'cidr-matcher (ip6addr@0.2.5) restricts IPv6 dotted-quad tail notation exclusively to ::ffff:0:0/96, rejecting valid RFC 4291 §2.2 forms (::127.0.0.1, 2001:db8::1.2.3.4, 64:ff9b::127.0.0.1)',
        reference: 'TritonDataCenter/node-ip6addr ip6addr.js:656 (explicit ::ffff-only guard)',
      }
    }

    if (!ev.cidr.ok && isLeadingZeroCidrPrefix(cidrInput)) {
      return {
        bucket: 'documented-dialect',
        ruleId: 'leading-zero-cidr-prefix-dialect',
        summary: 'Accepts leading-zero CIDR prefix length (e.g. /08, /00, /032) matching Python ipaddress vs Go net/netip',
        reference: 'TritonDataCenter/node-ip6addr CIDR regex & Python ipaddress vs Go net/netip',
      }
    }

    if (ev.cidr.ok && ev.nonCanonicalHostBits) {
      return {
        bucket: 'documented-dialect',
        ruleId: 'non-canonical-cidr-host-bits-masked',
        summary: 'Accepts non-canonical CIDR host bits and masks base network during CIDR creation',
        reference: 'RFC 4632 §3.1 host-in-subnet vs network-block mode',
      }
    }

    if (ev.zonedIpv6) {
      return {
        bucket: 'known-upstream',
        ruleId: 'cidr-matcher-no-ipv6-zone-support',
        summary: 'cidr-matcher (ip6addr) lacks IPv6 zone ID support and silently returns false via Matcher.contains()',
        reference: 'TritonDataCenter/node-ip6addr#3 (open) + pracucci/node-cidr-matcher#16',
      }
    }
  }

  return {
    bucket: 'unclassified',
    ruleId: 'unclassified-anomaly',
    summary: `Unclassified disagreement on ${lib}`,
    reference: 'requires manual root-cause inspection',
  }
}

function compareCrossRuntimeOracles(
  cases: readonly CorpusCase[],
  oracleEvals: readonly OracleContainmentEvaluation[],
  pyResult: CrossRuntimeOracleResult<PythonIpOracleRow>,
  goResult: CrossRuntimeOracleResult<GoNetipOracleRow>
): OracleParitySummary {
  let strictNonZonedCanonicalChecked = 0
  let strictNonZonedAllChecked = 0
  let pythonStrictParityMismatches = 0
  let goStrictParityMismatches = 0
  let threeWayCanonicalFormattingMismatches = 0

  const documentedOracleBoundaries = {
    zonedIpv6ContainmentSplit: 0,
    pythonAcceptsZonedCidr: 0,
    pythonAcceptsLeadingZeroPrefix: 0,
    pythonAcceptsBareOrDottedMaskCidr: 0,
    permissiveZoneCharactersSplit: 0,
  }

  const unexpectedOracleMismatches: OracleParitySummary['unexpectedOracleMismatches'] = []

  const pyRows = pyResult.status === 'available' ? pyResult.results : null
  const goRows = goResult.status === 'available' ? goResult.results : null

  for (let i = 0; i < cases.length; i++) {
    const c = cases[i]
    const ev = oracleEvals[i]
    const py = pyRows ? pyRows[i] : null
    const go = goRows ? goRows[i] : null

    // Track the 5 documented Python vs Go oracle boundaries across the corpus.
    if (
      ev.zonedIpv6 &&
      ev.cidr.ok &&
      py &&
      go &&
      py.maskedContains === true &&
      go.maskedContains === false
    ) {
      documentedOracleBoundaries.zonedIpv6ContainmentSplit += 1
    }
    if (!ev.cidr.ok && ev.cidr.code === 'zone-not-allowed-in-cidr' && py && py.maskedCidrValid) {
      documentedOracleBoundaries.pythonAcceptsZonedCidr += 1
    }
    if (!ev.cidr.ok && isLeadingZeroCidrPrefix(c.cidr) && py && py.maskedCidrValid && (!go || !go.cidrValid)) {
      documentedOracleBoundaries.pythonAcceptsLeadingZeroPrefix += 1
    }
    if (
      !ev.cidr.ok &&
      (isBareIpString(c.cidr) || isDottedMaskCidr(c.cidr)) &&
      py &&
      py.maskedCidrValid &&
      (!go || !go.cidrValid)
    ) {
      documentedOracleBoundaries.pythonAcceptsBareOrDottedMaskCidr += 1
    }
    if (
      !ev.ip.ok &&
      ev.ip.code === 'invalid-zone-id' &&
      ((py && py.ipValid) || (go && go.ipValid))
    ) {
      documentedOracleBoundaries.permissiveZoneCharactersSplit += 1
    }

    // Strict non-zoned parity checks:
    // Whenever our pure BigInt oracle says IP is valid non-zoned AND CIDR is valid,
    // BOTH Python (strict & masked) and Go (masked & isCanonical) MUST match 100%!
    if (ev.ip.ok && !ev.zonedIpv6 && ev.cidr.ok) {
      strictNonZonedAllChecked += 1
      if (ev.cidr.cidr.isCanonicalNetwork) {
        strictNonZonedCanonicalChecked += 1
      }

      if (py) {
        const pyCanonicalOk =
          py.ipValid &&
          py.ipFamily === ev.ip.ip.family &&
          py.ipCanonical !== null &&
          (py.ipCanonical === ev.ip.ip.canonical ||
            // Fallback tolerance for Python < 3.11.4 formatting ::ffff: as hex:
            // parsed numeric BigInt value MUST still match identically.
            (() => {
              const reparsed = parseIpStrict(py.ipCanonical)
              return reparsed.ok && reparsed.ip.family === ev.ip.ip.family && reparsed.ip.value === ev.ip.ip.value
            })())

        const pyMaskedOk =
          py.maskedCidrValid &&
          py.maskedCidrFamily === ev.cidr.cidr.family &&
          py.maskedContains === ev.maskedContains

        const pyStrictOk = ev.cidr.cidr.isCanonicalNetwork
          ? py.strictCidrValid && py.strictContains === ev.strictContains
          : !py.strictCidrValid

        if (!pyCanonicalOk || !pyMaskedOk || !pyStrictOk) {
          pythonStrictParityMismatches += 1
          if (unexpectedOracleMismatches.length < 20) {
            unexpectedOracleMismatches.push({
              caseId: c.id,
              ip: c.ip,
              cidr: c.cidr,
              oracle: 'python',
              detail: `ipValid=${py.ipValid} pyCanon=${py.ipCanonical} vs ${ev.ip.ip.canonical}, strict=${py.strictContains}/${ev.strictContains}, masked=${py.maskedContains}/${ev.maskedContains}`,
            })
          }
        }
        if (py.ipCanonical !== ev.ip.ip.canonical) {
          threeWayCanonicalFormattingMismatches += 1
        }
      }

      if (go) {
        const goOk =
          go.ipValid &&
          go.ipFamily === ev.ip.ip.family &&
          go.ipCanonical === ev.ip.ip.canonical &&
          go.cidrValid &&
          go.cidrFamily === ev.cidr.cidr.family &&
          go.cidrCanonical === ev.cidr.cidr.canonicalCidr &&
          go.cidrIsCanonical === ev.cidr.cidr.isCanonicalNetwork &&
          go.maskedContains === ev.maskedContains &&
          go.prefixContains === ev.maskedContains

        if (!goOk) {
          goStrictParityMismatches += 1
          if (unexpectedOracleMismatches.length < 20) {
            unexpectedOracleMismatches.push({
              caseId: c.id,
              ip: c.ip,
              cidr: c.cidr,
              oracle: 'go',
              detail: `ipValid=${go.ipValid} goCanon=${go.ipCanonical} vs ${ev.ip.ip.canonical}, cidr=${go.cidrCanonical} vs ${ev.cidr.cidr.canonicalCidr}, masked=${go.maskedContains}/${ev.maskedContains}`,
            })
          }
        }
        if (go.ipCanonical !== ev.ip.ip.canonical) {
          threeWayCanonicalFormattingMismatches += 1
        }
      }
    }

    // Reverse invalid-IP rejection parity:
    // Whenever our pure BigInt oracle rejects a non-zoned IP (excluding invalid/empty
    // zone syntax covered by documented Boundary #5), neither Python nor Go may
    // unexpectedly accept it.
    if (
      !ev.ip.ok &&
      !ev.zonedIpv6 &&
      ev.ip.code !== 'invalid-zone-id' &&
      ev.ip.code !== 'empty-zone-id'
    ) {
      if (py && py.ipValid) {
        pythonStrictParityMismatches += 1
        if (unexpectedOracleMismatches.length < 20) {
          unexpectedOracleMismatches.push({
            caseId: c.id,
            ip: c.ip,
            cidr: c.cidr,
            oracle: 'python',
            detail: `unexpected Python ipValid=true on invalid IP (${ev.ip.code}): pyCanon=${String(py.ipCanonical)}`,
          })
        }
      }
      if (go && go.ipValid) {
        goStrictParityMismatches += 1
        if (unexpectedOracleMismatches.length < 20) {
          unexpectedOracleMismatches.push({
            caseId: c.id,
            ip: c.ip,
            cidr: c.cidr,
            oracle: 'go',
            detail: `unexpected Go ipValid=true on invalid IP (${ev.ip.code}): goCanon=${String(go.ipCanonical)}`,
          })
        }
      }
    }

    // Reverse invalid-CIDR rejection parity:
    // Go net/netip must reject every invalid CIDR; Python ipaddress must reject
    // every invalid CIDR outside the documented boundaries (#2 zoned CIDR,
    // #3 leading-zero prefix, #4 bare IP or dotted mask, or permissive zoned bare IP).
    if (!ev.cidr.ok) {
      if (go && go.cidrValid) {
        goStrictParityMismatches += 1
        if (unexpectedOracleMismatches.length < 20) {
          unexpectedOracleMismatches.push({
            caseId: c.id,
            ip: c.ip,
            cidr: c.cidr,
            oracle: 'go',
            detail: `unexpected Go cidrValid=true on invalid CIDR (${ev.cidr.code}): goCidr=${String(go.cidrCanonical)}`,
          })
        }
      }
      const inDocumentedPythonCidrBoundary =
        ev.cidr.code === 'zone-not-allowed-in-cidr' ||
        isLeadingZeroCidrPrefix(c.cidr) ||
        isBareIpString(c.cidr) ||
        isDottedMaskCidr(c.cidr) ||
        hasInvalidOrTrailingIpv6ZoneInCidr(c.cidr)
      if (!inDocumentedPythonCidrBoundary && py && py.maskedCidrValid) {
        pythonStrictParityMismatches += 1
        if (unexpectedOracleMismatches.length < 20) {
          unexpectedOracleMismatches.push({
            caseId: c.id,
            ip: c.ip,
            cidr: c.cidr,
            oracle: 'python',
            detail: `unexpected Python maskedCidrValid=true on invalid CIDR (${ev.cidr.code}): pyCidr=${String(py.maskedCidrCanonical)}`,
          })
        }
      }
    }
  }

  return {
    pythonStatus: pyResult.status,
    pythonVersion: pyResult.version,
    pythonReason: pyResult.status === 'unavailable' ? pyResult.reason : null,
    goStatus: goResult.status,
    goVersion: goResult.version,
    goReason: goResult.status === 'unavailable' ? goResult.reason : null,
    goOraclePath: goResult.oraclePath ?? null,
    strictNonZonedCanonicalChecked,
    strictNonZonedAllChecked,
    pythonStrictParityMismatches,
    goStrictParityMismatches,
    threeWayCanonicalFormattingMismatches,
    documentedOracleBoundaries,
    unexpectedOracleMismatches,
  }
}

export async function buildCidrDifferentialReport(
  options: BuildCidrReportOptions = {}
): Promise<CidrDifferentialReport> {
  const seed = options.seed ?? DEFAULT_FUZZ_SEED
  const fuzzCount = options.fuzzCount ?? DEFAULT_FUZZ_COUNT

  const curated = buildCuratedMatrix()
  const fuzzed = generateSeededFuzzCases(seed, fuzzCount)
  const allCases = [...curated, ...fuzzed]

  const categoryCounts = {} as Record<CorpusCategory, number>
  for (const cat of ALL_CATEGORIES) {
    categoryCounts[cat] = 0
  }
  for (const c of allCases) {
    categoryCounts[c.category] += 1
  }

  // Tier 1: Pure BigInt strict RFC oracle
  const oracleEvals = allCases.map((c) => evaluateContainment(c.ip, c.cidr))

  // Tier 2: Single-batch Python & Go cross-runtime oracles
  const queries = allCases.map((c) => ({ ip: c.ip, cidr: c.cidr }))
  const pyResult: CrossRuntimeOracleResult<PythonIpOracleRow> = options.skipExternalOracles
    ? { status: 'unavailable', version: null, reason: 'Skipped by option', results: null }
    : runPythonIpOracleBatch(queries)
  const goResult: CrossRuntimeOracleResult<GoNetipOracleRow> = options.skipExternalOracles
    ? {
        status: 'unavailable',
        version: null,
        reason: 'Skipped by option',
        oraclePath: null,
        results: null,
      }
    : runGoNetipOracleBatch(queries)

  const oracleParity = compareCrossRuntimeOracles(allCases, oracleEvals, pyResult, goResult)

  // Tier 3: 5 pinned npm libraries via normalized tri-state adapters
  const adapters = await loadIpParserAdapters()
  const auxiliaryProbes = await runAuxiliaryApiProbes()

  const perLibrarySummary = {} as CidrDifferentialReport['perLibrarySummary']
  for (const adapter of adapters) {
    perLibrarySummary[adapter.id] = {
      agreements: 0,
      documentedDialect: 0,
      knownUpstream: 0,
      candidateNovelCorrectnessDrift: 0,
      unclassified: 0,
    }
  }

  let curatedCanonicalCases = 0
  let curatedCanonicalUnanimous = 0
  let curatedCanonicalDisagreements = 0
  let fuzzedCanonicalCases = 0
  let fuzzedCanonicalUnanimous = 0
  let fuzzedCanonicalDisagreements = 0

  const ruleMap = new Map<
    string,
    {
      bucket: Exclude<TaxonomyBucket, 'canonical-core-agreement'>
      ruleId: string
      libraries: Set<ParserLibraryId>
      curatedCount: number
      fuzzedCount: number
      summary: string
      reference: string
      sample: DriftRuleSummary['sample']
    }
  >()
  const unclassifiedSamples: DriftSample[] = []

  let documentedDialectCount = 0
  let knownUpstreamCount = 0
  let candidateNovelCount = 0
  let unclassifiedCount = 0

  for (let i = 0; i < allCases.length; i++) {
    const c = allCases[i]
    const ev = oracleEvals[i]
    const isCurated = c.category !== 'seeded-fuzzer'
    const isCanonicalCase =
      c.category === 'canonical-core' ||
      (c.category === 'seeded-fuzzer' && isStrictCanonicalCase(ev))

    let allAgreedOnCase = true
    const expectedLabel = getOracleExpectedLabel(ev)

    for (const adapter of adapters) {
      const res = adapter.contains(c.ip, c.cidr)
      if (adapterAgreesWithStrictOracle(adapter.id, res, ev)) {
        perLibrarySummary[adapter.id].agreements += 1
        continue
      }

      allAgreedOnCase = false
      const cls = classifyDisagreement(adapter.id, res, ev)
      const libStats = perLibrarySummary[adapter.id]
      if (cls.bucket === 'documented-dialect') {
        documentedDialectCount += 1
        libStats.documentedDialect += 1
      } else if (cls.bucket === 'known-upstream') {
        knownUpstreamCount += 1
        libStats.knownUpstream += 1
      } else if (cls.bucket === 'candidate-novel-correctness-drift') {
        candidateNovelCount += 1
        libStats.candidateNovelCorrectnessDrift += 1
      } else {
        unclassifiedCount += 1
        libStats.unclassified += 1
        if (unclassifiedSamples.length < 30) {
          unclassifiedSamples.push({
            caseId: c.id,
            category: c.category,
            library: adapter.id,
            ip: c.ip,
            cidr: c.cidr,
            oracleExpected: expectedLabel,
            libraryStatus: res.status,
            libraryValue: res.value,
            libraryError: res.error,
            classification: cls,
          })
        }
      }

      const existing = ruleMap.get(cls.ruleId)
      if (!existing) {
        ruleMap.set(cls.ruleId, {
          bucket: cls.bucket,
          ruleId: cls.ruleId,
          libraries: new Set([adapter.id]),
          curatedCount: isCurated ? 1 : 0,
          fuzzedCount: isCurated ? 0 : 1,
          summary: cls.summary,
          reference: cls.reference,
          sample: {
            caseId: c.id,
            category: c.category,
            library: adapter.id,
            ip: c.ip,
            cidr: c.cidr,
            oracleExpected: expectedLabel,
            libraryStatus: res.status,
            libraryError: res.error,
          },
        })
      } else {
        existing.libraries.add(adapter.id)
        if (isCurated) {
          existing.curatedCount += 1
        } else {
          existing.fuzzedCount += 1
        }
      }
    }

    if (isCanonicalCase) {
      if (isCurated) {
        curatedCanonicalCases += 1
        if (allAgreedOnCase) curatedCanonicalUnanimous += 1
        else curatedCanonicalDisagreements += 1
      } else {
        fuzzedCanonicalCases += 1
        if (allAgreedOnCase) fuzzedCanonicalUnanimous += 1
        else fuzzedCanonicalDisagreements += 1
      }
    }
  }

  const bucketOrder: Record<Exclude<TaxonomyBucket, 'canonical-core-agreement'>, number> = {
    'candidate-novel-correctness-drift': 0,
    'known-upstream': 1,
    'documented-dialect': 2,
    unclassified: 3,
  }

  const ruleSummaries: DriftRuleSummary[] = Array.from(ruleMap.values())
    .map((entry) => ({
      bucket: entry.bucket,
      ruleId: entry.ruleId,
      libraries: Array.from(entry.libraries),
      curatedCount: entry.curatedCount,
      fuzzedCount: entry.fuzzedCount,
      totalCount: entry.curatedCount + entry.fuzzedCount,
      summary: entry.summary,
      reference: entry.reference,
      sample: entry.sample,
    }))
    .sort((a, b) => {
      const bo = bucketOrder[a.bucket] - bucketOrder[b.bucket]
      if (bo !== 0) return bo
      if (b.totalCount !== a.totalCount) return b.totalCount - a.totalCount
      return a.ruleId.localeCompare(b.ruleId)
    })

  return {
    name: 'cidr-ip-differential',
    seed,
    fuzzCount,
    maxInputLength: MAX_CORPUS_INPUT_LENGTH,
    provenance: {
      nodeVersion: process.version,
      platform: process.platform,
      libraries: adapters.map((a) => ({
        id: a.id,
        version: a.version,
        loadMode: a.loadMode,
      })),
      pythonOracle: {
        status: pyResult.status,
        version: pyResult.version,
        reason: pyResult.status === 'unavailable' ? pyResult.reason : null,
      },
      goOracle: {
        status: goResult.status,
        version: goResult.version,
        reason: goResult.status === 'unavailable' ? goResult.reason : null,
        oraclePath: goResult.oraclePath ?? null,
      },
    },
    totals: {
      curatedCases: curated.length,
      fuzzedCases: fuzzed.length,
      totalCases: allCases.length,
      totalAdapterEvaluations: allCases.length * adapters.length,
      categoryCounts,
    },
    canonicalCoreBaseline: {
      curatedCases: curatedCanonicalCases,
      curatedUnanimousAgreement: curatedCanonicalUnanimous,
      curatedDisagreements: curatedCanonicalDisagreements,
      fuzzedCanonicalCases,
      fuzzedCanonicalUnanimousAgreement: fuzzedCanonicalUnanimous,
      fuzzedCanonicalDisagreements,
      combinedCanonicalCases: curatedCanonicalCases + fuzzedCanonicalCases,
      combinedUnanimousAgreement: curatedCanonicalUnanimous + fuzzedCanonicalUnanimous,
      combinedDisagreements: curatedCanonicalDisagreements + fuzzedCanonicalDisagreements,
    },
    oracleParity,
    taxonomyCounts: {
      documentedDialect: documentedDialectCount,
      knownUpstream: knownUpstreamCount,
      candidateNovelCorrectnessDrift: candidateNovelCount,
      unclassified: unclassifiedCount,
      totalClassifiedDisagreements:
        documentedDialectCount + knownUpstreamCount + candidateNovelCount,
    },
    perLibrarySummary,
    ruleSummaries,
    unclassifiedSamples,
    auxiliaryProbes,
  }
}

export function renderMarkdown(report: CidrDifferentialReport): string {
  const lines: string[] = []
  lines.push('# CIDR / IP Containment & Normalization Differential Report')
  lines.push('')
  lines.push(
    `- **Runtime:** Node \`${report.provenance.nodeVersion}\` (\`${report.provenance.platform}\`)`
  )
  lines.push(
    `- **Oracles:** Pure 32/128-bit \`BigInt\` RFC 4632/4291/5952/6874 math oracle; Python \`ipaddress\` (${report.provenance.pythonOracle.status}${report.provenance.pythonOracle.version ? `: \`${report.provenance.pythonOracle.version}\`` : ''}); Go \`net/netip\` (${report.provenance.goOracle.status}${report.provenance.goOracle.version ? `: \`${report.provenance.goOracle.version}\`` : ''})`
  )
  lines.push(
    `- **Libraries:** ${report.provenance.libraries.map((l) => `\`${l.id}@${l.version}\` (${l.loadMode})`).join(', ')}`
  )
  lines.push(
    `- **Corpus:** \`${report.totals.curatedCases}\` curated cases across 13 boundary categories + \`${report.totals.fuzzedCases}\` seeded fuzzer cases (\`seed = ${report.seed}\`, max input length \`<= ${report.maxInputLength}\` chars) = \`${report.totals.totalCases}\` total pairs (\`${report.totals.totalAdapterEvaluations}\` library evaluations)`
  )
  lines.push('')

  lines.push('## 1. Canonical Core Null-Result Baseline')
  lines.push('')
  lines.push(
    `- **Curated strict RFC 4632/4291 core:** \`${report.canonicalCoreBaseline.curatedUnanimousAgreement}/${report.canonicalCoreBaseline.curatedCases}\` unanimous 5-library agreement (\`${report.canonicalCoreBaseline.curatedDisagreements}\` disagreements)`
  )
  lines.push(
    `- **Seeded-fuzzer strict canonical core:** \`${report.canonicalCoreBaseline.fuzzedCanonicalUnanimousAgreement}/${report.canonicalCoreBaseline.fuzzedCanonicalCases}\` unanimous 5-library agreement (\`${report.canonicalCoreBaseline.fuzzedCanonicalDisagreements}\` disagreements)`
  )
  lines.push(
    `- **Combined strict canonical baseline:** \`${report.canonicalCoreBaseline.combinedUnanimousAgreement}/${report.canonicalCoreBaseline.combinedCanonicalCases}\` unanimous 5-library agreement (\`${report.canonicalCoreBaseline.combinedDisagreements}\` disagreements)`
  )
  lines.push('')

  lines.push('## 2. Three-Way Oracle Parity (BigInt vs Python `ipaddress` vs Go `net/netip`)')
  lines.push('')
  lines.push(
    `- **Strict non-zoned valid pairs checked:** \`${report.oracleParity.strictNonZonedAllChecked}\` (\`${report.oracleParity.strictNonZonedCanonicalChecked}\` canonical + \`${report.oracleParity.strictNonZonedAllChecked - report.oracleParity.strictNonZonedCanonicalChecked}\` host-bit CIDRs)`
  )
  lines.push(
    `- **Unexpected parity mismatches:** Python \`${report.oracleParity.pythonStrictParityMismatches}\`, Go \`${report.oracleParity.goStrictParityMismatches}\`, 3-way canonical formatting \`${report.oracleParity.threeWayCanonicalFormattingMismatches}\``
  )
  lines.push(
    `- **Documented Python vs Go boundaries observed:** zoned IPv6 containment split \`${report.oracleParity.documentedOracleBoundaries.zonedIpv6ContainmentSplit}\`, Python zoned CIDRs \`${report.oracleParity.documentedOracleBoundaries.pythonAcceptsZonedCidr}\`, Python leading-zero prefixes \`${report.oracleParity.documentedOracleBoundaries.pythonAcceptsLeadingZeroPrefix}\`, Python bare/dotted-mask CIDRs \`${report.oracleParity.documentedOracleBoundaries.pythonAcceptsBareOrDottedMaskCidr}\`, permissive zone chars \`${report.oracleParity.documentedOracleBoundaries.permissiveZoneCharactersSplit}\``
  )
  lines.push('')

  lines.push('## 3. Four-Bucket Taxonomy Summary')
  lines.push('')
  lines.push('| Bucket | Disagreement Evaluations |')
  lines.push('|---|---:|')
  lines.push(`| \`candidate-novel-correctness-drift\` | ${report.taxonomyCounts.candidateNovelCorrectnessDrift} |`)
  lines.push(`| \`known-upstream\` | ${report.taxonomyCounts.knownUpstream} |`)
  lines.push(`| \`documented-dialect\` | ${report.taxonomyCounts.documentedDialect} |`)
  lines.push(`| \`unclassified\` | ${report.taxonomyCounts.unclassified} |`)
  lines.push('')

  lines.push('## 4. Per-Library Breakdown')
  lines.push('')
  lines.push('| Library | Agreements | Documented Dialect | Known Upstream | Candidate Novel | Unclassified |')
  lines.push('|---|---:|---:|---:|---:|---:|')
  for (const lib of report.provenance.libraries) {
    const s = report.perLibrarySummary[lib.id]
    lines.push(
      `| \`${lib.id}@${lib.version}\` | ${s.agreements} | ${s.documentedDialect} | ${s.knownUpstream} | ${s.candidateNovelCorrectnessDrift} | ${s.unclassified} |`
    )
  }
  lines.push('')

  lines.push('## 5. Classified Drift Rules & Witnesses')
  lines.push('')
  lines.push('| Bucket | Rule ID | Libraries | Curated | Fuzzed | Total | Sample Witness `(ip, cidr)` | Reference |')
  lines.push('|---|---|---|---:|---:|---:|---|---|')
  for (const r of report.ruleSummaries) {
    const witness = `\`(${JSON.stringify(r.sample.ip)}, ${JSON.stringify(r.sample.cidr)})\` → \`${r.sample.libraryStatus}\``
    lines.push(
      `| \`${r.bucket}\` | \`${r.ruleId}\` | ${r.libraries.map((l) => `\`${l}\``).join(', ')} | ${r.curatedCount} | ${r.fuzzedCount} | ${r.totalCount} | ${witness} | ${r.reference} |`
    )
  }
  lines.push('')

  lines.push('## 6. Auxiliary API & Normalization Probes')
  lines.push('')
  lines.push(
    `- **\`ipaddr.js#222\` (\`IPv4.isIPv4\`):** \`IPv4.isIPv4("08.0.0.1")\` threw=\`${report.auxiliaryProbes.ipaddrIsIpv4Bug222.isIpv4Threw}\` (\`${report.auxiliaryProbes.ipaddrIsIpv4Bug222.isIpv4Error ?? 'none'}\`) while \`IPv4.isValid("08.0.0.1")\`=\`${report.auxiliaryProbes.ipaddrIsIpv4Bug222.isValidResult}\`; \`IPv4.isIPv4("1024.0.0.1")\`=\`${report.auxiliaryProbes.ipaddrIsIpv4Bug222.outOfRangeIsIpv4Result}\`; \`IPv6.isIPv6("200001::1")\`=\`${report.auxiliaryProbes.ipaddrIsIpv4Bug222.ipv6IsIpv6Result}\``
  )
  const ipCidrDrop = report.auxiliaryProbes.ipCidrMutationProbes.find(
    (p) => p.input === '::ffff:10.0.0.0/104'
  )
  if (ipCidrDrop) {
    lines.push(
      `- **\`ip-cidr@4.0.2\` dotted-quad CIDR collapse:** \`new IPCIDR("::ffff:10.0.0.0/104")\` → \`toString()=${JSON.stringify(ipCidrDrop.toString)}\`, \`start()=${JSON.stringify(ipCidrDrop.start)}\`, \`end()=${JSON.stringify(ipCidrDrop.end)}\`, \`size=${ipCidrDrop.size}\``
    )
  }
  const rcV4 = report.auxiliaryProbes.rangeCheckNormalization.find((p) => p.input === '0177.0.0.1')
  const rcZone = report.auxiliaryProbes.rangeCheckNormalization.find((p) => p.input === 'fe80::1%eth0')
  if (rcV4 && rcZone) {
    lines.push(
      `- **\`range_check@4.1.0\` \`storeIP\`/\`displayIP\`:** \`"0177.0.0.1"\` → \`isIP=${rcV4.isIP}\`, \`storeIP=${JSON.stringify(rcV4.storeIP)}\`; \`"fe80::1%eth0"\` → \`isIP=${rcZone.isIP}\`, \`storeIP=${JSON.stringify(rcZone.storeIP)}\`, \`displayIP=${JSON.stringify(rcZone.displayIP)}\``
    )
  }
  lines.push('')

  return lines.join('\n')
}

export function renderCompactJson(report: CidrDifferentialReport): string {
  return JSON.stringify(report)
}

async function main(): Promise<void> {
  const jsonMode = process.argv.includes('--json')
  const report = await buildCidrDifferentialReport()
  if (jsonMode) {
    process.stdout.write(`${renderCompactJson(report)}\n`)
  } else {
    process.stdout.write(`${renderMarkdown(report)}\n`)
  }
}

if (require.main === module) {
  main().catch((err: unknown) => {
    process.stderr.write(`cidr-ip-differential failed: ${String(err)}\n`)
    process.exit(1)
  })
}
