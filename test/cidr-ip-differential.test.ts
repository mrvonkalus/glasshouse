'use strict'

import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'
import {
  IPV4_MAX,
  IPV6_MAX,
  MAX_CORPUS_INPUT_LENGTH,
  evaluateContainment,
  formatIpCanonical,
  formatIpv4Canonical,
  formatIpv6Canonical,
  isPct25EncodedZoneCandidate,
  maskedCidrContains,
  parseCidrStrict,
  parseIpStrict,
  parseIpv4Strict,
  parseIpv6Strict,
  strictCidrContains,
} from '../lib/ip-math-oracle'
import {
  detectGo,
  detectPython,
  resolveGoOraclePath,
  runGoNetipOracleBatch,
  runPythonIpOracleBatch,
} from '../lib/ip-cross-runtime-oracles'
import {
  isWithinInputLengthCap,
  loadIpParserAdapters,
  runAuxiliaryApiProbes,
  type AdapterContainmentResult,
  type IpParserAdapter,
  type ParserLibraryId,
} from '../lib/ip-parser-adapters'
import {
  DEFAULT_FUZZ_COUNT,
  DEFAULT_FUZZ_SEED,
  buildCidrDifferentialReport,
  buildCuratedMatrix,
  classifyDisagreement,
  generateSeededFuzzCases,
  renderCompactJson,
  renderMarkdown,
} from '../harnesses/cidr-ip-differential'

function parsePythonVersionTuple(versionStr: string | null): [number, number, number] | null {
  if (!versionStr) return null
  const m = versionStr.match(/(\d+)\.(\d+)\.(\d+)/)
  if (!m) return null
  return [Number(m[1]), Number(m[2]), Number(m[3])]
}

function isPythonAtLeast3114(versionStr: string | null): boolean {
  const tuple = parsePythonVersionTuple(versionStr)
  if (!tuple) return false
  const [maj, min, patch] = tuple
  return maj > 3 || (maj === 3 && (min > 11 || (min === 11 && patch >= 4)))
}

// ============================================================================
// 1. Pure BigInt Strict RFC Math Oracle Unit Tests (lib/ip-math-oracle.ts)
// ============================================================================

test('ip-math-oracle: strict RFC 4632 IPv4 parsing and canonical formatting', () => {
  const ok1 = parseIpv4Strict('127.0.0.1')
  assert.equal(ok1.ok, true)
  if (ok1.ok) {
    assert.equal(ok1.ip.family, 4)
    assert.equal(ok1.ip.value, 0x7f000001n)
    assert.equal(ok1.ip.canonical, '127.0.0.1')
    assert.equal(ok1.ip.zoneId, null)
    assert.equal(ok1.ip.isIpv4Mapped, false)
  }

  const okZero = parseIpv4Strict('0.0.0.0')
  assert.equal(okZero.ok, true)
  if (okZero.ok) assert.equal(okZero.ip.value, 0n)

  const okMax = parseIpv4Strict('255.255.255.255')
  assert.equal(okMax.ok, true)
  if (okMax.ok) assert.equal(okMax.ip.value, IPV4_MAX)

  const invalidCases: Array<[string, string]> = [
    ['', 'empty-input'],
    ['0177.0.0.1', 'invalid-ipv4-octet'],
    ['08.0.0.1', 'invalid-ipv4-octet'],
    ['09.0.0.1', 'invalid-ipv4-octet'],
    ['00.0.0.1', 'invalid-ipv4-octet'],
    ['0x7f.0.0.1', 'invalid-ipv4-octet'],
    ['127.1', 'invalid-ipv4-octet-count'],
    ['2130706433', 'invalid-ipv4-octet-count'],
    ['256.0.0.1', 'ipv4-octet-out-of-range'],
    [' 127.0.0.1', 'invalid-ipv4-octet'],
    ['127.0.0.1 ', 'invalid-ipv4-octet'],
    ['127.0.0.1%eth0', 'ipv4-zone-not-allowed'],
  ]
  for (const [input, expectedCode] of invalidCases) {
    const r = parseIpv4Strict(input)
    assert.equal(r.ok, false, `Expected ${JSON.stringify(input)} to fail strict IPv4`)
    if (!r.ok) {
      assert.equal(r.code, expectedCode, `Unexpected error code for ${JSON.stringify(input)}`)
    }
  }

  assert.throws(() => formatIpv4Canonical(-1n), RangeError)
  assert.throws(() => formatIpv4Canonical(IPV4_MAX + 1n), RangeError)
  assert.throws(() => formatIpCanonical(4, 1n, 'eth0'), RangeError)
})

test('ip-math-oracle: strict RFC 4291/5952 IPv6 parsing, tie-breaks, and embedded IPv4', () => {
  const validCanonical: Array<[string, string, boolean]> = [
    ['::', '::', false],
    ['0:0:0:0:0:0:0:0', '::', false],
    ['::1', '::1', false],
    ['2001:0DB8:0000:0000:0000:0000:0000:0001', '2001:db8::1', false],
    // RFC 5952 §4.2.2: single zero hextet MUST NOT be compressed
    ['2001:db8::1:1:1:1:1', '2001:db8:0:1:1:1:1:1', false],
    ['1:2:3:4:5::1.2.3.4', '1:2:3:4:5:0:102:304', false],
    ['1:2:3:4:5:6:7::', '1:2:3:4:5:6:7:0', false],
    ['::1:2:3:4:5:6:7', '0:1:2:3:4:5:6:7', false],
    // RFC 5952 §4.2.3: longest run and leftmost tie-break
    ['2001:0:0:1:0:0:0:1', '2001:0:0:1::1', false],
    ['2001:db8:0:0:1:0:0:1', '2001:db8::1:0:0:1', false],
    // RFC 5952 §5: ::ffff:0:0/96 dotted-quad canonical formatting
    ['::ffff:127.0.0.1', '::ffff:127.0.0.1', true],
    ['::ffff:7f00:1', '::ffff:127.0.0.1', true],
    ['::ffff:0:0', '::ffff:0.0.0.0', true],
    ['0:0:0:0:0:ffff:c000:0280', '::ffff:192.0.2.128', true],
    // Non-mapped embedded IPv4 formats as pure hex
    ['::127.0.0.1', '::7f00:1', false],
    ['::0.0.0.1', '::1', false],
    ['::0.0.0.0', '::', false],
    ['2001:db8::1.2.3.4', '2001:db8::102:304', false],
    ['64:ff9b::192.0.2.33', '64:ff9b::c000:221', false],
    ['1:2:3:4:5:6:1.2.3.4', '1:2:3:4:5:6:102:304', false],
  ]

  for (const [input, expectedCanon, expectedMapped] of validCanonical) {
    const r = parseIpv6Strict(input)
    assert.equal(r.ok, true, `Expected valid IPv6: ${input}`)
    if (r.ok) {
      assert.equal(r.ip.canonical, expectedCanon, `Canonical mismatch for ${input}`)
      assert.equal(r.ip.isIpv4Mapped, expectedMapped, `isIpv4Mapped mismatch for ${input}`)
    }
  }

  const invalidV6: Array<[string, string]> = [
    ['1:2:3:4:5:6:7::8', 'double-colon-zero-expansion'],
    ['1:2:3:4:5:6::1.2.3.4', 'double-colon-zero-expansion'],
    ['0:0:0:0:0:0:0:0::', 'double-colon-zero-expansion'],
    ['::0:0:0:0:0:0:0:0', 'double-colon-zero-expansion'],
    ['2001::db8::1', 'multiple-double-colons'],
    [':::', 'invalid-colon-placement'],
    [':1:2:3:4:5:6:7:8', 'invalid-colon-placement'],
    ['1:2:3:4:5:6:7:8:', 'invalid-colon-placement'],
    ['1:::2', 'invalid-colon-placement'],
    ['2001:00db8::1', 'invalid-ipv6-hextet'],
    ['2001:db8::1g', 'invalid-ipv6-hextet'],
    ['2001:db8::0x1', 'invalid-ipv6-hextet'],
    ['2001:db8::-0', 'invalid-ipv6-hextet'],
    ['2001:db8::+1', 'invalid-ipv6-hextet'],
    ['::ffff:0177.0.0.1', 'invalid-ipv6-embedded-ipv4'],
    ['1.2.3.4::', 'invalid-ipv6-embedded-ipv4'],
    ['::1.2.3.4:5', 'invalid-ipv6-embedded-ipv4'],
    ['1:2:3:4:5:6:7', 'invalid-ipv6-group-count'],
  ]
  for (const [input, expectedCode] of invalidV6) {
    const r = parseIpv6Strict(input)
    assert.equal(r.ok, false, `Expected invalid IPv6: ${input}`)
    if (!r.ok) {
      assert.equal(r.code, expectedCode, `Unexpected code for ${input}`)
    }
  }

  assert.throws(() => formatIpv6Canonical(-1n), RangeError)
  assert.throws(() => formatIpv6Canonical(IPV6_MAX + 1n), RangeError)
})

test('ip-math-oracle: RFC 4007 / 6874 / 9844 zone IDs and CIDR arithmetic boundaries', () => {
  const z1 = parseIpv6Strict('fe80::1%eth0')
  assert.equal(z1.ok, true)
  if (z1.ok) {
    assert.equal(z1.ip.zoneId, 'eth0')
    assert.equal(z1.ip.canonical, 'fe80::1%eth0')
    assert.equal(isPct25EncodedZoneCandidate(z1.ip.zoneId), false)
  }

  const zUnreserved = parseIpv6Strict('fe80::1%eth-0.1_~')
  assert.equal(zUnreserved.ok, true)

  const zPct25 = parseIpv6Strict('fe80::1%25eth0')
  assert.equal(zPct25.ok, true)
  if (zPct25.ok) {
    assert.equal(zPct25.ip.zoneId, '25eth0')
    assert.equal(isPct25EncodedZoneCandidate(zPct25.ip.zoneId), true)
  }

  const zEmpty = parseIpv6Strict('fe80::1%')
  assert.equal(zEmpty.ok, false)
  if (!zEmpty.ok) assert.equal(zEmpty.code, 'empty-zone-id')

  const zSpace = parseIpv6Strict('fe80::1%eth 0')
  assert.equal(zSpace.ok, false)
  if (!zSpace.ok) assert.equal(zSpace.code, 'invalid-zone-id')

  // %20 rejected under default unreserved grammar, accepted under pct-encoded grammar
  assert.equal(parseIpv6Strict('fe80::1%eth%200').ok, false)
  assert.equal(
    parseIpv6Strict('fe80::1%eth%200', { zoneGrammar: 'rfc6874-pct-encoded' }).ok,
    true
  )
  assert.equal(
    parseIpv6Strict('fe80::1%eth%zz', { zoneGrammar: 'rfc6874-pct-encoded' }).ok,
    false
  )

  // Zones forbidden in CIDRs
  for (const zonedCidr of ['fe80::%eth0/64', 'fe80::1%eth0/64', '127.0.0.0%lo/8']) {
    const c = parseCidrStrict(zonedCidr)
    assert.equal(c.ok, false)
    if (!c.ok) assert.equal(c.code, 'zone-not-allowed-in-cidr')
  }

  // Extreme CIDR mask boundaries: /0, /31, /32, /64, /127, /128
  const c4Zero = parseCidrStrict('0.0.0.0/0')
  assert.equal(c4Zero.ok, true)
  if (c4Zero.ok) {
    assert.equal(c4Zero.cidr.mask, 0n)
    assert.equal(c4Zero.cidr.network, 0n)
    assert.equal(c4Zero.cidr.broadcast, IPV4_MAX)
    assert.equal(c4Zero.cidr.isCanonicalNetwork, true)
  }

  const c4HostBits = parseCidrStrict('10.0.0.5/8')
  const ip10 = parseIpStrict('10.0.0.1')
  assert.equal(c4HostBits.ok, true)
  assert.equal(ip10.ok, true)
  if (c4HostBits.ok && ip10.ok) {
    assert.equal(c4HostBits.cidr.isCanonicalNetwork, false)
    assert.equal(c4HostBits.cidr.canonicalCidr, '10.0.0.0/8')
    assert.equal(strictCidrContains(ip10.ip, c4HostBits.cidr), false)
    assert.equal(maskedCidrContains(ip10.ip, c4HostBits.cidr), true)
  }

  const c6Zero = parseCidrStrict('::/0')
  assert.equal(c6Zero.ok, true)
  if (c6Zero.ok) {
    assert.equal(c6Zero.cidr.mask, 0n)
    assert.equal(c6Zero.cidr.broadcast, IPV6_MAX)
  }

  const c6_128 = parseCidrStrict('::1/128')
  assert.equal(c6_128.ok, true)
  if (c6_128.ok) {
    assert.equal(c6_128.cidr.mask, IPV6_MAX)
    assert.equal(c6_128.cidr.network, 1n)
    assert.equal(c6_128.cidr.broadcast, 1n)
  }

  // Zoned IPv6 containment policies
  const zonedEval = evaluateContainment('fe80::1%eth0', 'fe80::/10')
  assert.equal(zonedEval.zonedIpv6, true)
  assert.equal(zonedEval.strictContains, false)
  assert.equal(zonedEval.maskedContains, false)
  assert.equal(zonedEval.maskedContainsIgnoringZone, true)

  // Malformed CIDR masks
  const badCidrs: Array<[string, string]> = [
    ['', 'empty-input'],
    ['10.0.0.1', 'missing-prefix'],
    ['10.0.0.0/8/16', 'multiple-slashes'],
    ['10.0.0.0/', 'invalid-prefix'],
    ['10.0.0.0/-1', 'invalid-prefix'],
    ['10.0.0.0/08', 'invalid-prefix'],
    ['10.0.0.0/255.0.0.0', 'invalid-prefix'],
    ['10.0.0.0/33', 'prefix-out-of-range'],
    ['2001:db8::/129', 'prefix-out-of-range'],
  ]
  for (const [cidrStr, expectedCode] of badCidrs) {
    const r = parseCidrStrict(cidrStr)
    assert.equal(r.ok, false, `Expected invalid CIDR: ${cidrStr}`)
    if (!r.ok) assert.equal(r.code, expectedCode)
  }
})

// ============================================================================
// 2. Three-Way Oracle Parity & Documented Python vs Go Boundaries
// ============================================================================

test('ip-cross-runtime-oracles: 3-way parity on strict vectors and explicit 5 Python vs Go boundaries', () => {
  const pyDet = detectPython()
  const goDet = detectGo()

  // Empty batch returns clean empty array when available
  if (pyDet.available) {
    const emptyPy = runPythonIpOracleBatch([])
    assert.equal(emptyPy.status, 'available')
    assert.deepEqual(emptyPy.results, [])
  }
  if (goDet.available) {
    const emptyGo = runGoNetipOracleBatch([])
    assert.equal(emptyGo.status, 'available')
    assert.deepEqual(emptyGo.results, [])
  }

  const strictVectors = [
    { ip: '10.0.0.1', cidr: '10.0.0.0/8' },
    { ip: '10.0.0.1', cidr: '10.0.0.5/8' },
    { ip: '0.0.0.0', cidr: '0.0.0.0/0' },
    { ip: '255.255.255.255', cidr: '255.255.255.255/32' },
    { ip: '::ffff:7f00:1', cidr: '::ffff:0:0/96' },
    { ip: '::ffff:0:0', cidr: '::ffff:0:0/96' },
    { ip: '::127.0.0.1', cidr: '::/96' },
    { ip: '2001:db8::1.2.3.4', cidr: '2001:db8::/32' },
    { ip: '64:ff9b::192.0.2.33', cidr: '64:ff9b::/96' },
    { ip: '2001:db8::1:1:1:1:1', cidr: '2001:db8::/32' },
    { ip: '2001:db8:0:0:1:0:0:1', cidr: '2001:db8::1/32' },
    { ip: '::1', cidr: '0.0.0.0/0' },
    { ip: '127.0.0.1', cidr: '::/0' },
  ]

  const pyStrict = runPythonIpOracleBatch(strictVectors)
  const goStrict = runGoNetipOracleBatch(strictVectors)

  for (let i = 0; i < strictVectors.length; i++) {
    const q = strictVectors[i]
    const ev = evaluateContainment(q.ip, q.cidr)
    assert.equal(ev.ip.ok, true)
    assert.equal(ev.cidr.ok, true)
    if (!ev.ip.ok || !ev.cidr.ok) continue

    if (pyStrict.status === 'available') {
      const row = pyStrict.results[i]
      assert.equal(row.ipValid, true)
      assert.equal(row.ipFamily, ev.ip.ip.family)
      if (isPythonAtLeast3114(pyStrict.version) || !ev.ip.ip.isIpv4Mapped) {
        assert.equal(row.ipCanonical, ev.ip.ip.canonical)
      } else {
        const reparsed = parseIpStrict(row.ipCanonical ?? '')
        assert.equal(reparsed.ok, true)
        if (reparsed.ok) assert.equal(reparsed.ip.value, ev.ip.ip.value)
      }
      assert.equal(row.maskedContains, ev.maskedContains)
      assert.equal(row.strictCidrValid, ev.cidr.cidr.isCanonicalNetwork)
      if (ev.cidr.cidr.isCanonicalNetwork) {
        assert.equal(row.strictContains, ev.strictContains)
      }
    }

    if (goStrict.status === 'available') {
      const row = goStrict.results[i]
      assert.equal(row.ipValid, true)
      assert.equal(row.ipFamily, ev.ip.ip.family)
      assert.equal(row.ipCanonical, ev.ip.ip.canonical)
      assert.equal(row.cidrValid, true)
      assert.equal(row.cidrCanonical, ev.cidr.cidr.canonicalCidr)
      assert.equal(row.cidrIsCanonical, ev.cidr.cidr.isCanonicalNetwork)
      assert.equal(row.maskedContains, ev.maskedContains)
      assert.equal(row.prefixContains, ev.maskedContains)
    }
  }

  // Documented 5 Python vs Go oracle boundaries
  const boundaryVectors = [
    { ip: 'fe80::1%eth0', cidr: 'fe80::/10' },       // 0: zoned containment split
    { ip: 'fe80::1', cidr: 'fe80::%eth0/64' },       // 1: zoned canonical CIDR
    { ip: 'fe80::1', cidr: 'fe80::1%eth0/64' },      // 2: zoned host-bit CIDR
    { ip: '10.0.0.1', cidr: '10.0.0.0/08' },         // 3: leading-zero prefix
    { ip: '10.0.0.1', cidr: '10.0.0.1' },            // 4: bare IP as CIDR
    { ip: '10.0.0.1', cidr: '10.0.0.0/255.0.0.0' },  // 5: dotted netmask CIDR
    { ip: 'fe80::1%foo%bar', cidr: 'fe80::/10' },    // 6: multiple % in zone
  ]
  const pyBound = runPythonIpOracleBatch(boundaryVectors)
  const goBound = runGoNetipOracleBatch(boundaryVectors)

  if (pyBound.status === 'available') {
    assert.equal(pyBound.results[0].strictContains, true)
    assert.equal(pyBound.results[1].strictCidrValid, true)
    assert.equal(pyBound.results[2].strictCidrValid, false)
    assert.equal(pyBound.results[2].maskedCidrValid, true)
    assert.equal(pyBound.results[2].maskedCidrCanonical, 'fe80::/64')
    assert.equal(pyBound.results[3].strictCidrValid, true)
    assert.equal(pyBound.results[4].strictCidrValid, true)
    assert.equal(pyBound.results[5].strictCidrValid, true)
    assert.equal(pyBound.results[6].ipValid, false)
  }

  if (goBound.status === 'available') {
    assert.equal(goBound.results[0].maskedContains, false)
    assert.equal(goBound.results[1].cidrValid, false)
    assert.equal(goBound.results[2].cidrValid, false)
    assert.equal(goBound.results[3].cidrValid, false)
    assert.equal(goBound.results[4].cidrValid, false)
    assert.equal(goBound.results[5].cidrValid, false)
    assert.equal(goBound.results[6].ipValid, true)
    assert.equal(goBound.results[6].ipZone, 'foo%bar')
  }
})

// ============================================================================
// 3. Graceful Degradation & Path-Resolution Error-Handling Tests
// ============================================================================

test('ip-cross-runtime-oracles: graceful degradation on missing binaries, missing oraclePath, and unwritable Go cache', () => {
  const sample = [{ ip: '10.0.0.1', cidr: '10.0.0.0/8' }]

  // Missing Python via empty PATH and nonexistent binary
  const noPyPath = runPythonIpOracleBatch(sample, { env: { PATH: '' } })
  assert.equal(noPyPath.status, 'unavailable')
  assert.equal(noPyPath.version, null)
  assert.equal(noPyPath.results, null)

  const noPyBin = runPythonIpOracleBatch(sample, { pythonBin: 'nonexistent-python-binary-xyz' })
  assert.equal(noPyBin.status, 'unavailable')
  assert.equal(noPyBin.version, null)
  assert.equal(noPyBin.results, null)

  // Missing Go via empty PATH and nonexistent binary
  const noGoPath = runGoNetipOracleBatch(sample, { env: { PATH: '' } })
  assert.equal(noGoPath.status, 'unavailable')
  assert.equal(noGoPath.version, null)
  assert.equal(noGoPath.results, null)

  const noGoBin = runGoNetipOracleBatch(sample, { goBin: 'nonexistent-go-binary-xyz' })
  assert.equal(noGoBin.status, 'unavailable')
  assert.equal(noGoBin.version, null)
  assert.equal(noGoBin.results, null)

  // Explicit nonexistent oraclePath MUST NOT silently fall back
  assert.equal(resolveGoOraclePath({ oraclePath: '/nonexistent/path/netip_oracle.go' }), null)
  const missingExplicit = runGoNetipOracleBatch(sample, {
    oraclePath: '/nonexistent/path/netip_oracle.go',
  })
  assert.equal(missingExplicit.status, 'unavailable')
  assert.equal(missingExplicit.results, null)
  assert.equal(missingExplicit.oraclePath, null)

  // Explicit nonexistent env override MUST NOT silently fall back
  assert.equal(
    resolveGoOraclePath({
      env: { ...process.env, GLASSHOUSE_NETIP_ORACLE_PATH: '/nonexistent/env/netip_oracle.go' },
    }),
    null
  )

  // Default / cwd resolution finds lib/oracles/netip_oracle.go cleanly (even from isolated --outDir!)
  const resolved = resolveGoOraclePath({ cwd: process.cwd() })
  assert.ok(resolved !== null)
  assert.equal(path.basename(resolved), 'netip_oracle.go')

  // Unwritable HOME (/dev/null) with no GOCACHE: go version succeeds, go run fails -> graceful unavailable
  if (detectGo().available) {
    const unwritableEnv: NodeJS.ProcessEnv = {
      PATH: process.env.PATH,
      HOME: '/dev/null',
    }
    const badCache = runGoNetipOracleBatch(sample, { env: unwritableEnv })
    assert.equal(badCache.status, 'unavailable')
    assert.equal(badCache.results, null)
    assert.ok(badCache.reason.length > 0)
  }
})

// ============================================================================
// 4. Adapter Contract, Dual-ESM Loading, <= 128 Cap & Pitfall Guards
// ============================================================================

test('ip-parser-adapters: dual-ESM loader, version resolution, <= 128 char cap, and pitfall guards', async () => {
  const adapters = await loadIpParserAdapters()
  assert.equal(adapters.length, 5)

  const byId = new Map<ParserLibraryId, IpParserAdapter>(adapters.map((a) => [a.id, a]))
  assert.equal(byId.get('ipaddr.js')?.version, '2.5.0')
  assert.equal(byId.get('netmask')?.version, '2.1.2')
  assert.equal(byId.get('ip-cidr')?.version, '4.0.2')
  assert.equal(byId.get('cidr-matcher')?.version, '2.1.1')
  assert.equal(byId.get('range_check')?.version, '4.1.0')

  // Both ip-cidr and range_check loaded via TS-safe dynamic ESM import()
  assert.equal(byId.get('ip-cidr')?.loadMode, 'esm-dynamic-import')
  assert.equal(byId.get('range_check')?.loadMode, 'esm-dynamic-import')

  // <= 128 char length cap enforced before invoking any library (CVE-2026-111997 protection)
  assert.equal(isWithinInputLengthCap('a'.repeat(MAX_CORPUS_INPUT_LENGTH)), true)
  assert.equal(isWithinInputLengthCap('a'.repeat(MAX_CORPUS_INPUT_LENGTH + 1)), false)
  const overlongIp = `fe80::1%${'a'.repeat(MAX_CORPUS_INPUT_LENGTH)}`
  const overlongCidr = `10.0.0.0/8${' '.repeat(MAX_CORPUS_INPUT_LENGTH)}`
  for (const adapter of adapters) {
    const r1 = adapter.contains(overlongIp, 'fe80::/10')
    assert.equal(r1.status, 'invalid-or-error')
    assert.equal(r1.metadata?.inputLengthCapExceeded, true)
    const r2 = adapter.contains('10.0.0.1', overlongCidr)
    assert.equal(r2.status, 'invalid-or-error')
    assert.equal(r2.metadata?.inputLengthCapExceeded, true)
  }

  // ipaddr.js cross-family guard: NEVER misclassified as invalid-ip
  const ipaddrCross = byId.get('ipaddr.js')!.contains('127.0.0.1', '::/0')
  assert.equal(ipaddrCross.status, 'no-match')
  assert.equal(ipaddrCross.value, false)
  assert.equal(ipaddrCross.metadata?.crossFamilyThrow, true)

  // ip-cidr swallowed invalid-IP separation via IPCIDR.isValidAddress()
  const ipCidrInvalid = byId.get('ip-cidr')!.contains('not-an-ip', '10.0.0.0/8')
  assert.equal(ipCidrInvalid.status, 'invalid-ip')
  assert.equal(ipCidrInvalid.metadata?.invalidIpSwallowed, true)
  const ipCidrNoMatch = byId.get('ip-cidr')!.contains('192.168.1.1', '10.0.0.0/8')
  assert.equal(ipCidrNoMatch.status, 'no-match')
  assert.equal(ipCidrNoMatch.value, false)

  // cidr-matcher public API metadata notes mayHaveSwallowedInvalidIp per #16
  // (keeping invalidIpSwallowed exclusively on ip-cidr where isValidAddress() proves it)
  const matcherMiss = byId.get('cidr-matcher')!.contains('not-an-ip', '10.0.0.0/8')
  assert.equal(matcherMiss.status, 'no-match')
  assert.equal(matcherMiss.metadata?.mayHaveSwallowedInvalidIp, true)
  assert.equal(matcherMiss.metadata?.invalidIpSwallowed, undefined)
  const matcherValidMiss = byId.get('cidr-matcher')!.contains('192.168.1.1', '10.0.0.0/8')
  assert.equal(matcherValidMiss.status, 'no-match')
  assert.equal(matcherValidMiss.metadata?.mayHaveSwallowedInvalidIp, true)
  assert.equal(matcherValidMiss.metadata?.invalidIpSwallowed, undefined)

  // range_check un-gated inRange() exposes isRangeContradiction and captures uncaught throws
  const rcEmptyMask = byId.get('range_check')!.contains('192.168.1.1', '10.0.0.0/')
  assert.equal(rcEmptyMask.status, 'match')
  assert.equal(rcEmptyMask.metadata?.isRange, false)
  assert.equal(rcEmptyMask.metadata?.isRangeContradiction, true)

  const rcBareV6Throw = byId.get('range_check')!.contains('::ffff:127.0.0.1', '::ffff:127.0.0.1')
  assert.equal(rcBareV6Throw.status, 'invalid-or-error')
  assert.equal(rcBareV6Throw.metadata?.threwUncaught, true)
})

// ============================================================================
// 5. Targeted Live Regression Tests Across All Confirmed Drift Buckets
// ============================================================================

test('cidr-ip-differential: live regression witnesses for known-upstream and all 4 candidate-novel clusters', async () => {
  const adapters = await loadIpParserAdapters()
  const byId = new Map<ParserLibraryId, IpParserAdapter>(adapters.map((a) => [a.id, a]))
  const ipaddrA = byId.get('ipaddr.js')!
  const netmaskA = byId.get('netmask')!
  const ipCidrA = byId.get('ip-cidr')!
  const matcherA = byId.get('cidr-matcher')!
  const rcA = byId.get('range_check')!

  // --- Known upstream regressions ---
  // ipaddr.js#219: ::127.0.0.1 misparsed as ::ffff:127.0.0.1
  assert.equal(ipaddrA.contains('::127.0.0.1', '::/96').status, 'no-match')
  assert.equal(ipaddrA.contains('::127.0.0.1', '::ffff:0:0/96').status, 'match')
  // ipaddr.js#213 (NOT_PLANNED): embedded IPv4 radix-less parseInt (010 -> decimal 10)
  assert.equal(ipaddrA.contains('::ffff:010.0.0.1', '::ffff:a00:0/104').status, 'match')
  assert.equal(ipaddrA.contains('::ffff:0177.0.0.1', '::ffff:7f00:0/104').status, 'no-match')
  // ipaddr.js PR #217: unreserved zone chars rejected on 2.5.0
  assert.equal(ipaddrA.contains('fe80::1%eth-0.1_~', 'fe80::/10').status, 'invalid-ip')

  // netmask@2.1.2 stale npm dist/ (PR #61, #62/#63, #50/#66, open PR #65)
  assert.equal(netmaskA.contains('192.168.1.1', '10.0.0.0/-1').status, 'match')
  assert.equal(netmaskA.contains('::1', '127.0.0.0/8').status, 'invalid-ip')
  assert.equal(netmaskA.contains('4294967423.0.0.1', '127.0.0.0/8').status, 'match')
  assert.equal(netmaskA.contains('2001:db9::1', '2001:db8::/0x10').status, 'match')

  // ip-cidr@4.0.2 #53 / ip-address@9.0.5 CVE-2026-101912 cross-family isInSubnet
  // & commit 56368cb / CVE-2026-69192 / GHSA-mwp4-54f8-5fhr stacked IPv6 subnet suffixes
  assert.equal(ipCidrA.contains('127.0.0.1', '::/0').status, 'match')
  assert.equal(ipCidrA.contains('::1', '0.0.0.0/0').status, 'match')
  assert.equal(ipCidrA.contains('0a00::1', '10.0.0.0/8').status, 'match')
  assert.equal(ipCidrA.contains('2001:db8::1', '2001:db8::/32/64').status, 'match')

  // --- Candidate-novel Cluster 1: netmask@2.1.2 (reproduces on npm & master) ---
  assert.equal(netmaskA.contains('2001:db8::1g', '2001:db8::/32').status, 'match')
  assert.equal(netmaskA.contains('2001:db8::0x1', '2001:db8::/32').status, 'match')
  assert.equal(netmaskA.contains('2001:db8::-0', '2001:db8::/32').status, 'match')
  assert.equal(netmaskA.contains('2001:db8::+1', '2001:db8::/32').status, 'match')
  assert.equal(netmaskA.contains('1:2:3:4:5:6:7::8', '1:2:3:4::/64').status, 'match')
  assert.equal(netmaskA.contains('fe80::1%', 'fe80::/10').status, 'match')
  assert.equal(netmaskA.contains('fe80::1', 'fe80::1%eth0/64').status, 'match')
  assert.equal(netmaskA.contains('::ffff:127.1', '::ffff:7f00:0/104').status, 'match')
  assert.equal(netmaskA.contains('10.0.0.1', '10.0.0.0/8/16').status, 'match')
  assert.equal(netmaskA.contains('10.0.0.0', '10.0.0.0/').status, 'match')

  // --- Candidate-novel Cluster 2: ip-cidr@4.0.2 (reproduces on 4.0.2 & master) ---
  assert.equal(ipCidrA.contains('2001:db8::1.2.3.4', '1.0.0.0/8').status, 'match')
  assert.equal(ipCidrA.contains('2001:db8::1.2.3.4', '2001:db8::/32').status, 'no-match')
  assert.equal(ipCidrA.contains('64:ff9b::127.0.0.1', '127.0.0.0/8').status, 'match')
  assert.equal(ipCidrA.contains('::ffff:127.0.0.1', '::ffff:0:0/96').status, 'no-match')
  assert.equal(ipCidrA.contains('::ffff:10.0.0.1', '::ffff:10.0.0.0/104').status, 'no-match')
  assert.equal(ipCidrA.contains('::ffff:1.2.3.4', '::ffff:1.0.0.0/104').status, 'invalid-cidr')
  assert.equal(ipCidrA.contains('1.2.3.4', '2001:db8::1.2.3.0/24').status, 'match')

  // --- Candidate-novel Cluster 3: range_check@4.1.0 (reproduces on 4.1.0 & master) ---
  for (const badCidr of ['10.0.0.0/', '10.0.0.0/-1', '10.0.0.0/abc', '10.0.0.0/8abc']) {
    const r = rcA.contains('192.168.1.1', badCidr)
    assert.equal(r.status, 'match', `Expected match-all drift on ${badCidr}`)
    assert.equal(r.metadata?.isRange, false)
  }
  assert.equal(rcA.contains('10.0.0.1', '10.0.0.0/8/16').status, 'match')
  assert.equal(rcA.contains('10.0.0.1', '10.0.0.0/8.5').status, 'match')
  assert.equal(rcA.contains('10.0.0.0', '10.0.0.0/33').status, 'match')
  assert.equal(rcA.contains('2001:db9::1', '2001:db8::/').status, 'match')
  assert.equal(rcA.contains('0177.0.0.1', '127.0.0.1').status, 'no-match')
  assert.equal(rcA.contains('0177.0.0.1', '127.0.0.1/32').status, 'match')
  assert.equal(rcA.contains('fe80::1%eth0', 'fe80::1%eth0').metadata?.threwUncaught, true)

  // --- Candidate-novel Cluster 4: cidr-matcher@2.1.1 / ip6addr@0.2.5 ---
  assert.equal(matcherA.contains('0177.0.0.1', '177.0.0.0/8').status, 'match')
  assert.equal(matcherA.contains('0177.0.0.1', '127.0.0.0/8').status, 'no-match')
  assert.equal(matcherA.contains('08.0.0.1', '8.0.0.0/8').status, 'match')
  assert.equal(matcherA.contains('2001:00db8::1', '2001:db8::/32').status, 'match')
  assert.equal(matcherA.contains('1:2:3:4:5:6:7::8', '1:2:3:4::/64').status, 'match')

  // Auxiliary probes (#222, ip-cidr CIDR collapse, range_check storeIP/displayIP)
  const aux = await runAuxiliaryApiProbes()
  assert.equal(aux.ipaddrIsIpv4Bug222.isIpv4Threw, true)
  assert.equal(aux.ipaddrIsIpv4Bug222.isValidResult, false)
  assert.equal(aux.ipaddrIsIpv4Bug222.outOfRangeIsIpv4Result, true)
  assert.equal(aux.ipaddrIsIpv4Bug222.ipv6IsIpv6Result, true)

  const collapsed = aux.ipCidrMutationProbes.find((p) => p.input === '::ffff:10.0.0.0/104')
  assert.ok(collapsed)
  assert.equal(collapsed.valid, true)
  assert.equal(collapsed.start, '10.0.0.0')
  assert.equal(collapsed.end, '10.0.0.0')
  assert.equal(collapsed.size, '1')
})

// ============================================================================
// 6. Full Harness Determinism, Zero Unclassified, Canonical Baseline & Output Parity
// ============================================================================

test('cidr-ip-differential: full harness determinism, 0 canonical drift, 0 unclassified, and Markdown/JSON parity', async () => {
  // Deterministic fuzzer verification
  const fuzz1 = generateSeededFuzzCases(DEFAULT_FUZZ_SEED, DEFAULT_FUZZ_COUNT)
  const fuzz2 = generateSeededFuzzCases(DEFAULT_FUZZ_SEED, DEFAULT_FUZZ_COUNT)
  assert.equal(fuzz1.length, DEFAULT_FUZZ_COUNT)
  assert.deepEqual(fuzz1, fuzz2)
  for (const c of fuzz1) {
    assert.ok(c.ip.length <= MAX_CORPUS_INPUT_LENGTH)
    assert.ok(c.cidr.length <= MAX_CORPUS_INPUT_LENGTH)
  }

  // Full report with live oracles
  const report1 = await buildCidrDifferentialReport()
  const report2 = await buildCidrDifferentialReport()
  assert.deepEqual(report1, report2)

  // Pinned seed/corpus snapshot behind the published four-bucket totals.
  assert.equal(report1.seed, 4040)
  assert.equal(report1.fuzzCount, 2000)
  assert.equal(report1.totals.totalCases, 2221)
  assert.equal(report1.totals.totalAdapterEvaluations, 11105)
  assert.deepEqual(report1.taxonomyCounts, {
    documentedDialect: 1710,
    knownUpstream: 845,
    candidateNovelCorrectnessDrift: 550,
    unclassified: 0,
    totalClassifiedDisagreements: 3105,
  })
  for (const [ruleId, bucket, count] of [
    ['netmask-documented-zoned-network', 'documented-dialect', 94],
    ['netmask-v6-unconditional-zone-strip', 'candidate-novel-correctness-drift', 45],
  ] as const) {
    const rule = report1.ruleSummaries.find((item) => item.ruleId === ruleId)
    assert.ok(rule, `missing ${ruleId}`)
    assert.equal(rule.bucket, bucket)
    assert.equal(rule.totalCount, count)
  }

  // Canonical core null-result baseline: 100% unanimous 5-library agreement
  assert.equal(report1.canonicalCoreBaseline.curatedDisagreements, 0)
  assert.equal(
    report1.canonicalCoreBaseline.curatedUnanimousAgreement,
    report1.canonicalCoreBaseline.curatedCases
  )
  assert.equal(report1.canonicalCoreBaseline.fuzzedCanonicalDisagreements, 0)
  assert.equal(
    report1.canonicalCoreBaseline.fuzzedCanonicalUnanimousAgreement,
    report1.canonicalCoreBaseline.fuzzedCanonicalCases
  )
  assert.ok(report1.canonicalCoreBaseline.combinedCanonicalCases >= 900)

  // Zero unclassified disagreements across entire curated + fuzzed corpus
  assert.equal(report1.taxonomyCounts.unclassified, 0)
  assert.equal(report1.unclassifiedSamples.length, 0)
  assert.ok(report1.taxonomyCounts.candidateNovelCorrectnessDrift > 0)
  assert.ok(report1.taxonomyCounts.knownUpstream > 0)
  assert.ok(report1.taxonomyCounts.documentedDialect > 0)

  // Exact accounting invariant per library
  for (const lib of report1.provenance.libraries) {
    const s = report1.perLibrarySummary[lib.id]
    assert.equal(
      s.agreements +
        s.documentedDialect +
        s.knownUpstream +
        s.candidateNovelCorrectnessDrift +
        s.unclassified,
      report1.totals.totalCases,
      `Per-library total mismatch for ${lib.id}`
    )
  }

  // Three-way oracle parity: 0 unexpected mismatches
  assert.equal(report1.oracleParity.pythonStrictParityMismatches, 0)
  assert.equal(report1.oracleParity.goStrictParityMismatches, 0)
  assert.equal(report1.oracleParity.unexpectedOracleMismatches.length, 0)
  if (
    report1.oracleParity.pythonStatus === 'available' &&
    isPythonAtLeast3114(report1.oracleParity.pythonVersion) &&
    report1.oracleParity.goStatus === 'available'
  ) {
    assert.equal(report1.oracleParity.threeWayCanonicalFormattingMismatches, 0)
  }

  // Markdown & JSON rendering parity
  const jsonStr = renderCompactJson(report1)
  const parsedBack = JSON.parse(jsonStr) as typeof report1
  assert.deepEqual(parsedBack, report1)

  const md = renderMarkdown(report1)
  assert.ok(md.includes(`\`${report1.totals.totalCases}\` total pairs`))
  assert.ok(
    md.includes(
      `\`${report1.canonicalCoreBaseline.combinedUnanimousAgreement}/${report1.canonicalCoreBaseline.combinedCanonicalCases}\` unanimous 5-library agreement`
    )
  )
  assert.ok(md.includes(`| \`unclassified\` | 0 |`))
  assert.ok(md.includes(`| \`candidate-novel-correctness-drift\` | ${report1.taxonomyCounts.candidateNovelCorrectnessDrift} |`))
})

// ============================================================================
// 7. Cross-Runtime Go Offline Isolation, Path Hardening & Detect Timeout Tests
// ============================================================================

test('ip-cross-runtime-oracles: Go offline isolation (go.mod 1.99.0 + GOWORK), path hardening, and detect timeout/stderr', () => {
  const repoRoot = process.cwd()
  const oracleGo = resolveGoOraclePath({ cwd: repoRoot })
  const sample = [{ ip: '10.0.0.1', cidr: '10.0.0.0/8' }]

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'glasshouse-cidr-xrt-'))
  const origCwd = process.cwd()
  try {
    // 1. resolveGoOraclePath() rejects empty/whitespace and directories (no silent fallback)
    assert.equal(resolveGoOraclePath({ oraclePath: '' }), null)
    assert.equal(resolveGoOraclePath({ oraclePath: '   ' }), null)
    assert.equal(resolveGoOraclePath({ oraclePath: tmpDir }), null)
    assert.equal(resolveGoOraclePath({ oraclePath: repoRoot }), null)
    assert.equal(
      resolveGoOraclePath({
        env: { ...process.env, GLASSHOUSE_NETIP_ORACLE_PATH: tmpDir },
      }),
      null
    )

    // Empty batch with empty or directory oraclePath MUST return unavailable
    const emptyEmptyPath = runGoNetipOracleBatch([], { oraclePath: '' })
    assert.equal(emptyEmptyPath.status, 'unavailable')
    assert.equal(emptyEmptyPath.oraclePath, null)
    assert.equal(emptyEmptyPath.results, null)

    const emptyDirPath = runGoNetipOracleBatch([], { oraclePath: tmpDir })
    assert.equal(emptyDirPath.status, 'unavailable')
    assert.equal(emptyDirPath.oraclePath, null)
    assert.equal(emptyDirPath.results, null)

    // 2. Relative options.oraclePath and GLASSHOUSE_NETIP_ORACLE_PATH respect options.cwd
    if (oracleGo !== null) {
      process.chdir(tmpDir)
      assert.equal(
        resolveGoOraclePath({ oraclePath: 'lib/oracles/netip_oracle.go', cwd: repoRoot }),
        oracleGo
      )
      assert.equal(
        resolveGoOraclePath({
          env: { ...process.env, GLASSHOUSE_NETIP_ORACLE_PATH: 'lib/oracles/netip_oracle.go' },
          cwd: repoRoot,
        }),
        oracleGo
      )
      process.chdir(origCwd)
    }

    // 3. detectGo() and runGoNetipOracleBatch() stay strictly offline inside a newer
    // go.mod directory (go 1.99.0) and under ambient GOWORK / GOTOOLCHAIN leaks.
    if (detectGo().available && oracleGo !== null) {
      const futureModDir = path.join(tmpDir, 'future_gomod')
      fs.mkdirSync(futureModDir, { recursive: true })
      fs.writeFileSync(path.join(futureModDir, 'go.mod'), 'module future_mod\n\ngo 1.99.0\n', 'utf8')

      process.chdir(futureModDir)
      const detFuture = detectGo({
        env: { ...process.env, GOTOOLCHAIN: 'go1.99.0', GOWORK: '/nonexistent/go.work' },
      })
      assert.equal(detFuture.available, true, `detectGo failed inside go.mod 1.99.0: ${detFuture.reason}`)
      assert.ok(detFuture.version !== null && detFuture.version.includes('go'))

      const batchFuture = runGoNetipOracleBatch(sample, {
        oraclePath: oracleGo,
        env: { ...process.env, GOTOOLCHAIN: 'go1.99.0', GOWORK: '/nonexistent/go.work' },
      })
      assert.equal(
        batchFuture.status,
        'available',
        `runGoNetipOracleBatch failed inside go.mod 1.99.0 + GOWORK: ${batchFuture.status === 'unavailable' ? batchFuture.reason : ''}`
      )
      if (batchFuture.status === 'available') {
        assert.equal(batchFuture.results.length, 1)
        assert.equal(batchFuture.results[0].maskedContains, true)
      }
      process.chdir(origCwd)
    }

    // 4. detectPython() captures stderr --version and honors caller options.timeoutMs
    if (process.platform !== 'win32') {
      const stderrPy = path.join(tmpDir, 'stderr_py.sh')
      fs.writeFileSync(stderrPy, '#!/bin/sh\necho "Python 3.12.16" >&2\n', { mode: 0o755 })
      const stderrDet = detectPython({ pythonBin: stderrPy })
      assert.equal(stderrDet.available, true)
      assert.equal(stderrDet.version, 'Python 3.12.16')

      const slowBin = path.join(tmpDir, 'slow_bin.sh')
      fs.writeFileSync(slowBin, '#!/bin/sh\nsleep 2\necho "Python 3.12.16"\n', { mode: 0o755 })
      const t0 = Date.now()
      const slowPy = detectPython({ pythonBin: slowBin, timeoutMs: 120 })
      const elapsedPy = Date.now() - t0
      assert.equal(slowPy.available, false)
      assert.ok(elapsedPy < 1_500, `detectPython ignored timeoutMs: took ${elapsedPy}ms`)

      const t1 = Date.now()
      const slowGo = detectGo({ goBin: slowBin, timeoutMs: 120 })
      const elapsedGo = Date.now() - t1
      assert.equal(slowGo.available, false)
      assert.ok(elapsedGo < 1_500, `detectGo ignored timeoutMs: took ${elapsedGo}ms`)
    }
  } finally {
    process.chdir(origCwd)
    fs.rmSync(tmpDir, { recursive: true, force: true })
  }
})

// ============================================================================
// 8. Direct classifyDisagreement() Unit Tests (Provenance, Precedence, Symmetry, Safety)
// ============================================================================

test('cidr-ip-differential: direct classifyDisagreement() provenance, precedence, symmetry, and catch-all safety', async () => {
  const adapters = await loadIpParserAdapters()
  const byId = new Map<ParserLibraryId, IpParserAdapter>(adapters.map((a) => [a.id, a]))

  const expectRule = (
    lib: ParserLibraryId,
    ip: string,
    cidr: string,
    expectedBucket: string,
    expectedRuleId: string
  ) => {
    const res = byId.get(lib)!.contains(ip, cidr)
    const cls = classifyDisagreement(lib, res, evaluateContainment(ip, cidr))
    assert.equal(
      cls.bucket,
      expectedBucket,
      `${lib} (${ip}, ${cidr}) expected bucket ${expectedBucket}, got ${cls.bucket}/${cls.ruleId}`
    )
    assert.equal(
      cls.ruleId,
      expectedRuleId,
      `${lib} (${ip}, ${cidr}) expected rule ${expectedRuleId}, got ${cls.bucket}/${cls.ruleId}`
    )
    return cls
  }

  // Finding 1: ip-cidr-ipv6-multi-slash-cidr is known-upstream (56368cb / CVE-2026-69192 / ip-cidr#53)
  const multiCls = expectRule(
    'ip-cidr',
    '2001:db8::1',
    '2001:db8::/32/64',
    'known-upstream',
    'ip-cidr-ipv6-multi-slash-cidr'
  )
  assert.ok(multiCls.reference.includes('56368cb'))
  assert.ok(multiCls.reference.includes('CVE-2026-69192'))

  // Finding 2: exact ortexx/ip-cidr index.js:178,182-184 citations (never off-by-18 160,164-166)
  const coerceCls = expectRule(
    'ip-cidr',
    '::ffff:127.0.0.1',
    '::ffff:0:0/96',
    'candidate-novel-correctness-drift',
    'ip-cidr-ipv6-embedded-v4-coercion'
  )
  assert.ok(coerceCls.reference.includes('index.js:178,182-184'))
  assert.ok(!coerceCls.reference.includes('160,164-166'))
  const dottedCidrCls = expectRule(
    'ip-cidr',
    '::ffff:10.0.0.1',
    '::ffff:10.0.0.0/104',
    'candidate-novel-correctness-drift',
    'ip-cidr-ipv6-dotted-cidr-corruption'
  )
  assert.ok(dottedCidrCls.reference.includes('index.js:178,182-184'))

  // Finding 3: ip-address-permissive-zone-parsing precedence & documented-dialect ec80fcd attribution
  for (const [ip, cidr] of [
    ['fe80::1%', 'fe80::/10'],
    ['fe80::3%foo%bar', 'fe80::1%eth0/64'],
    ['fe80::b6%', 'fe80::%eth0/64'],
    ['10.0.0.1', 'fe80::1%/64'],
    ['10.0.0.1', 'fe80::1%eth 0/64'],
    ['10.0.0.1', '2001:db8::1/64%eth0'],
  ] as const) {
    const cls = expectRule(
      'ip-cidr',
      ip,
      cidr,
      'documented-dialect',
      'ip-address-permissive-zone-parsing'
    )
    assert.ok(cls.reference.includes('ec80fcd'))
    assert.ok(cls.reference.includes('src/ipv6.ts:150-156'))
  }
  // Valid RFC 6874 zoned CIDR with valid IP stays ip-address-zoned-cidr-acceptance
  expectRule(
    'ip-cidr',
    'fe80::1',
    'fe80::%eth0/64',
    'documented-dialect',
    'ip-address-zoned-cidr-acceptance'
  )

  // Finding 4: ip-cidr CIDR-level precedence over ip-cidr-ipv6-embedded-v4-coercion
  expectRule(
    'ip-cidr',
    '::ffff:253.101.165.159',
    '2001:db8::/32/64',
    'known-upstream',
    'ip-cidr-ipv6-multi-slash-cidr'
  )
  expectRule(
    'ip-cidr',
    '::ffff:127.0.0.1',
    '2001:db8::/032',
    'documented-dialect',
    'leading-zero-cidr-prefix-dialect'
  )
  expectRule(
    'ip-cidr',
    '::ffff:127.0.0.1',
    '2001:db8::1/32',
    'known-upstream',
    'ip-cidr-non-canonical-host-bits'
  )
  expectRule(
    'ip-cidr',
    '::ffff:127.0.0.1',
    'fe80::%eth0/64',
    'documented-dialect',
    'ip-address-zoned-cidr-acceptance'
  )
  expectRule(
    'ip-cidr',
    '::ffff:127.0.0.1',
    '10.0.0.5/8',
    'known-upstream',
    'ip-cidr-non-canonical-host-bits'
  )

  // Finding 5a: C134 coercion miss on zoned ::ffff:a.b.c.d%eth0 vs IPv6 CIDR is NOT credited as agreement
  expectRule(
    'ip-cidr',
    '::ffff:127.0.0.1%eth0',
    '::ffff:7f00:0/104',
    'candidate-novel-correctness-drift',
    'ip-cidr-ipv6-embedded-v4-coercion'
  )
  const curatedOnly = await buildCidrDifferentialReport({
    fuzzCount: 0,
    skipExternalOracles: true,
  })
  const curatedCoercion = curatedOnly.ruleSummaries.find(
    (r) => r.ruleId === 'ip-cidr-ipv6-embedded-v4-coercion'
  )
  assert.ok(curatedCoercion)
  // Includes C134 (::ffff:127.0.0.1%eth0 vs ::ffff:7f00:0/104) alongside the 20 non-zoned curated coercion cases
  assert.equal(curatedCoercion.curatedCount, 21)

  // Finding 5b: netmask README documents valid zone stripping, so keep it
  // separate from the residual malformed-zone candidate.
  for (const [ip, cidr] of [
    ['fe80::81%', 'fe80::1%eth0'],
    ['fe80::26%foo%bar', 'fe80::1%eth0'],
    ['fe80::1', 'fe80::%/64'],
  ] as const) {
    expectRule(
      'netmask',
      ip,
      cidr,
      'candidate-novel-correctness-drift',
      'netmask-v6-unconditional-zone-strip'
    )
  }
  for (const [ip, cidr] of [
    ['fe80::1', 'fe80::1%eth0'],
    ['fe80::1%eth0', 'fe80::1%eth0'],
    ['fe80::1', 'fe80::%eth0/64'],
  ] as const) {
    expectRule('netmask', ip, cidr, 'documented-dialect', 'netmask-documented-zoned-network')
  }

  // Finding 6: CIDR-position symmetry for malformed IPv6
  expectRule(
    'cidr-matcher',
    '2001:db8::1',
    '2001:00db8::/32',
    'candidate-novel-correctness-drift',
    'cidr-matcher-v6-overlong-hextet'
  )
  expectRule(
    'cidr-matcher',
    '1:2:3:4::1',
    '1:2:3:4:5:6:7::8/64',
    'candidate-novel-correctness-drift',
    'cidr-matcher-v6-zero-length-double-colon'
  )
  expectRule(
    'netmask',
    '1:2:3:4::1',
    '1:2:3:4:5:6:7::8/64',
    'candidate-novel-correctness-drift',
    'netmask-v6-zero-length-double-colon'
  )
  expectRule(
    'netmask',
    '2001:db8::1',
    '2001:00db8::/32',
    'candidate-novel-correctness-drift',
    'netmask-v6-unvalidated-parseint-hextet'
  )

  // Finding 5c & 6: synthetic malformed inputs MUST return unclassified (never swept by catch-alls)
  const fakeMatch: AdapterContainmentResult = { status: 'match', value: true, error: null }
  const fakeRangeCheckMiss: AdapterContainmentResult = {
    status: 'no-match',
    value: false,
    error: null,
    metadata: { isRange: false, isIP: true },
  }
  const syntheticUnclassified: Array<[ParserLibraryId, AdapterContainmentResult, string, string]> = [
    ['ipaddr.js', fakeMatch, '999.0.0.1', '10.0.0.0/8'],
    ['ipaddr.js', fakeMatch, '256.0.0.1', '10.0.0.0/8'],
    ['ipaddr.js', fakeMatch, '10.0.0.1', '10.0.0.0/99'],
    ['ipaddr.js', fakeMatch, '10.0.0.1', '256.0.0.0/8'],
    ['netmask', fakeMatch, '256.0.0.1', '10.0.0.0/8'],
    ['netmask', fakeMatch, '10.0.0.1', '256.0.0.0/8'],
    ['netmask', fakeMatch, '10.0.0.1', '10.0.0.0/99'],
    ['range_check', fakeMatch, 'fe80::1%eth 0', 'fe80::/10'],
    ['range_check', fakeMatch, '256.0.0.1', '10.0.0.0/8'],
    ['range_check', fakeRangeCheckMiss, '192.168.1.1', '10.0.0.0/0x10'],
  ]
  for (const [lib, fakeRes, ip, cidr] of syntheticUnclassified) {
    const cls = classifyDisagreement(lib, fakeRes, evaluateContainment(ip, cidr))
    assert.equal(
      cls.bucket,
      'unclassified',
      `Expected unclassified for synthetic ${lib} (${ip}, ${cidr}), got ${cls.bucket}/${cls.ruleId}`
    )
  }
})

// ============================================================================
// 9. Multi-Seed Fuzzer Regression (Zero Unclassified & Zero Multi-Slash Promotion)
// ============================================================================

test('cidr-ip-differential: multi-seed fuzzer (seeds 1, 42, 99999) has 0 unclassified and 0 multi-slash coercion misclassifications', async () => {
  const adapters = await loadIpParserAdapters()
  const ipCidrAdapter = adapters.find((a) => a.id === 'ip-cidr')!
  const curated = buildCuratedMatrix()

  for (const seed of [1, 42, 99999]) {
    const fuzzCount = 2000
    const report = await buildCidrDifferentialReport({
      seed,
      fuzzCount,
      skipExternalOracles: true,
    })
    assert.equal(report.taxonomyCounts.unclassified, 0, `seed=${seed} had unclassified`)
    assert.equal(report.canonicalCoreBaseline.combinedDisagreements, 0, `seed=${seed} had canonical drift`)

    const multiRule = report.ruleSummaries.find((r) => r.ruleId === 'ip-cidr-ipv6-multi-slash-cidr')
    assert.ok(multiRule, `seed=${seed} missing ip-cidr-ipv6-multi-slash-cidr`)
    assert.equal(multiRule.bucket, 'known-upstream')

    // Explicitly verify every 2001:db8::/32/64 case (including ::ffff:a.b.c.d pairs
    // like seed=1 F1870, seed=42 F0112, seed=99999 F1361) classifies as known-upstream
    // ip-cidr-ipv6-multi-slash-cidr and NEVER as ip-cidr-ipv6-embedded-v4-coercion.
    const allCases = [...curated, ...generateSeededFuzzCases(seed, fuzzCount)]
    let multiSlashChecked = 0
    for (const c of allCases) {
      if (c.cidr === '2001:db8::/32/64') {
        multiSlashChecked += 1
        const res = ipCidrAdapter.contains(c.ip, c.cidr)
        const cls = classifyDisagreement('ip-cidr', res, evaluateContainment(c.ip, c.cidr))
        assert.equal(cls.bucket, 'known-upstream', `seed=${seed} ${c.id} (${c.ip}, ${c.cidr})`)
        assert.equal(
          cls.ruleId,
          'ip-cidr-ipv6-multi-slash-cidr',
          `seed=${seed} ${c.id} (${c.ip}, ${c.cidr}) misclassified as ${cls.ruleId}`
        )
      }
    }
    assert.ok(multiSlashChecked >= 5, `seed=${seed} expected >=5 multi-slash checks, got ${multiSlashChecked}`)
  }
})
