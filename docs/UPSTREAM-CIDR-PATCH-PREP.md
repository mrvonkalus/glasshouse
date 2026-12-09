# CIDR/IP upstream patch and issue drafts (local only)

These are review drafts. No upstream issue, pull request, or other public claim
was submitted. The reproductions below were run against the listed upstream
HEADs on 2026-12-08, separately from Glasshouse's pinned npm versions.
Each patch includes a focused regression test and applies to that HEAD with
`git apply --cached --check`.

| Upstream | Checked HEAD | Local draft patch | Patched verification |
|---|---|---|---|
| `rs/node-netmask` | [`21ed15e`](https://github.com/rs/node-netmask/commit/21ed15e7052069ddd9fdfa845d330e5917dd52f4) | [`cidr-netmask-upstream-draft.patch`](../patches/cidr-netmask-upstream-draft.patch) | `npm test -- --reporter dot`: 292 passing (288 before) |
| `keverw/range_check` | [`8fd9a23`](https://github.com/keverw/range_check/commit/8fd9a23bc2461f721dd2d9b93065f95407ea9f2f) | [`cidr-range-check-upstream-draft.patch`](../patches/cidr-range-check-upstream-draft.patch) | Node 24 source regression passed; `tsc --noEmit --skipLibCheck` passed |
| `ortexx/ip-cidr` | [`703dbce`](https://github.com/ortexx/ip-cidr/commit/703dbceff6221a490ed7737485938515a6f5e70e) | [`cidr-ip-cidr-upstream-draft.patch`](../patches/cidr-ip-cidr-upstream-draft.patch) | `npm test -- --reporter dot`: 38 passing (36 before) |
| `TritonDataCenter/node-ip6addr` | [`b76beda`](https://github.com/TritonDataCenter/node-ip6addr/commit/b76beda6a445b31bb7e97d8a5d65024ef72300df) | [`cidr-ip6addr-upstream-draft.patch`](../patches/cidr-ip6addr-upstream-draft.patch) | `npm test`: 254 passing (247 before) |

`range_check` uses `bun test`; Bun is absent from this environment. Its default
`tsc --noEmit` is blocked by missing declarations in installed `tsup` and
`@swc/core` dependencies. With `--skipLibCheck`, the changed source typechecks.
The new test cases were replayed directly with Node 24's TypeScript stripping.
All patches need maintainer review before submission, especially where stricter
parsing changes previously accepted inputs.

## Adjudication correction: valid netmask zones

The `netmask` README explicitly shows `fe80::1%eth0` and states **“Zone IDs are
stripped.”** That behavior was previously counted as a candidate novel defect
because Glasshouse's strict oracle rejects zones in CIDR network strings. It is
a documented dialect. Glasshouse now moves 94 evaluations to
`netmask-documented-zoned-network`, leaving 45 malformed empty/invalid zone
evaluations under the candidate rule. The seeded totals become 1,710
documented, 845 known upstream, 550 candidate, and zero unclassified across
2,221 pairs. The 946/946 canonical null baseline is unchanged. The netmask
patch preserves valid zone stripping.

## Draft issue 1: netmask accepts malformed IPv6 and IPv4 masks

**Suggested title:** Validate malformed IPv6 zones, hextets, embedded IPv4,
compression, and IPv4 prefix separators

**Observed on `rs/node-netmask` HEAD `21ed15e`:**

```js
const { Netmask } = require('./dist/netmask') // after `tsc`
new Netmask('fe80::1%').toString()           // fe80::1/128
new Netmask('2001:db8::1g').toString()       // 2001:db8::1/128
new Netmask('::ffff:127.1').toString()       // ::ffff:7f00:1/128
new Netmask('1:2:3:4:5:6:7::8').toString()  // 1:2:3:4:5:6:7:8/128
new Netmask('10.0.0.0/8/16').toString()      // 10.0.0.0/8
new Netmask('10.0.0.0/').toString()          // 10.0.0.0/32
```

The malformed forms should fail parsing. `netmask6.ts` strips from `%` without
checking the suffix, uses `parseInt` on unvalidated hextets, delegates an
embedded IPv4 tail to permissive `inet_aton`, and allows `::` to replace zero
groups. `netmask4.ts` drops a second slash with `split('/', 2)` and defaults an
empty suffix to `/32`. The patch validates these specific forms, while keeping
documented `fe80::1%eth0` zone stripping and bare IPv4 `inet_aton` behavior.
It does not address the known, separately tracked `netmask#50`/PR #65 prefix
parsing work or stale npm `2.1.2` build artifact.

## Draft issue 2: range_check.inRange disagrees with its validators

**Suggested title:** Make `inRange()` use `parseCIDR()` and return false for
invalid bare IPv6 normalization

**Observed on `keverw/range_check` HEAD `8fd9a23`:**

```js
import { inRange, isIP, isRange } from 'range_check'
inRange('10.0.0.1', '10.0.0.0/')         // true; isRange(...) is false
inRange('10.0.0.1', '10.0.0.0/-1')       // true; isRange(...) is false
inRange('10.0.0.1', '10.0.0.0/abc')      // true; isRange(...) is false
inRange('0177.0.0.1', '127.0.0.1/32')   // true; isIP(...) is false
inRange('::ffff:127.0.0.1', '::ffff:127.0.0.1') // throws
```

The CIDR branch splits on `/` and sends an unchecked string prefix to
`ipaddr.match()`, where coercion can produce a broad match. It also uses raw
`ipaddr.parse()` for an address that `isIP()` rejects. The bare-address branch
calls `ip6.normalize()` outside its exception guard. The patch calls
`parseCIDR()` and `isIP()`, then catches normalization errors. It preserves
normal IPv4/IPv6 checks and the existing `isRange()` dialect. This overlaps
neither the published `ipaddr.js` fixes nor the separately open
[`range_check#16`](https://github.com/keverw/range_check/issues/16) mapped-IP
display behavior; that issue is adjacent context, not this reproduction.

## Draft issue 3: ip-cidr coerces dotted IPv6 into IPv4

**Suggested title:** Preserve 128-bit dotted IPv6 addresses and CIDR prefixes

**Observed on `ortexx/ip-cidr` HEAD `703dbce`:**

```js
import IPCIDR from './index.js'
new IPCIDR('::ffff:0:0/96').contains('::ffff:127.0.0.1') // false
new IPCIDR('2001:db8::/32').contains('2001:db8::1.2.3.4') // false
new IPCIDR('10.0.0.0/8').contains('2001:db8::10.1.2.3') // true
const c = new IPCIDR('::ffff:10.0.0.0/104')
c.toString() // 10.0.0.0; c.size === 1n (expected /104, 2^24 addresses)
```

`createAddress()` strips any colon prefix before a dotted tail and then
unwraps every dotted IPv6 address to IPv4. The patch retains `Address6` for
IPv6 networks and non-mapped IPv6 inputs. It converts only true `::ffff:0:0/96`
mapped addresses when checking an IPv4 network; it preserves the library's
existing short-prefix mapped IPv4 CIDR behavior from
[`ip-cidr#16`](https://github.com/ortexx/ip-cidr/issues/16). A mapped `/104`
remains an IPv6 network. The separately tracked `ip-address` cross-family and
multiple-suffix defects are outside this patch.

## Draft issue 4: ip6addr parses ambiguous octets and invalid compression

**Suggested title:** Reject leading-zero IPv4 octets, overlong IPv6 hextets,
and zero-length `::`

**Observed on `TritonDataCenter/node-ip6addr` HEAD `b76beda`:**

```js
const { parse } = require('./ip6addr')
parse('0177.0.0.1').toString()       // 177.0.0.1
parse('08.0.0.1').toString()         // 8.0.0.1
parse('2001:00db8::1').toString()   // 2001:db8::1
parse('1:2:3:4:5:6:7::8').toString() // 1:2:3:4:5:6:7:8
```

`jsprim.parseInteger()` receives base 10/16 but the parser never checks the
token's canonical width and spelling. The `::` expansion path also permits a
zero-length expansion. The patch checks full hextet and dotted-decimal octet
syntax and requires `::` to replace at least one 16-bit group. It preserves
ordinary IPv4 and IPv4-mapped addressing. The library does not explicitly
promise strict decimal IPv4 spelling, so the leading-zero rejection is a
compatibility choice for maintainers to review. The formatting behavior of
`zeroElide` is separate and remains unchanged.

## Next review step

Apply each patch in a fresh clone at its recorded HEAD, run the upstream suite,
and resolve any maintainer preference for legacy parsing semantics before
filing. Keep Glasshouse's candidates framed as correctness drift under its
strict oracle, not exploitation claims.
