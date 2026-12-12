# Draft upstream bug reports & verified patches — CIDR/IP clusters (NOT SUBMITTED)

> **Status:** Local drafts and verified patches only. Nothing has been filed,
> posted, commented, or pushed to any external repository (`rs/node-netmask`,
> `keverw/range_check`, `ortexx/ip-cidr`, or `TritonDataCenter/node-ip6addr`).
> Owner review is required before submitting anything upstream.

All four upstream repositories were cloned and audited at `HEAD` on `2026-12-08`,
with read-only GitHub issue/PR/commit verification confirming zero new matching
reports or commits since `2026-12-06`. Each patch below adds upstream-idiomatic
regression tests that **fail on unpatched `HEAD`** and passes the full upstream
test suite and type/style checks with **`0` failures** when applied.

*(Related non-CIDR artifact in `patches/`: [`semver-subset-soundness-test.patch`](../patches/semver-subset-soundness-test.patch) for `npm/node-semver`.)*

---

## Summary & Honest Triage Ledger (`2026-12-08`)

| Package / Repo | Upstream `HEAD` | Baseline Tests | Unpatched w/ New Tests | Patched Tests (+ Checks) | Patch File | Downgraded / Excluded Sub-Claims |
|---|---|---|---|---|---|---|
| `netmask` (`rs/node-netmask`) | [`21ed15e705`](https://github.com/rs/node-netmask/commit/21ed15e7052069ddd9fdfa845d330e5917dd52f4) (`2026-11-20`) | `288 passing` | `289 passing, 10 failing` | `299 passing, 0 failing` (`tsc --noEmit` clean) | [`patches/netmask-strict-parsing.patch`](../patches/netmask-strict-parsing.patch) | Valid RFC 6874 zone stripping (`fe80::1%eth0`, `fe80::1%eth0/64`) downgraded to documented dialect (`README.md:72`); `>4`-char hextets (`2001:00db8::1`) already rejected at `netmask6.ts:51`; non-decimal `parseInt` prefixes (`/8abc`, `/0x10`) left to open `#50`/`PR #65` |
| `range_check` (`keverw/range_check`) | [`8fd9a23bc2`](https://github.com/keverw/range_check/commit/8fd9a23bc2461f721dd2d9b93065f95407ea9f2f) (`2025-05-27`) | `12 pass, 0 fail` (`113 expect()`) | `12 pass, 3 fail` (`120 expect()`) | `15 pass, 0 fail` (`162 expect()`; `tsc --skipLibCheck` & `prettier --check` clean) | [`patches/range-check-inrange-validation.patch`](../patches/range-check-inrange-validation.patch) | None downgraded (all 3 Session 4 defects confirmed genuine on `HEAD`); `dist/` bundles omitted from source patch (`bun run build` at release) |
| `ip-cidr` (`ortexx/ip-cidr`) | [`703dbceff6`](https://github.com/ortexx/ip-cidr/commit/703dbceff6221a490ed7737485938515a6f5e70e) (`2024-07-28`) | `36 passing` | `36 passing, 4 failing` | `40 passing, 0 failing` | [`patches/ip-cidr-ipv6-dotted-quad.patch`](../patches/ip-cidr-ipv6-dotted-quad.patch) | Explicit `::FFFF:5.5.5.8/29` (`::ffff:a.b.c.d/0..32`) and IPv4-CIDR `.contains('::ffff:5.5.5.15')` preserved per existing `test/test.js:37-41, 100-103` (`#16`); `CVE-2026-101912`/`CVE-2026-69192`/`#51` excluded; `dist/ip-cidr.js` omitted |
| `ip6addr` (`TritonDataCenter/node-ip6addr`) | [`b76beda6a4`](https://github.com/TritonDataCenter/node-ip6addr/commit/b76beda6a445b31bb7e97d8a5d65024ef72300df) (`2021-11-29`) | `247 / 247 pass` | `247 pass, 14 fail` (`261` assertions) | `261 / 261 pass, 0 fail` | [`patches/ip6addr-strict-parsing.patch`](../patches/ip6addr-strict-parsing.patch) | `_arrayToHex` single-zero elision (`ip6addr.js:64-90`) excluded (formatting-only; `README.md:138-139` documents longest zero run without RFC 5952 `>=2` promise); `#3` zone IDs & `#5`/`#7` `::ffff:` embedding untouched |

---

## 1. Draft for `rs/node-netmask` — Strict IPv4 mask delimiters & IPv6 hextet/embedded-IPv4/zone validation

**Suggested Title:** Validate IPv4 multi-slash/empty masks and tighten IPv6 group, embedded-IPv4, and zone-ID checks

### Version & Environment
- Audited `rs/node-netmask` `master` at `21ed15e7052069ddd9fdfa845d330e5917dd52f4` (`package.json` `2.1.2`).
- Confirmed open `PR #65` (*"Reject prefix lengths that are not plain decimal integers"*, `#50`) remains unmerged and does **not** touch `netmask4.ts` multi-slash/empty-mask handling or `netmask6.ts` address/zone/embedded-IPv4 parsing.
- Patch file: [`patches/netmask-strict-parsing.patch`](../patches/netmask-strict-parsing.patch)

### Minimal Reproduction (Unpatched `master` `21ed15e705`)

```js
const { Netmask } = require('./dist/netmask');

// 1. Multi-slash, empty IPv4 mask, and numeric 0 mask coercion (lib/netmask4.ts:118-126)
console.log(new Netmask('10.0.0.0/8/16').toString()); // '10.0.0.0/8' (drops '/16')
console.log(new Netmask('10.0.0.0/').toString());     // '10.0.0.0/32' (defaults empty to /32)
console.log(new Netmask('10.0.0.0', 0).toString());   // '10.0.0.0/32' (!0 triggers fallback)

// 2. Empty/invalid IPv6 zone IDs (lib/netmask6.ts:7-10)
console.log(new Netmask('fe80::1%').toString());      // 'fe80::1/128'
console.log(new Netmask('fe80::1%eth 0').toString()); // 'fe80::1/128'
console.log(new Netmask('fe80::1%foo%bar').toString()); // 'fe80::1/128'

// 3. Unvalidated parseInt(g, 16) IPv6 hextets (lib/netmask6.ts:54)
console.log(new Netmask('2001:db8::1g').toString());  // '2001:db8::1/128'
console.log(new Netmask('2001:db8::0x1').toString()); // '2001:db8::1/128'
console.log(new Netmask('2001:db8::-0').toString());  // '2001:db8::/128'
console.log(new Netmask('2001:db8::+1').toString());  // '2001:db8::1/128'
console.log(new Netmask('::1\n').toString());         // '::1/128'

// 4. Zero-length '::' compression (lib/netmask6.ts:36)
console.log(new Netmask('1:2:3:4:5:6:7::8').toString());    // '1:2:3:4:5:6:7:8/128'
console.log(new Netmask('1:2:3:4:5:6::1.2.3.4').toString()); // '1:2:3:4:5:6:102:304/128'

// 5. inet_aton octal/hex/shorthand inside IPv6 embedded IPv4 (lib/netmask6.ts:16)
console.log(new Netmask('::ffff:0177.0.0.1').toString()); // '::ffff:7f00:1/128'
console.log(new Netmask('::ffff:127.1').toString());      // '::ffff:7f00:1/128'
```

### Root Cause
1. `lib/netmask4.ts:118-126` uses `if (!maskStr)` and `net.split('/', 2)`, which silently discards trailing `/16` in `10.0.0.0/8/16`, treats empty `''` in `10.0.0.0/` as missing `/32`, and treats numeric `0` (`new Netmask('10.0.0.0', 0)`) as missing `/32`.
2. `lib/netmask6.ts:7-10` strips from `%` onward without verifying that the zone ID is non-empty or matches RFC 6874 unreserved characters (`[A-Za-z0-9._~-]+`).
3. `lib/netmask6.ts:16` delegates IPv6 embedded IPv4 tails to `ip2long()`, allowing `inet_aton` octal/hex/shorthand notation (`::ffff:0177.0.0.1`, `::ffff:127.1`) forbidden by RFC 4291 §2.2 Form 3 and POSIX `inet_pton(AF_INET6)` (while bare IPv4 `ip2long` remains untouched per `#45`).
4. `lib/netmask6.ts:36` checks `if (missing < 0)` rather than `if (missing <= 0)`, allowing zero-length `::` (`1:2:3:4:5:6:7::8`).
5. `lib/netmask6.ts:54` calls `parseInt(g, 16)` without verifying `/^[0-9a-fA-F]{1,4}$/`, accepting `1g`, `0x1`, `-0`, `+1`, spaces, and `\n`.

### Honest Triage Adjustments (vs Session 4)
- **Valid zoned IPv6 stripping downgraded to documented behavior:** `README.md:72` explicitly documents `'fe80::1%eth0' // Zone IDs are stripped.` The patch preserves valid RFC 6874 zone stripping (`fe80::1%eth0`, `fe80::1%eth-0.1_~`, and Python-compatible `fe80::1%eth0/64`) and rejects only empty/malformed zones (`fe80::1%`, `fe80::1%eth 0`, `fe80::1%foo%bar`).
- **`>4`-digit IPv6 hextets already fixed:** Verified `lib/netmask6.ts:51` (`g.length > 4`) already rejects `2001:00db8::1`; `netmask-v6-unvalidated-parseint-hextet` applies only to `<=4`-char malformed tokens.

### Verification
- Baseline `npm test` on `21ed15e705`: `288 passing`.
- New tests on unpatched `21ed15e705`: `289 passing, 10 failing`.
- Patched with [`patches/netmask-strict-parsing.patch`](../patches/netmask-strict-parsing.patch): `299 passing, 0 failing`, `npx tsc --noEmit` clean.

---

## 2. Draft for `keverw/range_check` — Validate CIDRs with `ipaddr.parseCIDR()`, enforce 4-part decimal IPv4 in `inRange()`, and avoid uncaught `ip6.normalize()` throws

**Suggested Title:** Fix `inRange()` accepting invalid CIDR masks, `inet_aton` IPv4 mismatch with `isIP()`, and uncaught `ip6.normalize()` throws on bare IPv6

### Version & Environment
- Audited `keverw/range_check` `master` at `8fd9a23bc2461f721dd2d9b93065f95407ea9f2f` (`package.json` `4.1.0`).
- No open/closed issue or PR in `keverw/range_check` covers these `inRange()` paths (`#25` fixed `version()` and `isIP()`, leaving `inRange()` unguarded).
- Patch file: [`patches/range-check-inrange-validation.patch`](../patches/range-check-inrange-validation.patch)

### Minimal Reproduction (Unpatched `master` `8fd9a23bc2`)

```ts
import { isIP, isRange, inRange } from './src/index';

// 1. inRange() bypasses ipaddr.parseCIDR() and contradicts isRange() (src/index.ts:52-60)
isRange('10.0.0.0/');       // false -> inRange('192.168.1.1', '10.0.0.0/')     === true
isRange('10.0.0.0/-1');     // false -> inRange('192.168.1.1', '10.0.0.0/-1')   === true
isRange('10.0.0.0/abc');    // false -> inRange('192.168.1.1', '10.0.0.0/abc')  === true
isRange('10.0.0.0/8abc');   // false -> inRange('192.168.1.1', '10.0.0.0/8abc') === true
isRange('10.0.0.0/8/16');   // false -> inRange('10.0.0.1',    '10.0.0.0/8/16') === true
isRange('10.0.0.0/33');     // false -> inRange('10.0.0.0',    '10.0.0.0/33')   === true
isRange('2001:db8::/');     // false -> inRange('2001:db9::1', '2001:db8::/')   === true

// 2. inet_aton asymmetry vs isIP() (#25) and bare-IP inRange() (src/index.ts:56)
isIP('0177.0.0.1');                  // false
inRange('0177.0.0.1', '127.0.0.1');  // false
inRange('0177.0.0.1', '127.0.0.1/32'); // true!
inRange('127.1', '127.0.0.0/8');     // true!

// 3. Uncaught ip6.normalize() throws on bare mapped/compat/zoned IPv6 (src/index.ts:65-66)
inRange('::ffff:127.0.0.1', '::ffff:127.0.0.1'); // throws Error: Invalid address: ::ffff:127.0.0.1
inRange('::127.0.0.1', '::127.0.0.1');           // throws Error: Invalid address: ::127.0.0.1
inRange('fe80::1%eth0', 'fe80::1%eth0');         // throws Error: Invalid address: fe80::1%eth0
```

### Root Cause
1. `src/index.ts:54-60` splits `range` on `'/'` and calls `parse_addr.match(parse_range, range_data[1])` under `//@ts-ignore`, passing an unvalidated string mask to `ipaddr.js`'s internal `subnetMatch` loop where `"" > 0`, `"-1" > 0`, `"abc" > 0`, and `"8abc" > 0` evaluate `false` and immediately return `true` (match-all!).
2. `src/index.ts:56` calls `ipaddr.parse(addr)` without enforcing `ipaddr.IPv4.isValidFourPartDecimal(addr)` as `version()`/`isIP()` do since `#25`.
3. `src/index.ts:65-66` calls `ip6.normalize()` outside `try/catch` whenever `isV6(addr)` / `isV6(range)` is `true`, crashing on valid IPv4-mapped, IPv4-compatible, and zoned IPv6 inputs that `ipaddr.js` accepts but `ip6` rejects.

### Fix & Verification
- Use `ipaddr.parseCIDR(range)` in the CIDR branch, reject non-4-part-decimal IPv4 `addr`, check address family equality before `.match()` (removing `//@ts-ignore`), and normalize bare IPv6 via `ipaddr.parse(...).toNormalizedString()` inside `try/catch`.
- Baseline `bun test` on `8fd9a23bc2`: `12 pass, 0 fail (113 expect())`.
- New tests on unpatched `8fd9a23bc2`: `12 pass, 3 fail (120 expect())`.
- Patched with [`patches/range-check-inrange-validation.patch`](../patches/range-check-inrange-validation.patch): `15 pass, 0 fail (162 expect())`, `npx tsc --noEmit --skipLibCheck` clean, `npx prettier --check src/index.ts test/index.test.ts` clean. (`dist/` bundles omitted from the source patch; rebuild via `bun run build` on release.)

---

## 3. Draft for `ortexx/ip-cidr` — Fix dotted-quad IPv6 coercion and CIDR corruption while preserving `#16` `::ffff:` unwrapping

**Suggested Title:** Fix non-mapped dotted-quad IPv6 coercion, `::ffff:` misses in IPv6 CIDRs, and dotted-quad IPv6 CIDR prefix/mask corruption

### Version & Environment
- Audited `ortexx/ip-cidr` `master` at `703dbceff6221a490ed7737485938515a6f5e70e` (`package.json` `4.0.2`).
- Distinct from open `#51` (host-bit CIDRs) and `#53` / `PR #52` / `PR #54` (`ip-address` v10 upgrade for `CVE-2026-101912` & `CVE-2026-69192`), and preserves intentional `#16` `::ffff:` behavior asserted by `test/test.js:37-41, 100-103`.
- Patch file: [`patches/ip-cidr-ipv6-dotted-quad.patch`](../patches/ip-cidr-ipv6-dotted-quad.patch)

### Minimal Reproduction (Unpatched `master` `703dbceff6`)

```js
import IPCIDR from './index.js';

// 1. Mapped IPv6 addresses miss their own IPv6 ::ffff: CIDRs (index.js:182-184)
new IPCIDR('::ffff:0:0/96').contains('::ffff:127.0.0.1');   // false (expected true)
new IPCIDR('::ffff:7f00:0/104').contains('::ffff:127.0.0.1'); // false (expected true)

// 2. Non-mapped & invalid dotted-quad IPv6 coerced to IPv4 (index.js:178, 182-184)
new IPCIDR('2001:db8::/32').contains('2001:db8::1.2.3.4');  // false (expected true)
new IPCIDR('1.0.0.0/8').contains('2001:db8::1.2.3.4');      // true! (expected false)
new IPCIDR('127.0.0.0/8').contains('64:ff9b::127.0.0.1');    // true! (expected false)
new IPCIDR('127.0.0.0/8').contains('::127.0.0.1');          // true! (expected false)
IPCIDR.isValidAddress('1:2:3:4:5:6::1.2.3.4');              // true! (expected false)
IPCIDR.isValidAddress('zzzz::1.2.3.4');                     // true! (expected false)

// 3. Dotted-quad IPv6 CIDRs corrupted or crash (index.js:178, 182-184)
new IPCIDR('::ffff:10.0.0.0/104').size;                     // 1n (collapsed to 10.0.0.0/32!)
new IPCIDR('::ffff:1.0.0.0/104');                           // throws Error: Invalid IPv4 address.
new IPCIDR('2001:db8::1.2.3.0/24').toString();              // '1.2.3.0/24' (IPv6 prefix stripped!)
new IPCIDR('2001:db8::10.0.0.0/120').size;                  // 1n (collapsed to 10.0.0.0/32!)
```

### Root Cause
1. `index.js:178` (`val.match(/:.\./) && (val = val.split(':').pop())`) strips everything up to the last `:` whenever a string contains `:<single-char>.`, destroying non-mapped IPv6 prefixes (`2001:db8::1.2.3.0/24`), invalid prefixes (`1:2:3:4:5:6::1.2.3.4`, `zzzz::1.2.3.4`), and throwing on `::ffff:1.0.0.0/104`.
2. `index.js:182-184` (`if (ip.v4 && val.match(":") && ip.address4) { ip = ip.address4; }`) unconditionally replaces **any** dotted-quad `Address6` (even non-mapped `2001:db8::`, `64:ff9b::`, `::127.0.0.1`, zoned `::ffff:127.0.0.1%eth0`, and `/104`/`/120` CIDRs) with its trailing `Address4`, discarding the IPv6 prefix and CIDR mask.

### Honest Compatibility Constraint (Preserving Existing Tests)
- `ortexx/ip-cidr` `test/test.js:37-41` explicitly asserts `new IPCIDR('::FFFF:5.5.5.8/29')` parses as IPv4 `5.5.5.8/29`, and `test/test.js:100-103` asserts `new IPCIDR('5.5.5.8/29').contains('::ffff:5.5.5.15') === true` (`#16`).
- The patch removes line `178`, moves `#16` IPv4 unwrapping into `contains()` scoped strictly to `this.ipAddressType === ipAddress.Address4` and un-zoned `::ffff:` addresses (`isIpv4MappedAddress6`), and unwraps dotted-quad CIDRs in `createAddress()` **only** when explicitly `::ffff:` (`isIpv4MappedAddress6`) with `subnetMask <= 32` (reconstructing `ip.address4.addressMinusSuffix + ip.subnet`).

### Verification
- Baseline `npm test` on `703dbceff6`: `36 passing`.
- New tests on unpatched `703dbceff6`: `36 passing, 4 failing`.
- Patched with [`patches/ip-cidr-ipv6-dotted-quad.patch`](../patches/ip-cidr-ipv6-dotted-quad.patch): `40 passing, 0 failing`. (`dist/ip-cidr.js` omitted from source patch.)

---

## 4. Draft for `TritonDataCenter/node-ip6addr` — Reject leading-zero IPv4 octets, `>4`-hex-digit IPv6 groups, and zero-length `::` delimiters

**Suggested Title:** Reject leading-zero IPv4 octets, >4-hex-digit IPv6 fields, and zero-length `::` compression in `parse()` / `createCIDR()`

### Version & Environment
- Audited `TritonDataCenter/node-ip6addr` `master` at `b76beda6a445b31bb7e97d8a5d65024ef72300df` (`package.json` `0.2.5`).
- Distinct from open `#3` (zone IDs), open `#5`/`#7` (`::ffff:` hex / `.kind()`), and closed `#6` (`0x0`/`-0` parsing).
- Patch file: [`patches/ip6addr-strict-parsing.patch`](../patches/ip6addr-strict-parsing.patch)

### Minimal Reproduction (Unpatched `master` `b76beda6a4`)

```js
const ip6addr = require('./ip6addr.js');

// 1. Leading-zero IPv4 octets parsed as decimal (ip6addr.js:625)
ip6addr.parse('0177.0.0.1').toString();         // '177.0.0.1' (octal parsers read 127.0.0.1)
ip6addr.parse('08.0.0.1').toString();           // '8.0.0.1'
ip6addr.parse('::ffff:0177.0.0.1').toString();  // '::ffff:177.0.0.1'
ip6addr.createCIDR('0177.0.0.0/8').toString();  // '177.0.0.0/8'

// 2. >4-hex-digit IPv6 hextets accepted (ip6addr.js:615-621)
ip6addr.parse('2001:00db8::1').toString();      // '2001:db8::1'
ip6addr.parse('00001::1').toString();           // '1::1'
ip6addr.createCIDR('2001:00db8::/32').toString(); // '2001:db8::/32'

// 3. Zero-length '::' compression accepted (ip6addr.js:589-611, 639)
ip6addr.parse('1:2:3:4:5:6:7::8').toString();         // '1:2:3:4:5:6:7:8'
ip6addr.parse('0:0:0:0:0:0:0:0::').toString();        // '::'
ip6addr.parse('0:0:0:0:0:ffff::1.2.3.4').toString();  // '::ffff:1.2.3.4'
ip6addr.createCIDR('1:2:3:4:5:6:7::8/64').toString(); // '1:2:3:4::/64'
```

### Root Cause
1. `ip6addr.js:625` passes `ip4Fields[i]` to `jsprim.parseInteger(field, { base: 10, allowSign: false })` without rejecting leading zeros (`field.length > 1 && field[0] === '0'`), silently interpreting octal-style `'0177'` as decimal `177` (contrast CVE-2021-28918/29418 and RFC 3986/6943).
2. `ip6addr.js:617` calls `jsprim.parseInteger(field, { base: 16, allowSign: false })` without checking `field.length <= 4`, accepting `>4`-digit groups whenever value `<= 0xffff`.
3. `ip6addr.js:589-611` and `639` check only `ip6Fields.length > 8` (`> 6` with embedded IPv4) and `if (ip6Fields.length < 8 && expIndex !== null)`, missing the RFC 4291 §2.2 requirement that `::` compresses **one or more** 16-bit zero groups (`ip6Fields.length === 8 && expIndex !== null`, or `=== 6` with IPv4).

### Excluded Sub-Observation
- `ip6addr.js:64-90` (`_arrayToHex` initializes `elLen = 0`, compressing single zero hextets such as `2001:db8:0:1:1:1:1:1` → `2001:db8::1:1:1:1:1` contrary to RFC 5952 §4.2.2) is excluded from this parsing patch because `README.md:138-139` documents `zeroElide: true` as eliding the longest run of zeros without specifying RFC 5952 §4.2.2, and `cidr-matcher` exposes no formatting API.

### Verification
- Baseline `npm test` (`istanbul cover --print none test/runall.js`) on `b76beda6a4`: `247 / 247` passing.
- New tests on unpatched `b76beda6a4`: `247` passing, `14` failing (`261` assertions).
- Patched with [`patches/ip6addr-strict-parsing.patch`](../patches/ip6addr-strict-parsing.patch): `261 / 261` passing (`0` failures), matching Joyent ES5 `jsstyle` / `jsl` conventions.
