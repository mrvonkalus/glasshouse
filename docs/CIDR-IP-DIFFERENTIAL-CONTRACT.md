# CIDR / IP Containment & Normalization Differential Contract

This document defines the normative specification, 3-tier oracle architecture,
dialect boundaries, and upstream adjudication rules used by
`harnesses/cidr-ip-differential.ts` (Glasshouse Hunt B).

Consistent with [docs/AGENT-HANDOFF.md](./AGENT-HANDOFF.md), every observation
is framed strictly as **semantic / correctness drift** (never as a vulnerability
claim). Documented dialect choices, upstream-tracked defects, and verified null
results are separated explicitly before reporting candidate novel correctness
drift.

---

## 1. Three-Tier Oracle & Target Architecture

### Tier 1 — Pure 32/128-Bit `BigInt` Strict RFC Math Oracle (`lib/ip-math-oracle.ts`)

Zero external dependencies, linear-time parsing with no backtracking regexes,
and exact `BigInt` bitmask arithmetic immune to 32-bit JS shift wraparound on
`/0`:

- **IPv4 (RFC 4632 §3.1, RFC 3986 §3.2.2, `inet_pton(AF_INET)`):** Strictly 4
  dotted-decimal octets matching `^(?:0|[1-9][0-9]{0,2})$` in `[0, 255]`.
  Rejects leading zeros (`00`, `08`, `0177`), octal, hex (`0x7f`), 1/2/3-part
  BSD `inet_aton` shorthands (`127.1`, `2130706433`), whitespace, and zone IDs.
- **IPv6 (RFC 4291 §2.2/§2.3/§2.5.5, RFC 5952 §4–§5):**
  - Accepts 8 colon-separated 1–4 hex digit groups (case-insensitive) or a
    single `::` compressing **one or more** 16-bit zero groups. Rejects
    zero-length `::` (`1:2:3:4:5:6:7::8`, `1:2:3:4:5:6::1.2.3.4`,
    `0:0:0:0:0:0:0:0::`), `>4`-digit groups (`2001:00db8::1`), double `::`,
    `:::`, and invalid non-hex tokens (`1g`, `0x1`, `-0`, `+1`).
  - Accepts RFC 4291 §2.2 Form 3 embedded dotted-decimal IPv4 strictly as the
    final token using strict IPv4 octet rules. Distinguishes IPv4-compatible
    `::/96` (`::a.b.c.d`, RFC 4291 §2.5.5.1) from IPv4-mapped `::ffff:0:0/96`
    (`::ffff:a.b.c.d`, RFC 4291 §2.5.5.2).
  - Canonical output follows RFC 5952 §4 (lowercase, suppressed leading zeros,
    longest zero run `>= 2` compressed with leftmost tie-break, single zero
    hextet never compressed) and RFC 5952 §5 (`::ffff:0:0/96` emitted as
    `::ffff:a.b.c.d`; all non-mapped addresses emitted as pure hex) — achieving
    **100% 3-way byte-identical canonical formatting** with Python 3.12
    `ipaddress` and Go 1.24 `net/netip`.
- **Zone Identifiers (RFC 4007 §11.7, RFC 6874 §2/§4, RFC 9844):**
  - Default grammar `rfc6874-unreserved` validates `[A-Za-z0-9._~-]+` after `%`
    (optional `rfc6874-pct-encoded` adds `%XX` percent-encoding). Rejects empty
    zones (`fe80::1%`), spaces, extra `%`, and `/` in zones.
  - Bare `%25eth0` parses literally as `zoneId: "25eth0"` (matching Python and
    Go) and is flagged via `isPct25EncodedZoneCandidate()` to mark historical
    RFC 6874 URI-vs-literal ambiguity (note RFC 9844, Aug 2025, obsoleted RFC
    6874's `%25` URI zone syntax).
  - Zone IDs are **forbidden in CIDR prefixes** (`zone-not-allowed-in-cidr`).
- **CIDR Prefixes & Dual Containment Modes (RFC 4632 §3.1, RFC 3021 `/31`, RFC 6164 `/127`):**
  - Requires exactly one `/`, non-zoned strict IP, and canonical decimal prefix
    length `^(?:0|[1-9][0-9]{0,2})$` in `[0, 32]` (IPv4) or `[0, 128]` (IPv6).
  - Exposes both `strictCidrContains` (requires `isCanonicalNetwork === true`,
    i.e., zero host bits) and `maskedCidrContains` (masks host bits), plus
    configurable `zonedIpv6Policy: 'reject' | 'ignore'` (`'reject'` default
    matching Go `net/netip`; `'ignore'` matching Python `ipaddress`).
  - Strict address-family separation: IPv4 and IPv6 spaces are disjoint.

### Tier 2 — Batched Cross-Runtime Stdlib Oracles (`lib/ip-cross-runtime-oracles.ts` & `lib/oracles/netip_oracle.go`)

Each external oracle executes in a **single JSON stdin/stdout batch** per
harness run (`maxBuffer: 50 MiB`; Go executed strictly offline with
`GOPROXY=off`, `GOSUMDB=off`, `GOTOOLCHAIN=local`, `GOWORK=off` in both
detection and execution, `timeoutMs: 30_000`) and degrades gracefully to
`{ status: 'unavailable', version, reason, results: null }` if the runtime,
source file, or build cache is unavailable.

#### Five Verified Python 3.12 `ipaddress` vs Go 1.24 `net/netip` Oracle Boundaries

Across `1,515` strict non-zoned valid pairs (`1,309` canonical + `206` host-bit
CIDRs) — plus bidirectional reverse invalid-input rejection parity across all
`2,221` corpus pairs — `lib/ip-math-oracle.ts`, Python `3.12.16` `ipaddress`,
and Go `1.24.3` `net/netip` achieve **0 unexpected mismatches** (and **0
canonical formatting mismatches**). Outside that strict core, Python and Go
intentionally diverge on five verified boundaries:

| # | Input / Boundary | Strict `BigInt` Oracle | Python 3.12 `ipaddress` | Go 1.24 `net/netip` |
|---|---|---|---|---|
| 1 | Zoned IPv6 containment (`fe80::1%eth0` in `fe80::/10`) | `false` (`zonedIpv6Policy: 'reject'`), `true` (`'ignore'`) | **`True`** (ignores `scope_id`) | **`false`** (`netip.go:1429`) |
| 2 | Zone ID inside CIDR (`fe80::%eth0/64`, `fe80::1%eth0/64`) | **Reject** (`zone-not-allowed-in-cidr`) | **Accepts** `fe80::%eth0/64` (`strict=True/False`) and `fe80::1%eth0/64` (`strict=False`, strips zone to `fe80::/64`) | **Reject** (`go.dev/issue/51899`) |
| 3 | Leading-zero CIDR prefix (`10.0.0.0/08`, `0.0.0.0/00`, `2001:db8::/032`) | **Reject** (`invalid-prefix`) | **Accepts** (`strict=True/False`) | **Reject** (`bad bits after slash`) |
| 4 | Bare IP or dotted mask as CIDR (`10.0.0.1`, `10.0.0.0/255.0.0.0`) | **Reject** (`missing-prefix` / `invalid-prefix`) | **Accepts** (`/32`, `/8`) | **Reject** (`no '/'` / `bad bits after slash`) |
| 5 | Permissive zone characters (`fe80::1%eth 0`, `fe80::1%foo%bar`) | **Reject** (default `rfc6874-unreserved`) | Accepts `%eth 0`; rejects `%foo%bar` (`'%' in scope_id`) | Accepts both (`golang/go#71362`) |

*(Version note: Python `< 3.11.4` formatted `::ffff:127.0.0.1` as pure hex
`::ffff:7f00:1`; the harness and test suite tolerate older Python by verifying
parsed 128-bit `BigInt` equality when Python `< 3.11.4`.)*

### Tier 3 — Five Pinned npm Libraries (`lib/ip-parser-adapters.ts`)

| Library | Pinned Version | Load Mode | Key Adapter Guard |
|---|---|---|---|
| `ipaddr.js` | `2.5.0` | `cjs-require` | Separates valid cross-family `.match()` throw (`crossFamilyThrow: true`) from `invalid-ip`; isolates `IPv4.isIPv4` `#222` throw in auxiliary probe. |
| `netmask` | `2.1.2` | `cjs-require` | Separates `new Netmask(cidr)` failure from `.contains(ip)` failure (`threwInContains: true`, exposing unshipped `#62`/`PR #63`). |
| `ip-cidr` | `4.0.2` | `esm-dynamic-import` | ESM-only (`#47`); checks `IPCIDR.isValidAddress(ip)` when `contains(ip)` returns `false` to separate swallowed invalid-IP (`invalidIpSwallowed: true`) from `no-match`. |
| `cidr-matcher` | `2.1.1` | `cjs-require` | Uses public `Matcher` API only (does not import transitive `ip6addr`); notes `mayHaveSwallowedInvalidIp: true` on `no-match` per `node-cidr-matcher#16`. |
| `range_check` | `4.1.0` | `esm-dynamic-import` | Loads `./dist/index.mjs` via TS-safe dynamic `import()` to avoid `range_check#46` (`require("ip6")` on Node `< 20.19`); invokes `inRange()` directly inside `try/catch` without gating behind `isRange()`/`isIP()`. |

**Input Length Safety Cap:** Every adapter and corpus generator enforces
`input.length <= 128` (`MAX_CORPUS_INPUT_LENGTH`) prior to calling any library,
preventing quadratic regex stalls in transitive `ip-address@9.0.5`
(`CVE-2026-111997` / `GHSA-rxp7-6hxx-x8q5` and `CVE-2026-101911`).

---

## 2. Four-Bucket Taxonomy & Upstream Provenance (Rechecked 2026-12-08)

Every evaluation across the `221` curated cases (13 boundary categories) and
`2,000` seeded fuzzer cases (`seed = 4040`, `2,221` pairs × 5 libraries =
`11,105` evaluations) partitions cleanly with **`0` unclassified anomalies**:

### Bucket 1 — `canonical-core-agreement` (Verified Null-Result Baseline)
- **Strict RFC 4632 IPv4 & RFC 4291/5952 IPv6 canonical core:** `26/26` curated
  and `920/920` fuzzed (`946/946` combined) reach **100% unanimous 5-library
  agreement** (`0` disagreements) and **100% 3-way oracle parity**. Preserved in
  [NULL-RESULTS.md](../NULL-RESULTS.md).

### Bucket 2 — `documented-dialect` (`1,710` evaluations)
Intentional, documented, or cross-ecosystem specification choices:
- **Masked non-canonical CIDR host bits (`822`):** `ipaddr.js` (`#144`),
  `netmask`, `cidr-matcher`, and `range_check` accept host-bit CIDRs
  (`10.0.0.5/8`, `2001:db8::1/32`) and mask during matching (aligning with Go
  `net/netip` and Python `strict=False`).
- **Leading-zero CIDR prefix lengths (`283`):** All 5 npm libraries and Python
  `ipaddress` accept `/08`, `/00`, `/032`, whereas Go `net/netip` and strict
  RFC reject them.
- **BSD `inet_aton` non-canonical IPv4 (`174` IP + `18` CIDR):** `ipaddr.js`
  and `netmask` (`#45`) document `inet_aton` octal/hex/shorthand IPv4 parsing
  (`range_check.isRange` inherits `ipaddr.parseCIDR`).
- **`cidr-matcher` (`ip6addr`) unified `::ffff:0:0/96` IPv4 space (`76`):**
  Embeds bare IPv4 inside `::ffff:0:0/96` (`node-ip6addr#5`, `#7`), so
  `::ffff:127.0.0.1` matches `127.0.0.0/8` and `127.0.0.1` matches `::/0`.
- **`ip-address@9.0.5` zoned CIDR acceptance (`62`):** `ip-cidr` accepts valid
  RFC 6874 zoned CIDRs (`fe80::%eth0/64`) via `ip-address@9.0.5` (also accepted
  by Python `ipaddress`).
- **Zoned IPv6 containment ignores zone (`59`):** `ipaddr.js`, `netmask`,
  `ip-cidr`, and `range_check` match `fe80::1%eth0` in `fe80::/10` (aligning
  with Python `ipaddress`, diverging from Go `net/netip`).
- **`cidr-matcher` (`ip6addr`) `::ffff:`-only dotted-quad guard (`40`):**
  Rejects valid RFC 4291 §2.2 non-mapped embedded IPv4 (`::127.0.0.1`,
  `2001:db8::1.2.3.4`, `64:ff9b::127.0.0.1`).
- **`ip-address` permissive zone suffix parsing (`35`):** `beaugunderson/ip-address`
  (`src/ipv6.ts:150-156` / commit `ec80fcd`) deliberately accepts any
  non-newline suffix after `%` (including empty `%`, spaces, extra `%`, and
  trailing `%zone` after `/prefix`) even on `10.7.7` `main` (`CVE-2026-111997`
  fixed only quadratic regex backtracking while explicitly preserving existing
  zone parsing).
- **`ip-cidr#16` IPv4-mapped unwrapping for IPv4 CIDRs (`32`):** Intentionally
  unwraps valid dotted `::ffff:a.b.c.d` when matching IPv4 CIDRs.
- **`netmask` bare-IP / dotted-netmask constructors (`14`)** and
  **`range_check` bare-IP exact match (`1`).**
- **`netmask` valid IPv6 zone stripping in network strings (`94`):** The
  upstream README explicitly includes `fe80::1%eth0` and says *"Zone IDs are
  stripped."* This covers valid zoned bare network strings and valid zoned
  network addresses with a prefix. It is a documented dialect relative to the
  strict oracle's no-zone-in-CIDR rule, not a candidate novel defect.

### Bucket 3 — `known-upstream` (`845` evaluations)
Correctness defects already tracked, fixed on unreleased upstream `main`/`master`,
or closed `NOT_PLANNED` upstream:
- **`ipaddr.js@2.5.0` (and inherited by `range_check@4.1.0`):**
  - `whitequark/ipaddr.js#219` / `PR #220` (`2145a6f`, unreleased on npm):
    parses IPv4-compatible `::127.0.0.1` as IPv4-mapped `::ffff:127.0.0.1` (`72`).
  - `whitequark/ipaddr.js#213` (**closed `NOT_PLANNED`** `2026-09-16`, NOT fixed
    on `main`): radix-less `parseInt` on embedded IPv4 octets
    (`::ffff:0177.0.0.1` → `::ffff:177.0.0.1`, `::ffff:010.0.0.1` → `::ffff:10.0.0.1`) (`54`).
  - `whitequark/ipaddr.js` `PR #217` (`3e7c4e7`, unreleased on npm): rejects
    RFC 6874 unreserved zone chars `fe80::1%eth-0.1_~` (`8`); PR description
    explicitly documents `parseCIDR` accepting zoned IPv6 (`168`).
  - `whitequark/ipaddr.js#222` / open `PR #223` (auxiliary probe):
    `IPv4.isIPv4('08.0.0.1')` throws while `IPv4.isIPv4('1024.0.0.1')` and
    `IPv6.isIPv6('200001::1')` return `true`.
- **`netmask@2.1.2` (CRITICAL stale npm `dist/` artifact):**
  - SHA-256 verification of npm `netmask-2.1.1.tgz` vs `netmask-2.1.2.tgz`
    confirmed `dist/netmask.js`, `dist/netmask4.js`, and `dist/netmask6.js` are
    **byte-for-byte identical** across `2.1.1` and `2.1.2` (unrebuilt `dist/`).
    Accordingly, three defects fixed on `rs/node-netmask` `master` STILL
    reproduce on npm `2.1.2` yet are classified `known-upstream`, NOT novel:
    - `#62` / `PR #63` (`0cf598f`): cross-family `.contains()` throws (`186`).
    - `#50` / `PR #66` (`e6065bb`): `parseNum` 32-bit `>>> 0` wrap on `>2^32`
      components (`4294967423.0.0.1` → `127.0.0.1`) (`38`).
    - `PR #61` (`8d1da85`): negative IPv4 CIDR prefix `10.0.0.0/-1` matches all
      IPv4 (`4`).
  - `#50` / open `PR #65`: non-decimal `parseInt` prefix lengths (`/8abc`,
    `/+8`, `/ 8`, `/8 `, `/32abc`, `/0x10` → `::/0`, `/32/64`) (`64`).
- **`ip-cidr@4.0.2` (with transitive `ip-address@9.0.5`):**
  - `ortexx/ip-cidr#51` (open): non-canonical CIDR host bits (`205`).
  - `ortexx/ip-cidr#53` (`PR #52`/`#54`) + `beaugunderson/ip-address`
    `CVE-2026-101912` (`GHSA-j6r3-76f7-8jcv`): cross-family `isInSubnet()`
    matches (`127.0.0.1` in `::/0`, `::1` in `0.0.0.0/0`, `0a00::1` in `10.0.0.0/8`) (`22`).
  - `ortexx/ip-cidr#53` (`PR #52`/`#54`) + `beaugunderson/ip-address` commit
    `56368cb` (`CVE-2026-69192` / `GHSA-mwp4-54f8-5fhr`, fixed in
    `ip-address@10.3.1`, `src/ipv6.ts:140-145`): stacked IPv6 subnet suffixes
    (`2001:db8::/32/64` accepted as `/64`) (`7`).
- **`cidr-matcher@2.1.1` (`ip6addr@0.2.5`):**
  - `TritonDataCenter/node-ip6addr#3` (open) + `pracucci/node-cidr-matcher#16`:
    no IPv6 zone support; `.contains()` swallows parse errors as `false` (`17`).

### Bucket 4 — `candidate-novel-correctness-drift` (`550` evaluations across 4 unfiled clusters)
Reproduces live on BOTH the installed npm version AND upstream `main`/`master`
with zero matching upstream issues or PRs found as of `2026-12-08` (nothing
submitted upstream):

1. **`netmask@2.1.2` (`165` evaluations — `rs/node-netmask` `master` `lib/netmask6.ts` & `lib/netmask4.ts`):**
   - `netmask-v6-unconditional-zone-strip` (`45` residual malformed-zone
     evaluations): `netmask6.ts:7-10` strips even empty `%` (`fe80::1%`) and
     invalid zone characters. Valid zone stripping is a documented dialect
     counted above, so it is excluded from this candidate rule.
   - `netmask-v6-unvalidated-parseint-hextet` (`61`): `netmask6.ts:54`
     `parseInt(g, 16)` accepts `2001:db8::1g`, `0x1`, `-0`, `+1`, ` 1`, trailing
     space/`\n` (`'::1 '`, `'::1\n'`), and `2001:db8:0:0:0:0:0:1g/32`.
   - `netmask-v6-embedded-ipv4-inet-aton` (`28`): `netmask6.ts:14-21` delegates
     embedded IPv4 to `inet_aton` `ip2long()`, accepting `::ffff:0177.0.0.1`
     (octal `127`), `::ffff:0x7f.0.0.1`, and `::ffff:127.1`.
   - `netmask-v6-zero-length-double-colon` (`18`): `netmask6.ts:36` checks
     `missing < 0`, accepting RFC 4291-invalid `1:2:3:4:5:6:7::8`.
   - `netmask-v4-multi-slash-and-empty-mask` (`13`): `netmask4.ts:120,124`
     `split('/', 2)` silently drops `/16` in `10.0.0.0/8/16` and defaults
     `10.0.0.0/` to `/32` (unaddressed even by open `PR #65`).
2. **`range_check@4.1.0` (`191` evaluations — `keverw/range_check` `master` `src/index.ts:52-69`):**
   - `range-check-inrange-bypasses-parsecidr` (`93`): `inRange()` splits on `/`
     and passes raw string `range_data[1]` to `ipaddr.match()`, returning `true`
     while `isRange()` returns `false` on `10.0.0.0/`, `10.0.0.0/-1`,
     `10.0.0.0/abc`, `10.0.0.0/8abc`, `2001:db8::/` (all matching **every** IP
     of that family!), plus `/8/16`, `/8.5` (9-bit mask), `/33`, `/+8`, `/ 8`,
     and trailing whitespace.
   - `range-check-inrange-inet-aton-asymmetry` (`54`): `inRange()` calls raw
     `ipaddr.parse()` on CIDR queries (`inRange('0177.0.0.1', '127.0.0.1/32') === true`
     even while `isIP('0177.0.0.1') === false` per `#25` and bare-IP
     `inRange('0177.0.0.1', '127.0.0.1') === false`).
   - `range-check-bare-ipv6-uncaught-throw` (`44`): bare-IP branch calls
     `ip6.normalize()` outside `try/catch`, throwing uncaught
     `Error: Invalid address` on `::ffff:127.0.0.1`, `::127.0.0.1`, and
     `fe80::1%eth0` (adjacent to `elgs/ip6#3`).
3. **`ip-cidr@4.0.2` (`142` evaluations — `ortexx/ip-cidr` `master` `index.js:178,182-184`):**
   - `ip-cidr-ipv6-embedded-v4-coercion` (`114`): unconditionally coerces
     dotted-quad IPv6 (including non-mapped `2001:db8::1.2.3.4`,
     `64:ff9b::127.0.0.1`, `::127.0.0.1`, zoned `::ffff:127.0.0.1%eth0`, and
     invalid `1:2:3:4:5:6::1.2.3.4`) into IPv4 — matching IPv4 CIDRs and
     missing their own IPv6 CIDRs (including `::ffff:127.0.0.1` missing
     `::ffff:0:0/96` and `::ffff:7f00:0/104`!).
   - `ip-cidr-ipv6-dotted-cidr-corruption` (`28`): valid IPv6 dotted-quad CIDRs
     either throw (`::ffff:1.0.0.0/104`), collapse to IPv4 `/32`
     (`::ffff:10.0.0.0/104` → `10.0.0.0/32`, `size = 1`), or become IPv4
     (`2001:db8::1.2.3.0/24` → `1.2.3.0/24`).
4. **`cidr-matcher@2.1.1` / `ip6addr@0.2.5` (`52` evaluations — `TritonDataCenter/node-ip6addr` `master` `ip6addr.js`):**
   - `cidr-matcher-leading-zero-decimal-ipv4` (`39`): `ip6addr.js:625` calls
     `jsprim.parseInteger(field, { base: 10, allowSign: false })`, parsing
     leading-zero IPv4 octets as **decimal** (`0177.0.0.1` → `177.0.0.1`,
     `08.0.0.1` → `8.0.0.1`), diverging from both strict RFC and octal parsers.
   - `cidr-matcher-v6-zero-length-double-colon` (`8`): `ip6addr.js:639-649`
     accepts zero-length `::` (`1:2:3:4:5:6:7::8`).
   - `cidr-matcher-v6-overlong-hextet` (`5`): `ip6addr.js:615-621` accepts
     `>4`-hex-digit IPv6 groups (`2001:00db8::1`, `00001::1`). *(Upstream source
     inspection also notes `_arrayToHex` at `ip6addr.js:78-89` compresses single
     zero hextets, violating RFC 5952 §4.2.2; `cidr-matcher` does not expose a
     public formatting API.)*

---

## 3. Reproducibility Commands

```bash
npm run typecheck
npm test
npm run --silent cidr:diff
npm run --silent cidr:diff:json
```

Local upstream issue and patch drafts, including exact checked HEADs and
verification limits, are in [UPSTREAM-CIDR-PATCH-PREP.md](./UPSTREAM-CIDR-PATCH-PREP.md).
Nothing has been submitted upstream.
